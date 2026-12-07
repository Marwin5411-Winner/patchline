// Package bytecode builds the two halves of a bytecode patch: a host app that
// can load Dart bytecode, and the bytecode itself.
//
// This is how patchline works where an app may not load new machine code
// (iOS). The app is built with a Flutter engine that includes the Dart
// bytecode interpreter ("dynamic modules"), and a patch is a new copy of the
// app's own Dart code compiled to bytecode. Everything else, the Flutter
// framework and every package, stays compiled in the app and is called from
// the patch.
//
// The pieces come from three places: the Flutter SDK (frontend, patched SDK),
// Google's storage (engine builds with the interpreter, published for the
// master channel only), and the Dart SDK source (the bytecode compiler, which
// is not shipped in any SDK).
package bytecode

import (
	"archive/zip"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
)

//go:embed tools/*.dart
var toolSources embed.FS

// Arch is the name bytecode artifacts are published under. Bytecode belongs
// to one app build, not to one CPU.
const Arch = "bytecode"

const storage = "https://storage.googleapis.com/flutter_infra_release/flutter/"

// Toolchain locates the tools for one Flutter SDK.
type Toolchain struct {
	Flutter string    // root of the Flutter SDK
	Cache   string    // downloads and the compiler checkout
	Log     io.Writer // progress; may be nil

	engine  string // engine revision the SDK uses
	dartRev string // Dart SDK revision that engine was built from
}

// New inspects the Flutter SDK at flutter. cache may be empty for the default
// (the user cache directory).
func New(flutter, cache string) (*Toolchain, error) {
	if flutter == "" {
		return nil, errors.New("no Flutter SDK given (use -flutter or PATCHLINE_FLUTTER)")
	}
	flutter, err := filepath.Abs(flutter)
	if err != nil {
		return nil, err
	}
	t := &Toolchain{Flutter: flutter, Cache: cache}
	stamp, err := os.ReadFile(filepath.Join(flutter, "bin", "cache", "engine.stamp"))
	if err != nil {
		return nil, fmt.Errorf("%s is not a Flutter SDK that has been run once (run `flutter --version` in it): %w", flutter, err)
	}
	t.engine = strings.TrimSpace(string(stamp))
	deps, err := os.ReadFile(filepath.Join(flutter, "DEPS"))
	if err != nil {
		return nil, err
	}
	m := regexp.MustCompile(`'dart_revision':\s*'([0-9a-f]{40})'`).FindSubmatch(deps)
	if m == nil {
		return nil, errors.New("no dart_revision in the Flutter SDK's DEPS file")
	}
	t.dartRev = string(m[1])
	if t.Cache == "" {
		base, err := os.UserCacheDir()
		if err != nil {
			return nil, err
		}
		t.Cache = filepath.Join(base, "patchline", "bytecode")
	}
	return t, nil
}

func (t *Toolchain) logf(format string, args ...any) {
	if t.Log != nil {
		fmt.Fprintf(t.Log, format+"\n", args...)
	}
}

func exe(name string) string {
	if runtime.GOOS == "windows" {
		return name + ".exe"
	}
	return name
}

func (t *Toolchain) dartBin(name string) string {
	return filepath.Join(t.Flutter, "bin", "cache", "dart-sdk", "bin", name)
}

func (t *Toolchain) flutterCmd() string {
	if runtime.GOOS == "windows" {
		return filepath.Join(t.Flutter, "bin", "flutter.bat")
	}
	return filepath.Join(t.Flutter, "bin", "flutter")
}

func (t *Toolchain) patchedSDK() string {
	return filepath.Join(t.Flutter, "bin", "cache", "artifacts", "engine", "common", "flutter_patched_sdk_product")
}

// run executes a command and returns an error carrying its output.
func run(dir, name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s: %w\n%s", filepath.Base(name), err, tail(out, 6000))
	}
	return nil
}

func tail(b []byte, n int) string {
	if len(b) > n {
		b = b[len(b)-n:]
	}
	return strings.TrimSpace(string(b))
}

// slash gives a path the Dart tools accept on every host.
func slash(p string) string { return filepath.ToSlash(p) }

// Artifact downloads one engine archive, e.g.
// "android-x64-release-ddm/artifacts.zip", and returns its local path.
func (t *Toolchain) Artifact(rel string) (string, error) {
	dst := filepath.Join(t.Cache, "engine", t.engine, filepath.FromSlash(rel))
	if _, err := os.Stat(dst); err == nil {
		return dst, nil
	}
	t.logf("downloading %s", rel)
	resp, err := http.Get(storage + t.engine + "/" + rel)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return "", fmt.Errorf("no %s for engine %s: engines with the bytecode interpreter are published for Flutter's master channel only", rel, t.engine)
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download %s: HTTP %d", rel, resp.StatusCode)
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return "", err
	}
	tmp, err := os.CreateTemp(filepath.Dir(dst), "dl-*")
	if err != nil {
		return "", err
	}
	_, err = io.Copy(tmp, resp.Body)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), dst)
	}
	if err != nil {
		os.Remove(tmp.Name())
		return "", err
	}
	return dst, nil
}

// extract copies one entry of a zip archive to dst.
func extract(archive, entry, dst string) error {
	zr, err := zip.OpenReader(archive)
	if err != nil {
		return err
	}
	defer zr.Close()
	for _, f := range zr.File {
		if f.Name != entry {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		defer rc.Close()
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return err
		}
		out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
		if err != nil {
			return err
		}
		_, err = io.Copy(out, rc)
		if cerr := out.Close(); err == nil {
			err = cerr
		}
		return err
	}
	return fmt.Errorf("%s has no %s", archive, entry)
}

// compilerPackages are the parts of the Dart SDK source the bytecode
// compiler needs.
var compilerPackages = []string{"dart2bytecode", "kernel", "front_end", "vm", "_fe_analyzer_shared", "build_integration", "meta"}

// tools prepares the Dart package that runs the bytecode compiler and the
// interface generator, and returns its directory. The compiler must come from
// the exact Dart revision of the engine, because the bytecode format has no
// stable version.
func (t *Toolchain) tools() (string, error) {
	dir := filepath.Join(t.Cache, "tools", t.dartRev)
	ready := filepath.Join(dir, ".ready")
	if _, err := os.Stat(ready); err == nil {
		return dir, nil
	}
	src := filepath.Join(t.Cache, "dart-sdk", t.dartRev)
	if _, err := os.Stat(filepath.Join(src, "pkg", "dart2bytecode", "pubspec.yaml")); err != nil {
		t.logf("fetching the bytecode compiler from the Dart SDK source (%s)", t.dartRev[:10])
		if err := os.MkdirAll(src, 0o755); err != nil {
			return "", err
		}
		sparse := []string{"sparse-checkout", "set"}
		for _, p := range compilerPackages {
			sparse = append(sparse, "pkg/"+p)
		}
		for _, args := range [][]string{
			{"init", "-q"},
			{"remote", "add", "origin", "https://github.com/dart-lang/sdk.git"},
			{"sparse-checkout", "init", "--cone"},
			sparse,
			{"fetch", "-q", "--depth", "1", "--filter=blob:none", "origin", t.dartRev},
			{"checkout", "-q", "FETCH_HEAD"},
		} {
			if err := run(src, "git", args...); err != nil {
				os.RemoveAll(src)
				return "", err
			}
		}
	}
	if err := os.MkdirAll(filepath.Join(dir, "bin"), 0o755); err != nil {
		return "", err
	}
	entries, _ := fs.ReadDir(toolSources, "tools")
	for _, e := range entries {
		b, _ := toolSources.ReadFile("tools/" + e.Name())
		if err := os.WriteFile(filepath.Join(dir, "bin", e.Name()), b, 0o644); err != nil {
			return "", err
		}
	}
	pkg := func(name string) string {
		return fmt.Sprintf("  %s: {path: %q}\n", name, slash(filepath.Join(src, "pkg", name)))
	}
	pubspec := "name: patchline_bytecode_tools\npublish_to: none\nenvironment:\n  sdk: ^3.12.0-0\ndependencies:\n  args: any\n" +
		pkg("dart2bytecode") + pkg("front_end") + pkg("kernel") + pkg("vm") + "dependency_overrides:\n"
	for _, p := range compilerPackages[1:] {
		pubspec += pkg(p)
	}
	if err := os.WriteFile(filepath.Join(dir, "pubspec.yaml"), []byte(pubspec), 0o644); err != nil {
		return "", err
	}
	t.logf("resolving the compiler's packages")
	if err := run(dir, t.dartBin(exe("dart")), "pub", "get"); err != nil {
		return "", err
	}
	return dir, os.WriteFile(ready, nil, 0o644)
}

// Host describes a host build: what a patch must be compiled against. It is
// stored as host.json next to host.dill and interface.yaml; keep the whole
// directory for as long as the release is in use.
type Host struct {
	Dir          string   `json:"-"`
	Package      string   `json:"package"`       // the app's Dart package name
	Version      string   `json:"version"`       // name+build from pubspec.yaml
	Engine       string   `json:"engine"`        // Flutter engine revision
	DartRevision string   `json:"dart_revision"` // Dart SDK revision
	SHA256       string   `json:"sha256"`        // digest of host.dill
	Defines      []string `json:"defines"`       // --dart-define values of the build
}

func (h *Host) dill() string      { return filepath.Join(h.Dir, "host.dill") }
func (h *Host) Interface() string { return filepath.Join(h.Dir, "interface.yaml") }

// LoadHost reads a host directory written by BuildHost and checks that
// host.dill is the file it was written with.
func LoadHost(dir string) (*Host, error) {
	dir, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(filepath.Join(dir, "host.json"))
	if err != nil {
		return nil, fmt.Errorf("%s is not a bytecode host directory: %w", dir, err)
	}
	h := &Host{Dir: dir}
	if err := json.Unmarshal(b, h); err != nil {
		return nil, err
	}
	sum, err := hashFile(h.dill())
	if err != nil {
		return nil, err
	}
	if sum != h.SHA256 {
		return nil, fmt.Errorf("%s was changed after the host was built", h.dill())
	}
	return h, nil
}

func hashFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

var (
	pubspecName    = regexp.MustCompile(`(?m)^name:\s*([A-Za-z0-9_]+)\s*$`)
	pubspecVersion = regexp.MustCompile(`(?m)^version:\s*([^\s#]+)`)
)

func readPubspec(appDir string) (name, version string, err error) {
	b, err := os.ReadFile(filepath.Join(appDir, "pubspec.yaml"))
	if err != nil {
		return "", "", err
	}
	m := pubspecName.FindSubmatch(b)
	if m == nil {
		return "", "", errors.New("pubspec.yaml has no name")
	}
	version = "1.0.0+1"
	if v := pubspecVersion.FindSubmatch(b); v != nil {
		version = strings.Trim(string(v[1]), `"'`)
		if !strings.Contains(version, "+") {
			version += "+1"
		}
	}
	return string(m[1]), version, nil
}

// defineFlags turns K=V pairs into the compiler's -D flags, after the ones
// Flutter itself always passes for a release build.
func defineFlags(version string, defines []string) []string {
	name, build, _ := strings.Cut(version, "+")
	out := []string{"-Ddart.vm.profile=false", "-Ddart.vm.product=true", "-DFLUTTER_BUILD_NAME=" + name, "-DFLUTTER_BUILD_NUMBER=" + build}
	for _, d := range defines {
		out = append(out, "-D"+d)
	}
	return out
}

// kernel compiles the app at appDir to a kernel file with Flutter's frontend.
func (t *Toolchain) kernel(appDir, pkg, out string, flags ...string) error {
	args := []string{
		t.dartBin(filepath.Join("snapshots", "frontend_server_aot.dart.snapshot")),
		"--sdk-root", slash(t.patchedSDK()) + "/", "--target=flutter", "--no-print-incremental-dependencies",
		"--packages", slash(filepath.Join(appDir, ".dart_tool", "package_config.json")),
		"--output-dill", slash(out), "--verbosity=error",
	}
	args = append(args, flags...)
	args = append(args, "package:"+pkg+"/main.dart")
	if err := run(appDir, t.dartBin(exe("dartaotruntime")), args...); err != nil {
		return err
	}
	if info, err := os.Stat(out); err != nil || info.Size() == 0 {
		return fmt.Errorf("the frontend produced no %s", filepath.Base(out))
	}
	return nil
}

// BuildHost compiles the app at appDir as a host and writes host.dill,
// interface.yaml and host.json to outDir. defines are the build's
// --dart-define values as K=V; the app itself must be built with the same
// ones.
//
// The interface exposes every library except the app's own. That is what
// lets a patch change any line of the app, and it is also why a host build
// is much larger than an ordinary one: nothing exposed can be removed as
// unused.
func (t *Toolchain) BuildHost(appDir, outDir string, defines []string) (*Host, error) {
	appDir, err := filepath.Abs(appDir)
	if err != nil {
		return nil, err
	}
	if outDir, err = filepath.Abs(outDir); err != nil {
		return nil, err
	}
	pkg, version, err := readPubspec(appDir)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return nil, err
	}
	// Always resolve with this Flutter: a package configuration left by
	// another SDK would point at that SDK's framework.
	t.logf("flutter pub get")
	if err := run(appDir, t.flutterCmd(), "pub", "get"); err != nil {
		return nil, err
	}
	tools, err := t.tools()
	if err != nil {
		return nil, err
	}
	h := &Host{Dir: outDir, Package: pkg, Version: version, Engine: t.engine, DartRevision: t.dartRev, Defines: defines}
	flags := defineFlags(version, defines)

	// The interface lists the libraries of the program, so the program is
	// compiled once without an interface to find them.
	t.logf("compiling %s to find its libraries", pkg)
	plain := filepath.Join(outDir, "plain.dill")
	if err := t.kernel(appDir, pkg, plain, flags...); err != nil {
		return nil, err
	}
	defer os.Remove(plain)
	if err := run(tools, t.dartBin(exe("dart")), "run", "bin/gen_interface.dart", slash(plain), pkg, slash(h.Interface())); err != nil {
		return nil, err
	}
	t.logf("compiling the host kernel")
	if err := t.kernel(appDir, pkg, h.dill(), append(flags, "--dynamic-interface", slash(h.Interface()))...); err != nil {
		return nil, err
	}
	if h.SHA256, err = hashFile(h.dill()); err != nil {
		return nil, err
	}
	b, _ := json.MarshalIndent(h, "", "  ")
	return h, os.WriteFile(filepath.Join(outDir, "host.json"), append(b, '\n'), 0o644)
}

// FrontendOptions are the flags the app's own build must give the frontend,
// as the value of flutter's --extra-front-end-options.
func (h *Host) FrontendOptions() string {
	return "--dynamic-interface=" + slash(h.Interface())
}

// BuildModule compiles the app source at appDir into a bytecode patch for
// host and writes it to out. defines replace the host's --dart-define values
// for the app's own code; pass nil to keep them.
//
// The patch holds a copy of everything under lib/, moved to a package named
// "<app>_patch" so it does not clash with the copy compiled into the app,
// and its entry point calls that copy's main().
func (t *Toolchain) BuildModule(host *Host, appDir, out string, defines []string) error {
	if host.Engine != t.engine || host.DartRevision != t.dartRev {
		return fmt.Errorf("the host was built with another Flutter (engine %.10s); this one is %.10s", host.Engine, t.engine)
	}
	appDir, err := filepath.Abs(appDir)
	if err != nil {
		return err
	}
	if out, err = filepath.Abs(out); err != nil {
		return err
	}
	pkg, _, err := readPubspec(appDir)
	if err != nil {
		return err
	}
	if pkg != host.Package {
		return fmt.Errorf("the host was built from package %q, this source is %q", host.Package, pkg)
	}
	tools, err := t.tools()
	if err != nil {
		return err
	}
	work, err := os.MkdirTemp("", "patchline-module-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)

	patchPkg := pkg + "_patch"
	if err := copyLib(filepath.Join(appDir, "lib"), filepath.Join(work, "lib"), "package:"+pkg+"/", "package:"+patchPkg+"/"); err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(work, "lib", "main.dart")); err != nil {
		return errors.New("the app has no lib/main.dart")
	}
	const entry = "patchline_entry__.dart"
	entrySource := "import 'main.dart' as app;\n\n@pragma('dyn-module:entry-point')\nObject? patchlineEntry() {\n  app.main();\n  return null;\n}\n"
	if err := os.WriteFile(filepath.Join(work, "lib", entry), []byte(entrySource), 0o644); err != nil {
		return err
	}
	config, err := modulePackageConfig(filepath.Join(appDir, ".dart_tool", "package_config.json"), patchPkg, work)
	if err != nil {
		return err
	}
	if defines == nil {
		defines = host.Defines
	}
	args := []string{"run", "bin/dart2bytecode.dart",
		"--platform", slash(filepath.Join(t.patchedSDK(), "platform_strong.dill")), "--target", "flutter",
		"--packages", slash(config),
		"--import-dill", slash(host.dill()), "--validate", slash(host.Interface()),
		// Dynamic calls are checked at run time against the interface, which
		// lists every class it may; calls between the patch's own classes
		// need the wildcard.
		"--allow-dynamic-calls-in-dynamic-modules", "--extra-selectors-allowed-in-dynamic-calls=*",
		"--output", slash(out),
	}
	args = append(args, defineFlags(host.Version, defines)...)
	args = append(args, "package:"+patchPkg+"/"+entry)
	os.Remove(out)
	if err := run(tools, t.dartBin(exe("dart")), args...); err != nil {
		return err
	}
	if info, err := os.Stat(out); err != nil || info.Size() == 0 {
		return errors.New("the bytecode compiler produced nothing")
	}
	// Record what the patch was compiled against. Publishing checks it
	// against the release, because bytecode for another build of the app
	// would load and then misbehave.
	return os.WriteFile(out+hostSuffix, []byte(host.SHA256+"\n"), 0o644)
}

const hostSuffix = ".host"

// ModuleHost returns the digest of the host kernel the bytecode file at path
// was compiled against, as recorded next to it by BuildModule.
func ModuleHost(path string) (string, error) {
	b, err := os.ReadFile(path + hostSuffix)
	if err != nil {
		return "", fmt.Errorf("%s has no %s file beside it; build the patch with `patchline bytecode module`: %w", path, hostSuffix, err)
	}
	return strings.TrimSpace(string(b)), nil
}

// copyLib copies a lib directory, rewriting the app's own package: imports.
func copyLib(src, dst, from, to string) error {
	return filepath.WalkDir(src, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, path)
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		if !strings.HasSuffix(path, ".dart") {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(target, []byte(strings.ReplaceAll(string(b), from, to)), 0o644)
	})
}

// modulePackageConfig writes a copy of the app's package configuration with
// absolute paths and the patch package added, and returns its path.
func modulePackageConfig(appConfig, patchPkg, work string) (string, error) {
	b, err := os.ReadFile(appConfig)
	if err != nil {
		return "", fmt.Errorf("run `flutter pub get` in the app first: %w", err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(b, &cfg); err != nil {
		return "", err
	}
	base := filepath.Dir(appConfig)
	pkgs, _ := cfg["packages"].([]any)
	for _, p := range pkgs {
		m, ok := p.(map[string]any)
		if !ok {
			continue
		}
		if root, _ := m["rootUri"].(string); root != "" && !strings.Contains(root, ":") {
			m["rootUri"] = fileURI(filepath.Join(base, filepath.FromSlash(root)))
		}
	}
	cfg["packages"] = append(pkgs, map[string]any{
		"name": patchPkg, "rootUri": fileURI(work), "packageUri": "lib/", "languageVersion": "3.12",
	})
	out, _ := json.Marshal(cfg)
	dir := filepath.Join(work, ".dart_tool")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	path := filepath.Join(dir, "package_config.json")
	return path, os.WriteFile(path, out, 0o644)
}

func fileURI(path string) string {
	p := slash(filepath.Clean(path))
	if !strings.HasPrefix(p, "/") {
		p = "/" + p // Windows drive path
	}
	return "file://" + p
}
