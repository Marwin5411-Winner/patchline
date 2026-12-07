// patchline is the command-line tool for publishing patches.
//
// The server address and token come from PATCHLINE_SERVER and
// PATCHLINE_TOKEN. The token is the server's root token, or a token made for
// one app with "token create".
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"patchline/internal/apk"
	"patchline/internal/bytecode"
	"patchline/internal/protocol"
	"patchline/internal/signing"
)

const usage = `usage: patchline <command> [flags]

  keygen          -out DIR
  whoami
  app create      -name NAME -public-key FILE
  app list
  app show        -app ID
  app rename      -app ID -name NAME
  app delete      -app ID -name NAME        (the name confirms the delete)
  token create    -app ID -name NAME -role read|publish|admin
  token list      -app ID
  token revoke    -app ID -id TOKEN_ID
  audit           -app ID
  release create  -app ID -apk FILE
  release list    -app ID
  patch push      -app ID -apk FILE -key FILE [-rollout N] [-note TEXT] [-allow-changes]
  patch rollout   -app ID -platform P -version V -number N -percent N
  patch rollback  -app ID -platform P -version V -number N
  patch list      -app ID -platform P -version V

Bytecode patches (iOS, or any build on the interpreter engine; docs/ios.md):

  bytecode host   -source DIR -out DIR [-define K=V ...] [-android-apk FILE -arch A]
  bytecode module -source DIR -host DIR -out FILE [-define K=V ...]
  release create  -app ID -platform P -bytecode-host DIR
  patch push      -app ID -platform P -version V -bytecode FILE -key FILE [-rollout N]

-apk takes a release APK or App Bundle. The version is read from an APK; a
bundle needs -version. Without -apk, name the files yourself:

  release create  -app ID -platform P -version V [-flutter V] -base ARCH=FILE ...
  patch push      -app ID -platform P -version V -key FILE -artifact ARCH=FILE ...

Environment: PATCHLINE_SERVER (e.g. http://localhost:8080), PATCHLINE_TOKEN,
PATCHLINE_FLUTTER (Flutter SDK for the bytecode commands)
`

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		fmt.Print(usage)
		return nil
	}
	cmd := args[0]
	if len(args) > 1 && !strings.HasPrefix(args[1], "-") {
		cmd, args = cmd+" "+args[1], args[1:]
	}
	args = args[1:]
	switch cmd {
	case "keygen":
		return keygen(args)
	case "app create":
		return appCreate(args)
	case "whoami":
		return show("GET", "/v1/admin/whoami", nil)
	case "app list":
		return show("GET", "/v1/admin/apps", nil)
	case "app show":
		return appCommand(args, "GET", "")
	case "app rename":
		return appRename(args)
	case "app delete":
		return appDelete(args)
	case "token create":
		return tokenCreate(args)
	case "token list":
		return appCommand(args, "GET", "/tokens")
	case "token revoke":
		return tokenRevoke(args)
	case "audit":
		return appCommand(args, "GET", "/audit")
	case "release list":
		return appCommand(args, "GET", "/releases")
	case "bytecode host":
		return bytecodeHost(args)
	case "bytecode module":
		return bytecodeModule(args)
	case "release create":
		return releaseCreate(args)
	case "patch push":
		return patchPush(args)
	case "patch rollout":
		return patchUpdate(args, false)
	case "patch rollback":
		return patchUpdate(args, true)
	case "patch list":
		return patchList(args)
	case "help", "-h", "--help":
		fmt.Print(usage)
		return nil
	}
	return fmt.Errorf("unknown command %q\n\n%s", cmd, usage)
}

// pairs collects repeated ARCH=FILE flags.
type pairs map[string]string

func (p pairs) String() string { return fmt.Sprint(map[string]string(p)) }
func (p pairs) Set(v string) error {
	arch, file, ok := strings.Cut(v, "=")
	if !ok || arch == "" || file == "" {
		return errors.New("expected ARCH=FILE")
	}
	p[arch] = file
	return nil
}

// releaseFlags are the flags that identify one release.
type releaseFlags struct{ app, platform, version string }

func (r *releaseFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&r.app, "app", "", "app id")
	fs.StringVar(&r.platform, "platform", "", "android or ios")
	fs.StringVar(&r.version, "version", "", "release version, e.g. 1.4.2+57")
}

func (r *releaseFlags) path() (string, error) {
	if !protocol.ValidIdent(r.app) || !protocol.ValidIdent(r.platform) || !protocol.ValidVersion(r.version) {
		return "", errors.New("-app, -platform and -version are required")
	}
	return fmt.Sprintf("/v1/admin/apps/%s/releases/%s/%s", r.app, r.platform, url.PathEscape(r.version)), nil
}

func hashFile(path string) (sum string, size int64, err error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	size, err = io.Copy(h, f)
	return hex.EncodeToString(h.Sum(nil)), size, err
}

func keygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	out := fs.String("out", ".", "directory to write the key files to")
	if err := fs.Parse(args); err != nil {
		return err
	}
	privPath := filepath.Join(*out, "patchline_private.key")
	pubPath := filepath.Join(*out, "patchline_public.key")
	if _, err := os.Stat(privPath); err == nil {
		return fmt.Errorf("%s already exists; refusing to overwrite a signing key", privPath)
	}
	pub, priv, err := signing.GenerateKey()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(*out, 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(privPath, []byte(priv+"\n"), 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(pubPath, []byte(pub+"\n"), 0o644); err != nil {
		return err
	}
	fmt.Printf("private key: %s  (keep offline; it signs every patch)\npublic key:  %s  (embed in the app, register with `app create`)\n", privPath, pubPath)
	return nil
}

func appCreate(args []string) error {
	fs := flag.NewFlagSet("app create", flag.ContinueOnError)
	name := fs.String("name", "", "display name")
	pubFile := fs.String("public-key", "", "public key file from keygen")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *name == "" || *pubFile == "" {
		return errors.New("-name and -public-key are required")
	}
	pub, err := os.ReadFile(*pubFile)
	if err != nil {
		return err
	}
	return show("POST", "/v1/admin/apps", map[string]string{"name": *name, "public_key": strings.TrimSpace(string(pub))})
}

// appFlag parses the flags of a command that names one app, and returns the
// app's API path.
func appFlag(fs *flag.FlagSet, args []string) (string, error) {
	app := fs.String("app", "", "app id")
	if err := fs.Parse(args); err != nil {
		return "", err
	}
	if !protocol.ValidIdent(*app) {
		return "", errors.New("-app is required")
	}
	return "/v1/admin/apps/" + *app, nil
}

// appCommand calls one endpoint of an app and prints the answer.
func appCommand(args []string, method, suffix string) error {
	path, err := appFlag(flag.NewFlagSet("app", flag.ContinueOnError), args)
	if err != nil {
		return err
	}
	return show(method, path+suffix, nil)
}

func appRename(args []string) error {
	fs := flag.NewFlagSet("app rename", flag.ContinueOnError)
	name := fs.String("name", "", "new display name")
	path, err := appFlag(fs, args)
	if err != nil {
		return err
	}
	if *name == "" {
		return errors.New("-name is required")
	}
	return show("PATCH", path, map[string]string{"name": *name})
}

func appDelete(args []string) error {
	fs := flag.NewFlagSet("app delete", flag.ContinueOnError)
	name := fs.String("name", "", "the app's exact name, to confirm")
	path, err := appFlag(fs, args)
	if err != nil {
		return err
	}
	if *name == "" {
		return errors.New("-name is required: repeat the app's exact name to confirm the delete")
	}
	if err := call("DELETE", path+"?name="+url.QueryEscape(*name), nil, nil, nil); err != nil {
		return err
	}
	fmt.Println("deleted")
	return nil
}

func tokenCreate(args []string) error {
	fs := flag.NewFlagSet("token create", flag.ContinueOnError)
	name := fs.String("name", "", "what the token is for, e.g. \"ci\"")
	role := fs.String("role", "", "read, publish or admin")
	path, err := appFlag(fs, args)
	if err != nil {
		return err
	}
	if *name == "" || *role == "" {
		return errors.New("-name and -role are required")
	}
	var out struct{ ID, Name, Role, Token string }
	if err := call("POST", path+"/tokens", jsonBody(map[string]string{"name": *name, "role": *role}), nil, &out); err != nil {
		return err
	}
	fmt.Printf("id:    %s\nrole:  %s\ntoken: %s\n\nThe token is not stored and cannot be shown again. Use it as PATCHLINE_TOKEN.\n", out.ID, out.Role, out.Token)
	return nil
}

func tokenRevoke(args []string) error {
	fs := flag.NewFlagSet("token revoke", flag.ContinueOnError)
	id := fs.String("id", "", "token id from `token list`")
	path, err := appFlag(fs, args)
	if err != nil {
		return err
	}
	if !protocol.ValidIdent(*id) {
		return errors.New("-id is required")
	}
	if err := call("DELETE", path+"/tokens/"+*id, nil, nil, nil); err != nil {
		return err
	}
	fmt.Println("revoked")
	return nil
}

// fromBuild fills in what an APK or bundle can tell us: the platform, and
// the version unless the caller gave one.
func (r *releaseFlags) fromBuild(b *apk.Build) error {
	if r.platform == "" {
		r.platform = "android"
	}
	if r.platform != "android" {
		return errors.New("-apk is an Android build; -platform must be android")
	}
	if r.version == "" {
		r.version = b.Version
	}
	if r.version == "" {
		return errors.New("an App Bundle does not say its version here; pass -version NAME+CODE")
	}
	if b.Version != "" && r.version != b.Version {
		return fmt.Errorf("-version %s does not match the build, which is %s", r.version, b.Version)
	}
	return nil
}

func releaseCreate(args []string) error {
	fs := flag.NewFlagSet("release create", flag.ContinueOnError)
	var rf releaseFlags
	rf.register(fs)
	flutter := fs.String("flutter", "", "Flutter version the release was built with")
	apkFile := fs.String("apk", "", "the APK or App Bundle shipped to the store")
	hostDir := fs.String("bytecode-host", "", "host directory from `bytecode host`, for a build that takes bytecode patches")
	base := pairs{}
	fs.Var(base, "base", "ARCH=FILE of the artifact shipped in the store build (repeatable)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	hashes := map[string]string{}
	var fingerprint map[string]string
	if *apkFile != "" {
		if len(base) != 0 {
			return errors.New("use -apk or -base, not both")
		}
		build, err := apk.Open(*apkFile)
		if err != nil {
			return err
		}
		defer build.Close()
		if err := rf.fromBuild(build); err != nil {
			return err
		}
		for _, arch := range build.Arches() {
			_, sum, err := build.ReadLib(arch)
			if err != nil {
				return err
			}
			hashes[arch] = sum
		}
		fingerprint = build.Fingerprint
	}
	if *hostDir != "" {
		if len(base) != 0 || *apkFile != "" {
			return errors.New("use -bytecode-host alone, without -apk or -base")
		}
		host, err := bytecode.LoadHost(*hostDir)
		if err != nil {
			return err
		}
		if rf.platform == "" {
			return errors.New("-platform is required with -bytecode-host (ios or android)")
		}
		if rf.version == "" {
			rf.version = host.Version
		}
		// The "file" a bytecode patch replaces is the app's kernel: a patch
		// only fits the build it was compiled against.
		hashes[bytecode.Arch] = host.SHA256
		if *flutter == "" {
			*flutter = "engine " + host.Engine
		}
	}
	if _, err := rf.path(); err != nil {
		return err
	}
	for arch, file := range base {
		sum, _, err := hashFile(file)
		if err != nil {
			return err
		}
		hashes[arch] = sum
	}
	if len(hashes) == 0 {
		return errors.New("-apk FILE, -bytecode-host DIR or at least one -base ARCH=FILE is required")
	}
	return show("POST", "/v1/admin/apps/"+rf.app+"/releases", map[string]any{
		"version": rf.version, "platform": rf.platform, "flutter_version": *flutter, "base": hashes,
		"fingerprint": fingerprint,
	})
}

// artifact is one architecture's patched file, ready to sign and upload.
type artifact struct {
	arch, sum string
	size      int64
	open      func() (io.ReadCloser, error)
}

func patchPush(args []string) error {
	fs := flag.NewFlagSet("patch push", flag.ContinueOnError)
	var rf releaseFlags
	rf.register(fs)
	keyFile := fs.String("key", "", "private key file from keygen")
	percent := fs.Int("rollout", 0, "rollout percentage to publish at (0 = upload only)")
	apkFile := fs.String("apk", "", "an APK or App Bundle of the patched build")
	note := fs.String("note", "", "what this patch changes, for people reading the patch list")
	bytecodeFile := fs.String("bytecode", "", "a bytecode patch from `bytecode module`")
	allow := fs.Bool("allow-changes", false, "publish even though native code or assets differ from the release")
	arts := pairs{}
	fs.Var(arts, "artifact", "ARCH=FILE of the patched artifact (repeatable)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	sources := 0
	for _, given := range []bool{*apkFile != "", len(arts) != 0, *bytecodeFile != ""} {
		if given {
			sources++
		}
	}
	if *keyFile == "" || sources != 1 {
		return errors.New("-key and exactly one of -apk FILE, -bytecode FILE or -artifact ARCH=FILE are required")
	}
	if *percent < 0 || *percent > 100 {
		return errors.New("-rollout must be 0-100")
	}
	keyText, err := os.ReadFile(*keyFile)
	if err != nil {
		return err
	}
	priv, err := signing.ParsePrivateKey(string(keyText))
	if err != nil {
		return err
	}

	// Read and hash everything before reserving a patch number.
	var files []artifact
	var build *apk.Build
	if *apkFile != "" {
		if build, err = apk.Open(*apkFile); err != nil {
			return err
		}
		defer build.Close()
		if err := rf.fromBuild(build); err != nil {
			return err
		}
	}
	base, err := rf.path()
	if err != nil {
		return err
	}
	var release struct {
		Base        map[string]string `json:"base"`
		Fingerprint map[string]string `json:"fingerprint"`
	}
	if err := call("GET", base, nil, nil, &release); err != nil {
		return err
	}
	if build != nil {
		for _, arch := range build.Arches() {
			if _, ok := release.Base[arch]; !ok {
				fmt.Printf("skipping %s: the release was not registered with it\n", arch)
				continue
			}
			data, sum, err := build.ReadLib(arch)
			if err != nil {
				return err
			}
			files = append(files, artifact{arch, sum, int64(len(data)), func() (io.ReadCloser, error) {
				return io.NopCloser(bytes.NewReader(data)), nil
			}})
		}
		if err := checkCompatible(release.Fingerprint, build, files, *allow); err != nil {
			return err
		}
	}
	if *bytecodeFile != "" {
		compiledFor, err := bytecode.ModuleHost(*bytecodeFile)
		if err != nil {
			return err
		}
		want, ok := release.Base[bytecode.Arch]
		switch {
		case !ok:
			return errors.New("this release does not take bytecode patches; it was not registered with -bytecode-host")
		case compiledFor != want:
			return errors.New("refusing to publish: this patch was compiled against another build of the app, not the one registered as this release")
		}
		arts[bytecode.Arch] = *bytecodeFile
	}
	for arch, file := range arts {
		sum, size, err := hashFile(file)
		if err != nil {
			return err
		}
		files = append(files, artifact{arch, sum, size, func() (io.ReadCloser, error) { return os.Open(file) }})
	}
	changed := false
	for _, f := range files {
		// A bytecode patch is never the same file as the kernel it patches.
		if release.Base[f.arch] != f.sum {
			changed = true
		}
	}
	if len(files) == 0 || !changed {
		return errors.New("nothing to publish: the Dart code is identical to the release")
	}

	var created struct{ Number int }
	var noteBody io.Reader
	if *note != "" {
		noteBody = jsonBody(map[string]string{"note": *note})
	}
	if err := call("POST", base+"/patches", noteBody, nil, &created); err != nil {
		return err
	}
	patchPath := fmt.Sprintf("%s/patches/%d", base, created.Number)
	if err := upload(priv, rf, patchPath, created.Number, files, *percent); err != nil {
		// Do not leave a half-made patch behind. Its number stays used.
		if derr := call("DELETE", patchPath, nil, nil, nil); derr != nil {
			return fmt.Errorf("%w (and removing draft patch %d failed: %v)", err, created.Number, derr)
		}
		return err
	}
	fmt.Printf("patch %d created, rollout %d%%\n", created.Number, *percent)
	return nil
}

func upload(priv *signing.PrivateKey, rf releaseFlags, patchPath string, number int, files []artifact, percent int) error {
	for _, p := range files {
		sigs, err := signing.Sign(priv, protocol.SigningPayload(rf.app, rf.version, rf.platform, p.arch, number, p.sum, p.size))
		if err != nil {
			return err
		}
		body, err := p.open()
		if err != nil {
			return err
		}
		err = callSized("PUT", patchPath+"/artifacts/"+p.arch, body, p.size,
			map[string]string{
				protocol.HeaderSignatureEd25519: sigs.Ed25519,
				protocol.HeaderSignatureMLDSA65: sigs.MLDSA65,
				"X-Patchline-Format":            protocol.FormatFull,
			}, nil)
		body.Close()
		if err != nil {
			return fmt.Errorf("patch %d, %s: %w", number, p.arch, err)
		}
		fmt.Printf("uploaded %s  %d bytes  sha256 %s\n", p.arch, p.size, p.sum)
	}
	if percent > 0 {
		return call("PATCH", patchPath, jsonBody(map[string]int{"rollout_percent": percent}), nil, nil)
	}
	return nil
}

var partMeaning = map[string]string{
	apk.PartEngine: "the Flutter engine differs: this build used another Flutter version, and the patch cannot load",
	apk.PartNative: "a native library differs: a plugin or native dependency changed",
	apk.PartDex:    "Kotlin/Java code differs: a plugin or the Android host code changed",
	apk.PartAssets: "assets differ: an image, font or icon was added or changed (icons the release never used are missing from its font)",
}

// checkCompatible refuses a patch build that differs from its release in
// anything but the Dart code. A patch replaces only libapp.so, so the device
// would run the new Dart code against the old everything else.
func checkCompatible(release map[string]string, build *apk.Build, files []artifact, allow bool) error {
	if len(release) == 0 {
		fmt.Println("warning: the release was registered without -apk, so this build cannot be checked against it")
		return nil
	}
	var arches []string
	for _, f := range files {
		arches = append(arches, f.arch)
	}
	diffs := apk.Compare(release, build.Fingerprint, arches)
	if len(diffs) == 0 {
		return nil
	}
	fatal := false
	fmt.Fprintln(os.Stderr, "this build differs from the release in more than its Dart code:")
	for _, d := range diffs {
		fmt.Fprintf(os.Stderr, "  %-14s %s\n", d.Key, partMeaning[d.Part])
		fatal = fatal || d.Part == apk.PartEngine
	}
	switch {
	case fatal:
		return errors.New("refusing to publish: rebuild with the Flutter version the release was built with")
	case !allow:
		return errors.New("refusing to publish; ship these changes as a store release, or pass -allow-changes if the new Dart code does not depend on them")
	}
	fmt.Fprintln(os.Stderr, "publishing anyway (-allow-changes)")
	return nil
}

func patchUpdate(args []string, rollback bool) error {
	fs := flag.NewFlagSet("patch", flag.ContinueOnError)
	var rf releaseFlags
	rf.register(fs)
	number := fs.Int("number", 0, "patch number")
	percent := fs.Int("percent", -1, "rollout percentage")
	if err := fs.Parse(args); err != nil {
		return err
	}
	base, err := rf.path()
	if err != nil {
		return err
	}
	if *number < 1 {
		return errors.New("-number is required")
	}
	body := map[string]any{}
	if rollback {
		body["rolled_back"] = true
	} else {
		if *percent < 0 || *percent > 100 {
			return errors.New("-percent must be 0-100")
		}
		body["rollout_percent"] = *percent
	}
	return show("PATCH", fmt.Sprintf("%s/patches/%d", base, *number), body)
}

func patchList(args []string) error {
	fs := flag.NewFlagSet("patch list", flag.ContinueOnError)
	var rf releaseFlags
	rf.register(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	base, err := rf.path()
	if err != nil {
		return err
	}
	return show("GET", base+"/patches", nil)
}

func jsonBody(v any) io.Reader {
	b, _ := json.Marshal(v)
	return bytes.NewReader(b)
}

// show calls the API and prints the JSON answer.
func show(method, path string, body any) error {
	var r io.Reader
	if body != nil {
		r = jsonBody(body)
	}
	var out json.RawMessage
	if err := call(method, path, r, nil, &out); err != nil {
		return err
	}
	var pretty bytes.Buffer
	if json.Indent(&pretty, out, "", "  ") == nil {
		fmt.Println(pretty.String())
	}
	return nil
}

func call(method, path string, body io.Reader, headers map[string]string, out any) error {
	return callSized(method, path, body, -1, headers, out)
}

// callSized is call with a known body length, so an upload is not sent
// chunked.
func callSized(method, path string, body io.Reader, size int64, headers map[string]string, out any) error {
	server := strings.TrimRight(os.Getenv("PATCHLINE_SERVER"), "/")
	token := os.Getenv("PATCHLINE_TOKEN")
	if server == "" || token == "" {
		return errors.New("set PATCHLINE_SERVER and PATCHLINE_TOKEN")
	}
	req, err := http.NewRequest(method, server+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	if size >= 0 {
		req.ContentLength = size
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode >= 300 {
		var e struct{ Error string }
		if json.Unmarshal(data, &e) == nil && e.Error != "" {
			return fmt.Errorf("%s (HTTP %d)", e.Error, resp.StatusCode)
		}
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	if out != nil && len(data) > 0 {
		return json.Unmarshal(data, out)
	}
	return nil
}
