package bytecode

import (
	"archive/zip"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
)

var androidABI = map[string]string{"x64": "x86_64", "arm64": "arm64-v8a"}

// AndroidAPK builds a release APK of the app at appDir that runs on the
// interpreter engine, for one architecture ("x64" or "arm64"), and writes it
// to out signed with the Android debug key.
//
// Flutter has no switch for this engine, so the APK is assembled here: an
// ordinary release build supplies everything but the two native libraries,
// which are replaced by the interpreter engine and by a snapshot of the app
// compiled for it. On iOS the same thing is done by pointing Flutter at the
// interpreter engine; this path exists so the mechanism can be exercised on
// Android, where a device is easier to come by.
func (t *Toolchain) AndroidAPK(host *Host, appDir, arch, out string) error {
	abi, ok := androidABI[arch]
	if !ok {
		return fmt.Errorf("unsupported architecture %q (x64 or arm64)", arch)
	}
	appDir, err := filepath.Abs(appDir)
	if err != nil {
		return err
	}
	if out, err = filepath.Abs(out); err != nil {
		return err
	}
	work, err := os.MkdirTemp("", "patchline-apk-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)

	t.logf("compiling the app ahead of time")
	aot := filepath.Join(work, "app.dill")
	flags := append(defineFlags(host.Version, host.Defines),
		"--delete-tostring-package-uri=dart:ui", "--delete-tostring-package-uri=package:flutter",
		"--aot", "--tfa", "--target-os", "android", "--dynamic-interface", slash(host.Interface()))
	if err := t.kernel(appDir, host.Package, aot, flags...); err != nil {
		return err
	}
	libapp := filepath.Join(work, "libapp.so")
	if err := t.genSnapshot(arch, work, "app.dill", "libapp.so"); err != nil {
		return err
	}

	t.logf("building the rest of the APK with flutter")
	// This Flutter is newer than the one most apps are set up for; its check
	// of the Gradle plugin version is not what is being built here.
	args := []string{"build", "apk", "--release", "--target-platform", "android-" + arch, "--android-skip-build-dependency-validation"}
	for _, d := range host.Defines {
		args = append(args, "--dart-define="+d)
	}
	if err := run(appDir, t.flutterCmd(), args...); err != nil {
		return err
	}
	shell := filepath.Join(appDir, "build", "app", "outputs", "flutter-apk", "app-release.apk")

	engineZip, err := t.Artifact("android-" + arch + "-release-ddm/artifacts.zip")
	if err != nil {
		return err
	}
	jar := filepath.Join(work, "flutter.jar")
	if err := extract(engineZip, "flutter.jar", jar); err != nil {
		return err
	}
	libflutter := filepath.Join(work, "libflutter.so")
	if err := extract(jar, "lib/"+abi+"/libflutter.so", libflutter); err != nil {
		return err
	}
	sdk, err := androidSDK()
	if err != nil {
		return err
	}
	// The published engine carries its debug symbols (about 170 MB); Gradle
	// strips them in an ordinary build.
	if strip := newest(filepath.Join(sdk, "ndk", "*", "toolchains", "llvm", "prebuilt", "*", "bin", exe("llvm-strip"))); strip != "" {
		if err := run(work, strip, "--strip-unneeded", libflutter); err != nil {
			return err
		}
	} else {
		t.logf("warning: no NDK found, so the engine is not stripped and the APK is very large")
	}

	unsigned := filepath.Join(work, "unsigned.apk")
	if err := replaceInZip(shell, unsigned, map[string]string{
		"lib/" + abi + "/libflutter.so": libflutter,
		"lib/" + abi + "/libapp.so":     libapp,
	}); err != nil {
		return err
	}
	tools := newest(filepath.Join(sdk, "build-tools", "*"))
	if tools == "" {
		return errors.New("no Android build-tools found")
	}
	if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
		return err
	}
	os.Remove(out)
	if err := run(work, filepath.Join(tools, exe("zipalign")), "-P", "16", "-f", "4", unsigned, out); err != nil {
		return err
	}
	home, _ := os.UserHomeDir()
	signer := filepath.Join(tools, "apksigner")
	if runtime.GOOS == "windows" {
		signer += ".bat"
	}
	if err := run(work, signer, "sign", "--ks", filepath.Join(home, ".android", "debug.keystore"), "--ks-pass", "pass:android", out); err != nil {
		return err
	}
	os.Remove(out + ".idsig")
	return nil
}

// genSnapshot runs the interpreter engine's gen_snapshot on dir/in, writing
// dir/out. Google publishes that binary for Linux x64 only, so on other
// hosts it runs in Docker.
func (t *Toolchain) genSnapshot(arch, dir, in, out string) error {
	archive, err := t.Artifact("android-" + arch + "-release-ddm/linux-x64.zip")
	if err != nil {
		return err
	}
	binDir := filepath.Join(filepath.Dir(archive), "linux-x64")
	bin := filepath.Join(binDir, "gen_snapshot")
	if _, err := os.Stat(bin); err != nil {
		if err := extract(archive, "gen_snapshot", bin); err != nil {
			return err
		}
	}
	flags := []string{"--deterministic", "--snapshot_kind=app-aot-elf", "--strip"}
	if runtime.GOOS == "linux" && runtime.GOARCH == "amd64" {
		return run(dir, bin, append(flags, "--elf="+filepath.Join(dir, out), filepath.Join(dir, in))...)
	}
	if _, err := exec.LookPath("docker"); err != nil {
		return errors.New("the interpreter engine's gen_snapshot is a Linux x64 program; on this host it needs Docker, which was not found")
	}
	t.logf("running gen_snapshot in Docker")
	script := "cp /tools/gen_snapshot /tmp/gs && chmod +x /tmp/gs && /tmp/gs " + strings.Join(flags, " ") + " --elf=/work/" + out + " /work/" + in
	return run(dir, "docker", "run", "--rm", "--platform", "linux/amd64",
		"-v", binDir+":/tools:ro", "-v", dir+":/work", "ubuntu:24.04", "sh", "-c", script)
}

func androidSDK() (string, error) {
	candidates := []string{os.Getenv("ANDROID_HOME"), os.Getenv("ANDROID_SDK_ROOT")}
	if local := os.Getenv("LOCALAPPDATA"); local != "" {
		candidates = append(candidates, filepath.Join(local, "Android", "Sdk"))
	}
	if home, err := os.UserHomeDir(); err == nil {
		candidates = append(candidates, filepath.Join(home, "Library", "Android", "sdk"), filepath.Join(home, "Android", "Sdk"))
	}
	for _, c := range candidates {
		if c == "" {
			continue
		}
		if _, err := os.Stat(filepath.Join(c, "build-tools")); err == nil {
			return c, nil
		}
	}
	return "", errors.New("Android SDK not found (set ANDROID_HOME)")
}

// newest returns the last match of a glob in version order, or "".
func newest(pattern string) string {
	matches, _ := filepath.Glob(pattern)
	if len(matches) == 0 {
		return ""
	}
	sort.Slice(matches, func(i, j int) bool { return versionLess(matches[i], matches[j]) })
	return matches[len(matches)-1]
}

func versionLess(a, b string) bool {
	as, bs := strings.FieldsFunc(a, notDigit), strings.FieldsFunc(b, notDigit)
	for i := 0; i < len(as) && i < len(bs); i++ {
		if len(as[i]) != len(bs[i]) {
			return len(as[i]) < len(bs[i])
		}
		if as[i] != bs[i] {
			return as[i] < bs[i]
		}
	}
	return len(as) < len(bs)
}

func notDigit(r rune) bool { return r < '0' || r > '9' }

// replaceInZip copies the archive src to dst, replacing the named entries
// with the given files (stored uncompressed, as Android wants native
// libraries) and dropping the old signature.
func replaceInZip(src, dst string, replace map[string]string) error {
	zr, err := zip.OpenReader(src)
	if err != nil {
		return err
	}
	defer zr.Close()
	f, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer f.Close()
	zw := zip.NewWriter(f)
	for _, e := range zr.File {
		if _, ok := replace[e.Name]; ok {
			continue
		}
		if strings.HasPrefix(e.Name, "META-INF/") && (strings.HasSuffix(e.Name, ".SF") || strings.HasSuffix(e.Name, ".RSA") || strings.HasSuffix(e.Name, ".MF")) {
			continue
		}
		w, err := zw.CreateRaw(&e.FileHeader)
		if err != nil {
			return err
		}
		r, err := e.OpenRaw()
		if err != nil {
			return err
		}
		if _, err := io.Copy(w, r); err != nil {
			return err
		}
	}
	names := make([]string, 0, len(replace))
	for name := range replace {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		w, err := zw.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Store})
		if err != nil {
			return err
		}
		in, err := os.Open(replace[name])
		if err != nil {
			return err
		}
		_, err = io.Copy(w, in)
		in.Close()
		if err != nil {
			return err
		}
	}
	if err := zw.Close(); err != nil {
		return err
	}
	return f.Close()
}
