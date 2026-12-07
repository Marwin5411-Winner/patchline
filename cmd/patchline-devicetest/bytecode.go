package main

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"patchline/internal/bytecode"
)

// With -bytecode the same life cycle is run with bytecode patches: the app is
// built on the engine that has Dart's interpreter, and a patch is a new copy
// of the app's Dart code that the interpreter runs. This is the only kind of
// patch iOS allows, and an Android device runs the very same Dart code for
// it, so this is how the iOS path is tested without an iPhone.

var bytecodeArch = map[string]string{"arm64-v8a": "arm64", "x86_64": "x64"}

// prepareBytecode makes a private copy of the example app. The copy is built
// with another Flutter than the one on PATH, and the two must not share
// .dart_tool; the copy also lets the test change the version in pubspec.yaml.
func (t *tester) prepareBytecode() error {
	if bytecodeArch[t.abi] == "" {
		return fmt.Errorf("no interpreter engine is published for ABI %q", t.abi)
	}
	flutter := t.flutter
	if flutter == "" {
		flutter = os.Getenv("PATCHLINE_FLUTTER")
	}
	var err error
	if t.chain, err = bytecode.New(flutter, os.Getenv("PATCHLINE_CACHE")); err != nil {
		return err
	}
	t.chain.Log = os.Stderr
	if t.reuse != "" {
		t.host, err = bytecode.LoadHost(filepath.Join(t.reuse, "host-v1"))
		return err
	}

	example, err := filepath.Abs(t.example)
	if err != nil {
		return err
	}
	t.src = filepath.Join(t.work, "app")
	skip := map[string]bool{"build": true, ".dart_tool": true, ".gradle": true, ".idea": true}
	err = filepath.WalkDir(example, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(example, path)
		dst := filepath.Join(t.src, rel)
		if d.IsDir() {
			if skip[d.Name()] {
				return filepath.SkipDir
			}
			return os.MkdirAll(dst, 0o755)
		}
		if d.Name() == "pubspec.lock" || d.Name() == "local.properties" {
			return nil
		}
		return copyFile(path, dst)
	})
	if err != nil {
		return err
	}
	// The copy lives elsewhere, so its path dependencies must be absolute.
	return t.editPubspec(func(s string) string {
		s = strings.Replace(s, "path: ../../dynamic_modules", "path: "+filepath.ToSlash(filepath.Join(example, "..", "..", "dynamic_modules")), 1)
		return strings.Replace(s, "path: ../", "path: "+filepath.ToSlash(filepath.Join(example, "..")), 1)
	})
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

func (t *tester) editPubspec(edit func(string) string) error {
	path := filepath.Join(t.src, "pubspec.yaml")
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return os.WriteFile(path, []byte(edit(string(b))), 0o644)
}

var buildNumberRE = regexp.MustCompile(`(?m)^(version: *[0-9.]+)\+[0-9]+`)

func (t *tester) bytecodeDefines(label string, broken bool) []string {
	return []string{
		fmt.Sprintf("PL_SERVER=http://127.0.0.1:%d", t.port),
		"PL_APP_ID=" + t.appID,
		"PL_PUBLIC_KEY=" + t.pubText,
		"PL_LABEL=" + label,
		fmt.Sprintf("PL_BROKEN=%v", broken),
		"PL_BYTECODE=true",
	}
}

// buildBytecode builds either a store build (v1, v4: a whole APK on the
// interpreter engine) or a patch for the v1 build (anything else).
func (t *tester) buildBytecode(name, label string, broken bool, buildNumber int) (string, error) {
	storeBuild := name == "v1" || name == "v4"
	ext := ".bytecode"
	if storeBuild {
		ext = ".apk"
	}
	if t.reuse != "" {
		out := filepath.Join(t.reuse, name+ext)
		_, err := os.Stat(out)
		return out, err
	}
	out := filepath.Join(t.work, name+ext)
	fmt.Printf("  building %s …\n", name)
	defines := t.bytecodeDefines(label, broken)
	if !storeBuild {
		if t.host == nil {
			return "", errors.New("no store build to compile the patch against")
		}
		return out, t.chain.BuildModule(t.host, t.src, out, defines)
	}
	err := t.editPubspec(func(s string) string {
		return buildNumberRE.ReplaceAllString(s, fmt.Sprintf("${1}+%d", buildNumber))
	})
	if err != nil {
		return "", err
	}
	host, err := t.chain.BuildHost(t.src, filepath.Join(t.work, "host-"+name), defines)
	if err != nil {
		return "", err
	}
	if name == "v1" {
		t.host = host
	}
	return out, t.chain.AndroidAPK(host, t.src, bytecodeArch[t.abi], out)
}
