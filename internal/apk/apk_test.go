package apk

import (
	"archive/zip"
	"bytes"
	"os"
	"testing"
)

func TestParseManifest(t *testing.T) {
	data, err := os.ReadFile("testdata/AndroidManifest.xml")
	if err != nil {
		t.Fatal(err)
	}
	m, err := parseManifest(data)
	if err != nil {
		t.Fatal(err)
	}
	if m.pkg != "dev.patchline.plhost" || m.versionName != "1.0.0" || m.versionCode != 1 {
		t.Fatalf("got %+v", m)
	}
}

func TestParseManifestRejectsGarbage(t *testing.T) {
	data, _ := os.ReadFile("testdata/AndroidManifest.xml")
	for _, bad := range [][]byte{nil, []byte("<manifest/>"), data[:len(data)/2], data[:40]} {
		if _, err := parseManifest(bad); err == nil {
			t.Fatalf("accepted %d bytes of garbage", len(bad))
		}
	}
}

func makeZip(t *testing.T, files map[string]string) *zip.Reader {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for name, body := range files {
		f, err := w.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		f.Write([]byte(body))
	}
	w.Close()
	r, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func apkFiles() map[string]string {
	return map[string]string{
		"lib/arm64-v8a/libapp.so":                 "dart-arm64",
		"lib/arm64-v8a/libflutter.so":             "engine-arm64",
		"lib/x86_64/libapp.so":                    "dart-x64",
		"lib/x86_64/libflutter.so":                "engine-x64",
		"lib/x86_64/libsqlite3.so":                "sqlite",
		"classes.dex":                             "dex",
		"assets/flutter_assets/AssetManifest.bin": "assets",
		"res/drawable/icon.png":                   "ignored",
	}
}

func TestReadAndCompare(t *testing.T) {
	release, err := read(makeZip(t, apkFiles()))
	if err != nil {
		t.Fatal(err)
	}
	if got := release.Arches(); len(got) != 2 || got[0] != "arm64" || got[1] != "x64" {
		t.Fatalf("arches %v", got)
	}
	_, sum, err := release.ReadLib("arm64")
	if err != nil || len(sum) != 64 {
		t.Fatalf("ReadLib: %v %q", err, sum)
	}

	// Only the Dart code changed: nothing to report.
	files := apkFiles()
	files["lib/arm64-v8a/libapp.so"] = "dart-arm64-v2"
	files["res/drawable/icon.png"] = "still ignored"
	same, _ := read(makeZip(t, files))
	if d := Compare(release.Fingerprint, same.Fingerprint, same.Arches()); len(d) != 0 {
		t.Fatalf("unexpected differences %v", d)
	}

	files["lib/arm64-v8a/libflutter.so"] = "another engine"
	files["assets/flutter_assets/fonts/MaterialIcons.otf"] = "new icon"
	delete(files, "lib/x86_64/libsqlite3.so")
	changed, _ := read(makeZip(t, files))
	got := map[string]bool{}
	for _, d := range Compare(release.Fingerprint, changed.Fingerprint, changed.Arches()) {
		got[d.Key] = true
	}
	for _, key := range []string{"engine/arm64", "assets", "native/x64"} {
		if !got[key] {
			t.Errorf("missing difference %q in %v", key, got)
		}
	}
	if got["engine/x64"] || got["dex"] {
		t.Errorf("reported an unchanged part: %v", got)
	}
	// An architecture the patch does not ship is not compared.
	if d := Compare(release.Fingerprint, changed.Fingerprint, []string{"x64"}); len(d) != 2 {
		t.Errorf("want assets and native/x64 only, got %v", d)
	}
}

func TestBundleLayout(t *testing.T) {
	b, err := read(makeZip(t, map[string]string{
		"BundleConfig.pb":                      "x",
		"base/lib/arm64-v8a/libapp.so":         "dart",
		"base/lib/arm64-v8a/libflutter.so":     "engine",
		"base/dex/classes.dex":                 "dex",
		"base/manifest/AndroidManifest.xml":    "proto, not parsed",
		"base/assets/flutter_assets/NOTICES.Z": "a",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if b.Version != "" || len(b.Libs) != 1 || b.Fingerprint["engine/arm64"] == "" || b.Fingerprint["dex"] == "" || b.Fingerprint["assets"] == "" {
		t.Fatalf("got version %q libs %d fingerprint %v", b.Version, len(b.Libs), b.Fingerprint)
	}
	// A bundle and an APK of the same build must fingerprint the same.
	a, _ := read(makeZip(t, map[string]string{
		"lib/arm64-v8a/libapp.so":         "dart",
		"lib/arm64-v8a/libflutter.so":     "engine",
		"classes.dex":                     "dex",
		"assets/flutter_assets/NOTICES.Z": "a",
	}))
	if d := Compare(a.Fingerprint, b.Fingerprint, []string{"arm64"}); len(d) != 0 {
		t.Fatalf("apk and bundle differ: %v", d)
	}
}

func TestNotAFlutterBuild(t *testing.T) {
	if _, err := read(makeZip(t, map[string]string{"classes.dex": "x"})); err == nil {
		t.Fatal("accepted a build with no libapp.so")
	}
}
