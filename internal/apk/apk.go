// Package apk reads what patchline needs out of an Android build: the
// compiled Dart library for each architecture, the app's version, and a
// fingerprint of everything a patch cannot change.
//
// It accepts an APK or an App Bundle (AAB). In a bundle the same files sit
// under a module directory ("base/lib/…" instead of "lib/…").
package apk

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"path"
	"sort"
	"strings"
)

// AppLibrary is the file a patch replaces.
const AppLibrary = "libapp.so"

// Fingerprint categories. A patch replaces only libapp.so, so a patch build
// must match the release it patches in every one of these.
const (
	PartEngine = "engine" // libflutter.so: a mismatch means the patch cannot load
	PartNative = "native" // other native libraries
	PartDex    = "dex"    // compiled Kotlin/Java, including plugins
	PartAssets = "assets" // Flutter assets, including tree-shaken icon fonts
)

// Parts lists the fingerprint categories in a fixed order.
var Parts = []string{PartEngine, PartNative, PartDex, PartAssets}

var abiArch = map[string]string{
	"arm64-v8a":   "arm64",
	"armeabi-v7a": "arm",
	"x86_64":      "x64",
	"x86":         "x86",
}

// Build is the result of reading an APK or AAB.
type Build struct {
	// Version is "versionName+versionCode", as the device reports it. Empty
	// for an AAB, whose manifest is in a different format.
	Version string
	Package string
	// Libs maps patchline's architecture name to the libapp.so entry.
	Libs map[string]*zip.File
	// Fingerprint maps "<part>" or "<part>/<arch>" to a digest.
	Fingerprint map[string]string

	closer io.Closer
}

func (b *Build) Close() error { return b.closer.Close() }

// Arches returns the architectures in the build, sorted.
func (b *Build) Arches() []string {
	out := make([]string, 0, len(b.Libs))
	for a := range b.Libs {
		out = append(out, a)
	}
	sort.Strings(out)
	return out
}

// ReadLib returns one architecture's libapp.so and its SHA-256.
func (b *Build) ReadLib(arch string) (data []byte, sum string, err error) {
	f, ok := b.Libs[arch]
	if !ok {
		return nil, "", fmt.Errorf("no %s for %s in this build", AppLibrary, arch)
	}
	rc, err := f.Open()
	if err != nil {
		return nil, "", err
	}
	defer rc.Close()
	data, err = io.ReadAll(rc)
	if err != nil {
		return nil, "", err
	}
	h := sha256.Sum256(data)
	return data, hex.EncodeToString(h[:]), nil
}

// Open reads the APK or AAB at file.
func Open(file string) (*Build, error) {
	zr, err := zip.OpenReader(file)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	b, err := read(&zr.Reader)
	if err != nil {
		zr.Close()
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	b.closer = zr
	return b, nil
}

func read(zr *zip.Reader) (*Build, error) {
	b := &Build{Libs: map[string]*zip.File{}, Fingerprint: map[string]string{}}
	// Digests of several files are combined as sha256 over sorted
	// "name\0filehash\n" lines.
	groups := map[string][]string{}
	add := func(key, name string, f *zip.File) error {
		sum, err := hashEntry(f)
		if err != nil {
			return err
		}
		groups[key] = append(groups[key], name+"\x00"+sum+"\n")
		return nil
	}
	var manifest *zip.File
	bundle := false
	for _, f := range zr.File {
		name := f.Name
		// In a bundle only the base module is considered; Flutter puts
		// everything there unless deferred components are used.
		if rest, ok := strings.CutPrefix(name, "base/"); ok {
			bundle = true
			name = rest
			switch {
			case name == "manifest/AndroidManifest.xml":
				continue
			case strings.HasPrefix(name, "dex/"):
				name = strings.TrimPrefix(name, "dex/")
			}
		} else if bundle || strings.Contains(name, "/") && !strings.HasPrefix(name, "lib/") && !strings.HasPrefix(name, "assets/") {
			continue
		}
		var err error
		switch {
		case name == "AndroidManifest.xml":
			manifest = f
		case strings.HasPrefix(name, "lib/"):
			parts := strings.Split(name, "/")
			if len(parts) != 3 {
				continue
			}
			arch, ok := abiArch[parts[1]]
			if !ok {
				arch = parts[1]
			}
			switch parts[2] {
			case AppLibrary:
				b.Libs[arch] = f
			case "libflutter.so":
				err = add(PartEngine+"/"+arch, parts[2], f)
			default:
				err = add(PartNative+"/"+arch, parts[2], f)
			}
		case strings.HasPrefix(name, "assets/flutter_assets/"):
			err = add(PartAssets, name, f)
		case path.Dir(name) == "." && strings.HasPrefix(name, "classes") && strings.HasSuffix(name, ".dex"):
			err = add(PartDex, name, f)
		}
		if err != nil {
			return nil, err
		}
	}
	if len(b.Libs) == 0 {
		return nil, errors.New("no lib/<abi>/libapp.so found; is this a release build of a Flutter app?")
	}
	for key, lines := range groups {
		sort.Strings(lines)
		h := sha256.New()
		for _, l := range lines {
			io.WriteString(h, l)
		}
		b.Fingerprint[key] = hex.EncodeToString(h.Sum(nil))
	}
	if manifest != nil {
		rc, err := manifest.Open()
		if err != nil {
			return nil, err
		}
		data, err := io.ReadAll(rc)
		rc.Close()
		if err != nil {
			return nil, err
		}
		m, err := parseManifest(data)
		if err != nil {
			return nil, fmt.Errorf("AndroidManifest.xml: %w", err)
		}
		b.Package = m.pkg
		b.Version = fmt.Sprintf("%s+%d", m.versionName, m.versionCode)
	}
	return b, nil
}

func hashEntry(f *zip.File) (string, error) {
	rc, err := f.Open()
	if err != nil {
		return "", err
	}
	defer rc.Close()
	h := sha256.New()
	if _, err := io.Copy(h, rc); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Difference is one way a patch build departs from its release.
type Difference struct {
	Part string // one of the Part constants
	Key  string // the fingerprint key, e.g. "engine/arm64"
}

// Compare lists the fingerprint keys on which a patch build differs from the
// release. Only architectures present in the patch are compared.
func Compare(release, patch map[string]string, arches []string) []Difference {
	want := map[string]bool{}
	for _, a := range arches {
		want[a] = true
	}
	keys := map[string]bool{}
	for k := range release {
		keys[k] = true
	}
	for k := range patch {
		keys[k] = true
	}
	var out []Difference
	for k := range keys {
		part, arch, perArch := strings.Cut(k, "/")
		if perArch && !want[arch] {
			continue
		}
		if release[k] != patch[k] {
			out = append(out, Difference{Part: part, Key: k})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}
