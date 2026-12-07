// patchline-devicetest runs the whole patch life cycle on one attached
// Android device or emulator and reports what passed.
//
// It builds the example app several times, starts a patch server inside this
// process, makes it reachable from the device with `adb reverse`, and then
// drives the app with adb, reading one line of JSON the app logs per launch.
// Because the server is in-process, it can also behave like a hostile server
// and check that the device refuses what it is sent.
//
// Run it from the repository root:
//
//	go run ./cmd/patchline-devicetest
//
// Needs adb and flutter on PATH and exactly one device (or -serial).
package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"patchline/internal/apk"
	"patchline/internal/bytecode"
	"patchline/internal/protocol"
	"patchline/internal/server"
	"patchline/internal/signing"
	"patchline/internal/store"
)

const (
	pkg      = "dev.patchline.patchline_example"
	activity = pkg + "/.MainActivity"
	logTag   = "PLTEST "
	// Launches of a patch without a good-launch report before the device
	// gives up on it. Must match PatchStore.MAX_BOOT_ATTEMPTS.
	maxBootAttempts = 3
)

var targetPlatform = map[string]string{
	"arm64-v8a":   "android-arm64",
	"armeabi-v7a": "android-arm",
	"x86_64":      "android-x64",
}

func main() {
	t := &tester{}
	flag.StringVar(&t.example, "example", "sdk/flutter/example", "path to the example app")
	flag.StringVar(&t.serial, "serial", "", "adb serial of the device (needed if several are attached)")
	flag.IntVar(&t.port, "port", 8765, "local port for the test server")
	flag.BoolVar(&t.keep, "keep", false, "leave the app installed and keep the builds afterwards")
	flag.StringVar(&t.reuse, "reuse-builds", "", "directory of APKs from an earlier run to reuse instead of building")
	flag.BoolVar(&t.bytecode, "bytecode", false, "test bytecode patches (the kind iOS takes) on the interpreter engine")
	flag.StringVar(&t.flutter, "flutter", "", "with -bytecode: the Flutter SDK to build with (default $PATCHLINE_FLUTTER)")
	flag.Parse()

	err := t.run()
	t.cleanup()
	t.summary()
	if err != nil {
		fmt.Fprintln(os.Stderr, "\nstopped early:", err)
		os.Exit(2)
	}
	if t.failed > 0 {
		os.Exit(1)
	}
}

type result struct {
	name, detail string
	ok           bool
}

type tester struct {
	example, serial, reuse string
	port                   int
	keep                   bool

	bytecode bool
	flutter  string
	chain    *bytecode.Toolchain
	host     *bytecode.Host // the v1 store build, with -bytecode
	src      string         // private copy of the example app, with -bytecode

	work     string
	abi      string
	arch     string
	token    string
	appID    string
	priv     *signing.PrivateKey
	pubText  string
	attacker *signing.PrivateKey
	version  string // release version of the store build
	tamper   atomic.Value
	http     *http.Server
	reversed bool
	section  string

	results []result
	failed  int
}

// --- reporting ---

func (t *tester) begin(section string) {
	t.section = section
	fmt.Printf("\n== %s\n", section)
}

func (t *tester) check(name string, ok bool, detail string) {
	mark := "PASS"
	if !ok {
		mark = "FAIL"
		t.failed++
	}
	fmt.Printf("  %s  %s", mark, name)
	if !ok && detail != "" {
		fmt.Printf("  (%s)", detail)
	}
	fmt.Println()
	t.results = append(t.results, result{t.section + ": " + name, detail, ok})
}

func (t *tester) summary() {
	fmt.Printf("\n%d checks, %d failed", len(t.results), t.failed)
	if t.abi != "" {
		fmt.Printf("  (device ABI %s)", t.abi)
	}
	fmt.Println()
	for _, r := range t.results {
		if !r.ok {
			fmt.Printf("  FAIL  %s  %s\n", r.name, r.detail)
		}
	}
}

// --- adb and flutter ---

func (t *tester) adb(args ...string) (string, error) {
	if t.serial != "" {
		args = append([]string{"-s", t.serial}, args...)
	}
	// The adb server occasionally restarts under us; that is not a test result.
	for attempt := 1; ; attempt++ {
		out, err := exec.Command("adb", args...).CombinedOutput()
		if err == nil {
			return string(out), nil
		}
		lost := bytes.Contains(out, []byte("daemon")) || bytes.Contains(out, []byte("offline")) || bytes.Contains(out, []byte("cannot connect"))
		if !lost || attempt == 4 {
			return string(out), fmt.Errorf("adb %s: %v: %s", strings.Join(args, " "), err, bytes.TrimSpace(out))
		}
		time.Sleep(3 * time.Second)
	}
}

// launch is what the app reported about one start.
type launch struct {
	Label   string `json:"label"`
	Running int    `json:"running"`
	Status  string `json:"status"`
	Error   string `json:"error"`
}

func (l launch) String() string {
	s := fmt.Sprintf("label=%q running=%d status=%s", l.Label, l.Running, l.Status)
	if l.Error != "" {
		s += " error=" + l.Error
	}
	return s
}

// start kills the app, starts it again and waits for its report.
func (t *tester) start() (launch, error) {
	l, reported, err := t.startWithin(60 * time.Second)
	if err == nil && !reported {
		err = errors.New("the app did not report within 60 s (crash at start-up? check `adb logcat`)")
	}
	return l, err
}

// startWithin is start for a launch that may die before it reports.
func (t *tester) startWithin(wait time.Duration) (l launch, reported bool, err error) {
	if l, err = t.startOnce(wait); errors.Is(err, errNoReport) {
		fmt.Println("     launch: no report (the app died)")
		return l, false, nil
	}
	return l, err == nil, err
}

var errNoReport = errors.New("no report")

func (t *tester) startOnce(wait time.Duration) (launch, error) {
	var l launch
	if _, err := t.adb("shell", "am", "force-stop", pkg); err != nil {
		return l, err
	}
	if _, err := t.adb("logcat", "-c"); err != nil {
		return l, err
	}
	if _, err := t.adb("shell", "am", "start", "-n", activity); err != nil {
		return l, err
	}
	deadline := time.Now().Add(wait)
	for time.Now().Before(deadline) {
		time.Sleep(500 * time.Millisecond)
		out, err := t.adb("logcat", "-d", "-s", "flutter:V")
		if err != nil {
			return l, err
		}
		if i := strings.LastIndex(out, logTag); i >= 0 {
			line, _, _ := strings.Cut(out[i+len(logTag):], "\n")
			if err := json.Unmarshal([]byte(strings.TrimSpace(line)), &l); err != nil {
				return l, fmt.Errorf("unreadable report %q: %v", line, err)
			}
			fmt.Printf("     launch: %s\n", l)
			return l, nil
		}
	}
	return l, errNoReport
}

// build makes one release APK of the example app and returns its path.
func (t *tester) build(name, label string, broken bool, buildNumber int) (string, error) {
	if t.bytecode {
		return t.buildBytecode(name, label, broken, buildNumber)
	}
	out := filepath.Join(t.work, name+".apk")
	if t.reuse != "" {
		out = filepath.Join(t.reuse, name+".apk")
		if _, err := os.Stat(out); err != nil {
			return "", err
		}
		return out, nil
	}
	fmt.Printf("  building %s …\n", name)
	defines, _ := json.Marshal(map[string]any{
		"PL_SERVER":     fmt.Sprintf("http://127.0.0.1:%d", t.port),
		"PL_APP_ID":     t.appID,
		"PL_PUBLIC_KEY": t.pubText,
		"PL_LABEL":      label,
		"PL_BROKEN":     broken,
	})
	definesFile := filepath.Join(t.work, name+".defines.json")
	if err := os.WriteFile(definesFile, defines, 0o600); err != nil {
		return "", err
	}
	cmd := exec.Command("flutter", "build", "apk", "--release",
		"--target-platform", targetPlatform[t.abi],
		"--build-number", fmt.Sprint(buildNumber),
		"--dart-define-from-file", definesFile)
	cmd.Dir = t.example
	if b, err := cmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("flutter build failed: %v\n%s", err, b)
	}
	built := filepath.Join(t.example, "build", "app", "outputs", "flutter-apk", "app-release.apk")
	data, err := os.ReadFile(built)
	if err != nil {
		return "", err
	}
	return out, os.WriteFile(out, data, 0o600)
}

// --- the server, and the ways it can misbehave ---

func (t *tester) mode() string {
	s, _ := t.tamper.Load().(string)
	return s
}

func flipBase64(s string) string {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) == 0 {
		return s
	}
	b[len(b)/2] ^= 0x01
	return base64.StdEncoding.EncodeToString(b)
}

// hostile wraps the real server and, depending on the mode, alters what a
// device is told or sent. The real server never does any of this; a device
// must cope with one that does.
func (t *tester) hostile(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mode := t.mode()
		isCheck := r.URL.Path == "/v1/patches/check"
		isBlob := strings.HasPrefix(r.URL.Path, "/v1/blobs/")
		if mode == "" || !(isCheck || (isBlob && mode == "corrupt-download")) {
			next.ServeHTTP(w, r)
			return
		}
		reqBody, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(reqBody))
		rec := httptest.NewRecorder()
		next.ServeHTTP(rec, r)
		body := rec.Body.Bytes()

		if isBlob {
			if len(body) > 0 {
				body[len(body)/2] ^= 0x01
			}
		} else {
			var resp protocol.CheckResponse
			var req protocol.CheckRequest
			if json.Unmarshal(body, &resp) == nil && resp.Patch != nil && json.Unmarshal(reqBody, &req) == nil {
				p := resp.Patch
				switch mode {
				case "bad-ed25519":
					p.Signatures.Ed25519 = flipBase64(p.Signatures.Ed25519)
				case "bad-mldsa65":
					p.Signatures.MLDSA65 = flipBase64(p.Signatures.MLDSA65)
				case "missing-mldsa65":
					p.Signatures.MLDSA65 = ""
				case "other-number":
					// A genuine signature, but for a different patch number.
					p.Number += 10
				case "other-key":
					// Correctly signed, by a key the app does not trust.
					payload := protocol.SigningPayload(req.AppID, req.ReleaseVersion, req.Platform, req.Arch, p.Number, p.SHA256, p.Size)
					p.Signatures, _ = signing.Sign(t.attacker, payload)
				case "ed25519-only-forged":
					// One half genuine, the other made with another key: what
					// someone who had broken just one of the two schemes could do.
					payload := protocol.SigningPayload(req.AppID, req.ReleaseVersion, req.Platform, req.Arch, p.Number, p.SHA256, p.Size)
					forged, _ := signing.Sign(t.attacker, payload)
					p.Signatures.Ed25519 = forged.Ed25519
				case "mldsa65-only-forged":
					payload := protocol.SigningPayload(req.AppID, req.ReleaseVersion, req.Platform, req.Arch, p.Number, p.SHA256, p.Size)
					forged, _ := signing.Sign(t.attacker, payload)
					p.Signatures.MLDSA65 = forged.MLDSA65
				}
				body, _ = json.Marshal(resp)
			}
		}
		for k, v := range rec.Header() {
			if k != "Content-Length" {
				w.Header()[k] = v
			}
		}
		w.WriteHeader(rec.Code)
		w.Write(body)
	})
}

func (t *tester) api(method, path string, body io.Reader, headers map[string]string, out any) error {
	req, err := http.NewRequest(method, fmt.Sprintf("http://127.0.0.1:%d%s", t.port, path), body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+t.token)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		return fmt.Errorf("%s %s: HTTP %d: %s", method, path, resp.StatusCode, bytes.TrimSpace(data))
	}
	if out != nil {
		return json.Unmarshal(data, out)
	}
	return nil
}

func jsonBody(v any) io.Reader {
	b, _ := json.Marshal(v)
	return bytes.NewReader(b)
}

func (t *tester) releasePath() string {
	return fmt.Sprintf("/v1/admin/apps/%s/releases/android/%s", t.appID, url.PathEscape(t.version))
}

// push publishes a build's Dart code as the next patch, the way the CLI
// does, and returns its number. file is an APK, or with -bytecode the patch
// itself.
func (t *tester) push(file string, percent int) (int, error) {
	var data []byte
	var sum string
	if t.bytecode {
		var err error
		if data, err = os.ReadFile(file); err != nil {
			return 0, err
		}
		digest := sha256.Sum256(data)
		sum = hex.EncodeToString(digest[:])
	} else {
		build, err := apk.Open(file)
		if err != nil {
			return 0, err
		}
		defer build.Close()
		if data, sum, err = build.ReadLib(t.arch); err != nil {
			return 0, err
		}
	}
	var created struct{ Number int }
	if err := t.api("POST", t.releasePath()+"/patches", nil, nil, &created); err != nil {
		return 0, err
	}
	payload := protocol.SigningPayload(t.appID, t.version, "android", t.arch, created.Number, sum, int64(len(data)))
	sigs, err := signing.Sign(t.priv, payload)
	if err != nil {
		return 0, err
	}
	path := fmt.Sprintf("%s/patches/%d", t.releasePath(), created.Number)
	err = t.api("PUT", path+"/artifacts/"+t.arch, bytes.NewReader(data), map[string]string{
		protocol.HeaderSignatureEd25519: sigs.Ed25519,
		protocol.HeaderSignatureMLDSA65: sigs.MLDSA65,
	}, nil)
	if err != nil {
		return 0, err
	}
	if percent > 0 {
		err = t.api("PATCH", path, jsonBody(map[string]int{"rollout_percent": percent}), nil, nil)
	}
	fmt.Printf("  published patch %d at %d%%\n", created.Number, percent)
	return created.Number, err
}

func (t *tester) events(number int) map[string]int64 {
	var patches []struct {
		Number int
		Events map[string]int64
	}
	t.api("GET", t.releasePath()+"/patches", nil, nil, &patches)
	for _, p := range patches {
		if p.Number == number {
			return p.Events
		}
	}
	return nil
}

// --- the run ---

func (t *tester) cleanup() {
	if t.http != nil {
		t.http.Close()
	}
	if t.reversed {
		t.adb("reverse", "--remove", fmt.Sprintf("tcp:%d", t.port))
	}
	if !t.keep && t.abi != "" {
		t.adb("uninstall", pkg)
	}
	if t.work != "" && t.failed == 0 && !t.keep {
		os.RemoveAll(t.work)
	} else if t.work != "" {
		fmt.Println("\nbuilds and server data kept in", t.work)
	}
}

func (t *tester) setup() error {
	out, err := t.adb("shell", "getprop", "ro.product.cpu.abilist")
	if err != nil {
		return fmt.Errorf("no usable device: %w", err)
	}
	t.abi, _, _ = strings.Cut(strings.TrimSpace(out), ",")
	if targetPlatform[t.abi] == "" {
		return fmt.Errorf("device ABI %q is not one Flutter builds release code for", t.abi)
	}
	fmt.Printf("device ABI %s\n", t.abi)

	if t.work, err = os.MkdirTemp("", "patchline-devicetest-"); err != nil {
		return err
	}
	if t.bytecode {
		if err := t.prepareBytecode(); err != nil {
			return err
		}
	}
	st, err := store.Open(filepath.Join(t.work, "data"))
	if err != nil {
		return err
	}
	tok := make([]byte, 16)
	rand.Read(tok)
	t.token = hex.EncodeToString(tok)
	base := fmt.Sprintf("http://127.0.0.1:%d", t.port)
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", t.port))
	if err != nil {
		return err
	}
	t.http = &http.Server{Handler: t.hostile(server.New(st, t.token, base).Handler())}
	go t.http.Serve(ln)
	// The device reaches this machine's port as its own 127.0.0.1.
	if _, err := t.adb("reverse", fmt.Sprintf("tcp:%d", t.port), fmt.Sprintf("tcp:%d", t.port)); err != nil {
		return err
	}
	t.reversed = true

	pubText, privText, err := signing.GenerateKey()
	if err != nil {
		return err
	}
	t.pubText = pubText
	t.priv, _ = signing.ParsePrivateKey(privText)
	_, attackerText, _ := signing.GenerateKey()
	t.attacker, _ = signing.ParsePrivateKey(attackerText)

	if t.reuse != "" {
		// Reused builds have their app id and key compiled in.
		saved, err := os.ReadFile(filepath.Join(t.reuse, "identity.json"))
		if err != nil {
			return err
		}
		var id struct{ AppID, Public, Private string }
		if err := json.Unmarshal(saved, &id); err != nil {
			return err
		}
		t.pubText = id.Public
		t.priv, _ = signing.ParsePrivateKey(id.Private)
		// Recreate the app under the same id.
		return st.Update(func(s *store.State) error {
			t.appID = id.AppID
			s.Apps = append(s.Apps, &store.App{ID: id.AppID, Name: "device test", PublicKey: id.Public})
			return nil
		})
	}
	var app struct{ ID string }
	if err := t.api("POST", "/v1/admin/apps", jsonBody(map[string]string{"name": "device test", "public_key": pubText}), nil, &app); err != nil {
		return err
	}
	t.appID = app.ID
	identity, _ := json.Marshal(map[string]string{"AppID": t.appID, "Public": pubText, "Private": privText})
	return os.WriteFile(filepath.Join(t.work, "identity.json"), identity, 0o600)
}

func (t *tester) run() error {
	if err := t.setup(); err != nil {
		return err
	}

	t.begin("Store build")
	v1, err := t.build("v1", "v1", false, 1)
	if err != nil {
		return err
	}
	storeBuild, err := apk.Open(v1)
	if err != nil {
		return err
	}
	defer storeBuild.Close()
	t.version = storeBuild.Version
	arches := storeBuild.Arches()
	if len(arches) != 1 {
		return fmt.Errorf("expected a single-architecture build, got %v", arches)
	}
	t.arch = arches[0]
	_, baseSum, err := storeBuild.ReadLib(t.arch)
	if err != nil {
		return err
	}
	release := map[string]any{
		"version": t.version, "platform": "android",
		"base": map[string]string{t.arch: baseSum}, "fingerprint": storeBuild.Fingerprint,
	}
	if t.bytecode {
		// What a bytecode patch is compiled against is the build's kernel.
		t.arch = bytecode.Arch
		release = map[string]any{
			"version": t.version, "platform": "android",
			"base": map[string]string{t.arch: t.host.SHA256},
		}
	}
	err = t.api("POST", "/v1/admin/apps/"+t.appID+"/releases", jsonBody(release), nil, nil)
	if err != nil {
		return err
	}
	t.adb("uninstall", pkg)
	if _, err := t.adb("install", "-r", v1); err != nil {
		return err
	}
	l, err := t.start()
	if err != nil {
		return err
	}
	t.check("starts as the store build with nothing to install", l.Label == "v1" && l.Running == 0 && l.Status == "upToDate", l.String())

	t.begin("Patch build compatibility")
	v2, err := t.build("v2", "v2", false, 1)
	if err != nil {
		return err
	}
	if t.bytecode {
		compiledFor, err := bytecode.ModuleHost(v2)
		t.check("the patch records the build it was compiled against", err == nil && compiledFor == t.host.SHA256, fmt.Sprint(compiledFor, err))
	} else {
		patchBuild, err := apk.Open(v2)
		if err != nil {
			return err
		}
		diffs := apk.Compare(storeBuild.Fingerprint, patchBuild.Fingerprint, patchBuild.Arches())
		_, v2Sum, _ := patchBuild.ReadLib(t.arch)
		patchBuild.Close()
		t.check("a rebuild with only Dart changes matches the release fingerprint", len(diffs) == 0, fmt.Sprint(diffs))
		t.check("the rebuild's Dart code differs from the release", v2Sum != baseSum, "")
	}

	t.begin("A hostile server")
	if _, err := t.push(v2, 100); err != nil {
		return err
	}
	for _, c := range []struct{ mode, what, wantError string }{
		{"bad-ed25519", "a damaged Ed25519 signature", "Ed25519"},
		{"bad-mldsa65", "a damaged ML-DSA-65 signature", "ML-DSA"},
		{"missing-mldsa65", "a patch with only an Ed25519 signature", "signatures"},
		{"ed25519-only-forged", "a forged Ed25519 half beside a genuine ML-DSA half", "Ed25519"},
		{"mldsa65-only-forged", "a forged ML-DSA half beside a genuine Ed25519 half", "ML-DSA"},
		{"other-key", "a patch signed by another key", "Ed25519"},
		{"other-number", "a genuine signature reused for another patch number", "Ed25519"},
		{"corrupt-download", "a download altered in transit", "digest"},
	} {
		t.tamper.Store(c.mode)
		l, err := t.start()
		if err != nil {
			return err
		}
		t.check("refuses "+c.what, l.Status == "rejected" && strings.Contains(l.Error, c.wantError) && l.Running == 0, l.String())
	}
	t.tamper.Store("")
	if l, err = t.start(); err != nil {
		return err
	}
	// This launch was the first honest offer, so it must still be the store
	// build that is running: none of the refused patches was kept.
	t.check("nothing refused was installed", l.Label == "v1" && l.Running == 0, l.String())

	t.begin("Installing a patch")
	t.check("downloads and installs the genuine patch", l.Status == "installed", l.String())
	if l, err = t.start(); err != nil {
		return err
	}
	t.check("the next launch runs the patched code", l.Label == "v2" && l.Running == 1 && l.Status == "upToDate", l.String())
	ev := t.events(1)
	t.check("the server counted one install and one good launch", ev["install"] == 1 && ev["launch_ok"] == 1, fmt.Sprint(ev))
	if l, err = t.start(); err != nil {
		return err
	}
	t.check("the patch stays on later launches", l.Label == "v2" && l.Running == 1, l.String())
	t.check("a good launch is reported only once", t.events(1)["launch_ok"] == 1, fmt.Sprint(t.events(1)))

	t.begin("Rollback")
	if err := t.api("PATCH", t.releasePath()+"/patches/1", jsonBody(map[string]bool{"rolled_back": true}), nil, nil); err != nil {
		return err
	}
	if l, err = t.start(); err != nil {
		return err
	}
	t.check("the device learns its patch was withdrawn", l.Status == "rolledBack", l.String())
	if l, err = t.start(); err != nil {
		return err
	}
	t.check("the next launch is the store build again", l.Label == "v1" && l.Running == 0 && l.Status == "upToDate", l.String())

	t.begin("A patch that never reports a good launch")
	v3, err := t.build("v3", "v3", true, 1)
	if err != nil {
		return err
	}
	if _, err := t.push(v3, 100); err != nil {
		return err
	}
	if l, err = t.start(); err != nil {
		return err
	}
	t.check("installs it", l.Status == "installed", l.String())
	for i := 1; i <= maxBootAttempts; i++ {
		if l, err = t.start(); err != nil {
			return err
		}
		t.check(fmt.Sprintf("launch %d of %d runs the broken patch", i, maxBootAttempts), l.Label == "v3" && l.Running == 2, l.String())
	}
	if l, err = t.start(); err != nil {
		return err
	}
	t.check("then falls back to the store build by itself", l.Label == "v1" && l.Running == 0, l.String())
	t.check("and does not install the broken patch again", l.Status == "upToDate", l.String())
	t.check("the server counted the failure", t.events(2)["launch_fail"] == 1, fmt.Sprint(t.events(2)))
	if l, err = t.start(); err != nil {
		return err
	}
	t.check("it stays on the store build", l.Label == "v1" && l.Running == 0 && l.Status == "upToDate", l.String())

	t.begin("Recovery with a newer patch")
	if _, err := t.push(v2, 100); err != nil {
		return err
	}
	if l, err = t.start(); err != nil {
		return err
	}
	t.check("installs the fix", l.Status == "installed", l.String())
	if l, err = t.start(); err != nil {
		return err
	}
	t.check("and runs it", l.Label == "v2" && l.Running == 3, l.String())

	t.begin("Staged rollout")
	if _, err := t.push(v3, 0); err != nil {
		return err
	}
	if l, err = t.start(); err != nil {
		return err
	}
	t.check("a patch at 0% is not offered", l.Status == "upToDate" && l.Running == 3, l.String())
	// Withdraw the unpublished broken patch so it cannot interfere below.
	if err := t.api("DELETE", t.releasePath()+"/patches/4", nil, nil, nil); err != nil {
		return err
	}

	if t.bytecode {
		t.begin("A signed file that is not bytecode")
		junk := filepath.Join(t.work, "junk.bytecode")
		noise := make([]byte, 4096)
		rand.Read(noise)
		if err := os.WriteFile(junk, noise, 0o600); err != nil {
			return err
		}
		if _, err := t.push(junk, 100); err != nil {
			return err
		}
		if l, err = t.start(); err != nil {
			return err
		}
		t.check("is refused although its signatures are good", l.Status == "rejected" && strings.Contains(l.Error, "bytecode") && l.Running == 3, l.String())
		if err := t.api("PATCH", t.releasePath()+"/patches/5", jsonBody(map[string]bool{"rolled_back": true}), nil, nil); err != nil {
			return err
		}

		// Half of a real patch starts like one, so it gets as far as the
		// interpreter, which stops the whole app on a file it cannot read.
		t.begin("A damaged bytecode patch")
		whole, err := os.ReadFile(v2)
		if err != nil {
			return err
		}
		half := filepath.Join(t.work, "half.bytecode")
		if err := os.WriteFile(half, whole[:len(whole)/2], 0o600); err != nil {
			return err
		}
		if _, err := t.push(half, 100); err != nil {
			return err
		}
		if l, err = t.start(); err != nil {
			return err
		}
		t.check("is installed, since nothing about it looks wrong", l.Status == "installed" && l.Running == 3, l.String())
		died, recovered := 0, false
		for i := 0; i <= maxBootAttempts && !recovered; i++ {
			var reported bool
			if l, reported, err = t.startWithin(20 * time.Second); err != nil {
				return err
			}
			if !reported {
				died++
			}
			recovered = reported && l.Label == "v1" && l.Running == 0
		}
		t.check(fmt.Sprintf("the app is back on the store build after %d failed launches, at most %d", died, maxBootAttempts), recovered, l.String())
		t.check("the server counted the failure", t.events(6)["launch_fail"] == 1, fmt.Sprint(t.events(6)))
		if l, err = t.start(); err != nil {
			return err
		}
		t.check("and the patch is not installed again", l.Label == "v1" && l.Running == 0 && l.Status == "upToDate", l.String())
	}

	t.begin("Store update")
	v4, err := t.build("v4", "v4", false, 2)
	if err != nil {
		return err
	}
	if _, err := t.adb("install", "-r", v4); err != nil {
		return err
	}
	if l, err = t.start(); err != nil {
		return err
	}
	t.check("an update from the store discards the old release's patch", l.Label == "v4" && l.Running == 0, l.String())
	return nil
}
