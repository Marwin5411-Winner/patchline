package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"patchline/internal/protocol"
	"patchline/internal/signing"
	"patchline/internal/store"
)

const token = "test-admin-token-0123456789"

type fixture struct {
	t    *testing.T
	ts   *httptest.Server
	srv  *Server
	priv *signing.PrivateKey
	pub  *signing.PublicKey
	app  string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	srv := New(st, token, "")
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	pubText, privText, err := signing.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{t: t, ts: ts, srv: srv}
	f.priv, _ = signing.ParsePrivateKey(privText)
	f.pub, _ = signing.ParsePublicKey(pubText)

	var app struct{ ID string }
	f.admin("POST", "/v1/admin/apps", map[string]string{"name": "demo", "public_key": pubText}, 201, &app)
	f.app = app.ID
	f.admin("POST", "/v1/admin/apps/"+f.app+"/releases", map[string]any{
		"version": "1.0.0+1", "platform": "android", "base": map[string]string{"arm64": sum([]byte("base"))},
	}, 201, nil)
	return f
}

func sum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func (f *fixture) do(method, path string, body io.Reader, headers map[string]string, wantStatus int, out any) {
	f.t.Helper()
	req, _ := http.NewRequest(method, f.ts.URL+path, body)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != wantStatus {
		f.t.Fatalf("%s %s: status %d, want %d: %s", method, path, resp.StatusCode, wantStatus, data)
	}
	if out != nil {
		if err := json.Unmarshal(data, out); err != nil {
			f.t.Fatalf("%s %s: %v: %s", method, path, err, data)
		}
	}
}

func (f *fixture) admin(method, path string, body any, wantStatus int, out any) {
	f.t.Helper()
	var r io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		r = bytes.NewReader(b)
	}
	f.do(method, path, r, map[string]string{"Authorization": "Bearer " + token}, wantStatus, out)
}

const relPath = "/releases/android/1.0.0+1"

// push creates a patch with one arm64 artifact and publishes it at percent.
func (f *fixture) push(content []byte, percent int) int {
	f.t.Helper()
	var created struct{ Number int }
	f.admin("POST", "/v1/admin/apps/"+f.app+relPath+"/patches", nil, 201, &created)
	f.upload(created.Number, content, f.sign(f.priv, created.Number, content), 200)
	if percent > 0 {
		f.admin("PATCH", fmt.Sprintf("/v1/admin/apps/%s%s/patches/%d", f.app, relPath, created.Number),
			map[string]int{"rollout_percent": percent}, 200, nil)
	}
	return created.Number
}

// sign signs content as the arm64 artifact of patch number.
func (f *fixture) sign(priv *signing.PrivateKey, number int, content []byte) signing.Signatures {
	f.t.Helper()
	sigs, err := signing.Sign(priv, protocol.SigningPayload(f.app, "1.0.0+1", "android", "arm64", number, sum(content), int64(len(content))))
	if err != nil {
		f.t.Fatal(err)
	}
	return sigs
}

func (f *fixture) upload(number int, content []byte, sigs signing.Signatures, wantStatus int) {
	f.t.Helper()
	f.do("PUT", fmt.Sprintf("/v1/admin/apps/%s%s/patches/%d/artifacts/arm64", f.app, relPath, number),
		bytes.NewReader(content),
		map[string]string{
			"Authorization":                 "Bearer " + token,
			protocol.HeaderSignatureEd25519: sigs.Ed25519,
			protocol.HeaderSignatureMLDSA65: sigs.MLDSA65,
		}, wantStatus, nil)
}

func (f *fixture) check(current int, client string) protocol.CheckResponse {
	f.t.Helper()
	b, _ := json.Marshal(protocol.CheckRequest{
		AppID: f.app, ReleaseVersion: "1.0.0+1", Platform: "android", Arch: "arm64", PatchNumber: current, ClientID: client,
	})
	var resp protocol.CheckResponse
	f.do("POST", "/v1/patches/check", bytes.NewReader(b), nil, 200, &resp)
	return resp
}

func TestPublishedPatchIsServedAndVerifiable(t *testing.T) {
	f := newFixture(t)
	content := []byte("patched libapp.so")
	n := f.push(content, 100)

	resp := f.check(0, "device-1")
	if !resp.PatchAvailable || resp.Patch.Number != n {
		t.Fatalf("expected patch %d, got %+v", n, resp)
	}
	// What a device does: download, hash, verify the signature.
	r, err := http.Get(resp.Patch.DownloadURL)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(r.Body)
	r.Body.Close()
	if sum(got) != resp.Patch.SHA256 || int64(len(got)) != resp.Patch.Size {
		t.Fatal("downloaded artifact does not match the advertised digest and size")
	}
	payload := protocol.SigningPayload(f.app, "1.0.0+1", "android", "arm64", resp.Patch.Number, resp.Patch.SHA256, resp.Patch.Size)
	if !signing.Verify(f.pub, payload, resp.Patch.Signatures) {
		t.Fatal("signature served to the device does not verify")
	}
	// A device already on the patch is offered nothing.
	if again := f.check(n, "device-1"); again.PatchAvailable {
		t.Fatalf("device on patch %d was offered %+v", n, again.Patch)
	}
}

func TestUnpublishedPatchIsNotServed(t *testing.T) {
	f := newFixture(t)
	f.push([]byte("draft"), 0)
	if resp := f.check(0, "device-1"); resp.PatchAvailable {
		t.Fatalf("draft patch was served: %+v", resp.Patch)
	}
}

func TestUploadWithWrongSignatureIsRejected(t *testing.T) {
	f := newFixture(t)
	var created struct{ Number int }
	f.admin("POST", "/v1/admin/apps/"+f.app+relPath+"/patches", nil, 201, &created)

	content := []byte("payload")
	good := f.sign(f.priv, created.Number, content)

	// Signed by a different key.
	_, otherPrivText, _ := signing.GenerateKey()
	otherPriv, _ := signing.ParsePrivateKey(otherPrivText)
	other := f.sign(otherPriv, created.Number, content)
	f.upload(created.Number, content, other, 403)

	// One valid signature is not enough: each half paired with a wrong one.
	f.upload(created.Number, content, signing.Signatures{Ed25519: good.Ed25519, MLDSA65: other.MLDSA65}, 403)
	f.upload(created.Number, content, signing.Signatures{Ed25519: other.Ed25519, MLDSA65: good.MLDSA65}, 403)
	// And a missing half is refused outright.
	f.upload(created.Number, content, signing.Signatures{Ed25519: good.Ed25519}, 400)
	f.upload(created.Number, content, signing.Signatures{MLDSA65: good.MLDSA65}, 400)

	// Signed by the right key but for a different patch number.
	f.upload(created.Number, content, f.sign(f.priv, created.Number+1, content), 403)

	// Signed correctly, but the bytes were changed after signing.
	f.upload(created.Number, []byte("tampered"), good, 403)

	// The correctly signed upload is accepted.
	f.upload(created.Number, content, good, 200)
}

func TestPublishedPatchCannotBeReplaced(t *testing.T) {
	f := newFixture(t)
	n := f.push([]byte("v1"), 10)
	content := []byte("v2")
	f.upload(n, content, f.sign(f.priv, n, content), 409)
}

func TestRollbackWithdrawsPatch(t *testing.T) {
	f := newFixture(t)
	first := f.push([]byte("one"), 100)
	second := f.push([]byte("two"), 100)
	f.admin("PATCH", fmt.Sprintf("/v1/admin/apps/%s%s/patches/%d", f.app, relPath, second),
		map[string]bool{"rolled_back": true}, 200, nil)

	// A device on the withdrawn patch is told so and offered the last good one.
	resp := f.check(second, "device-1")
	if len(resp.RolledBack) != 1 || resp.RolledBack[0] != second {
		t.Fatalf("rolled back list = %v, want [%d]", resp.RolledBack, second)
	}
	if !resp.PatchAvailable || resp.Patch.Number != first {
		t.Fatalf("expected fallback to patch %d, got %+v", first, resp.Patch)
	}
	// A fresh device never gets the withdrawn patch.
	if fresh := f.check(0, "device-2"); !fresh.PatchAvailable || fresh.Patch.Number != first {
		t.Fatalf("fresh device got %+v, want patch %d", fresh.Patch, first)
	}
}

func TestPartialRolloutReachesOnlyPartOfTheFleet(t *testing.T) {
	f := newFixture(t)
	f.push([]byte("staged"), 20)
	got := 0
	const devices = 2000
	for i := 0; i < devices; i++ {
		if f.check(0, fmt.Sprintf("device-%d", i)).PatchAvailable {
			got++
		}
	}
	// 20% of 2000 is 400; allow generous slack for hashing variance.
	if got < 320 || got > 480 {
		t.Fatalf("20%% rollout reached %d of %d devices", got, devices)
	}
}

func TestAdminRequiresToken(t *testing.T) {
	f := newFixture(t)
	f.do("GET", "/v1/admin/apps", nil, nil, 401, nil)
	f.do("GET", "/v1/admin/apps", nil, map[string]string{"Authorization": "Bearer wrong"}, 401, nil)
}

func TestEventsAreCounted(t *testing.T) {
	f := newFixture(t)
	n := f.push([]byte("x"), 100)
	ev, _ := json.Marshal(protocol.Event{AppID: f.app, ReleaseVersion: "1.0.0+1", Platform: "android", PatchNumber: n, Type: "install"})
	f.do("POST", "/v1/events", bytes.NewReader(ev), nil, 204, nil)
	f.do("POST", "/v1/events", bytes.NewReader(ev), nil, 204, nil)

	var patches []store.Patch
	f.admin("GET", "/v1/admin/apps/"+f.app+relPath+"/patches", nil, 200, &patches)
	if len(patches) != 1 || patches[0].Events["install"] != 2 {
		t.Fatalf("install count = %v, want 2", patches)
	}
}

func TestDraftCanBeDeletedAndItsNumberIsNotReused(t *testing.T) {
	f := newFixture(t)
	base := "/v1/admin/apps/" + f.app + relPath
	var created struct{ Number int }
	f.admin("POST", base+"/patches", nil, 201, &created)
	f.admin("DELETE", fmt.Sprintf("%s/patches/%d", base, created.Number), nil, 204, nil)
	f.admin("DELETE", fmt.Sprintf("%s/patches/%d", base, created.Number), nil, 404, nil)

	if n := f.push([]byte("v2"), 100); n != created.Number+1 {
		t.Fatalf("patch number %d was reused or skipped: got %d", created.Number, n)
	}
	// A published patch is rolled back, not deleted.
	f.admin("DELETE", fmt.Sprintf("%s/patches/%d", base, created.Number+1), nil, 409, nil)
}

func TestReleaseKeepsItsFingerprint(t *testing.T) {
	f := newFixture(t)
	fp := map[string]string{"engine/arm64": sum([]byte("engine")), "assets": sum([]byte("assets"))}
	f.admin("POST", "/v1/admin/apps/"+f.app+"/releases", map[string]any{
		"version": "2.0.0+2", "platform": "android", "base": map[string]string{"arm64": sum([]byte("b"))}, "fingerprint": fp,
	}, 201, nil)
	var got struct {
		Fingerprint map[string]string
		Base        map[string]string
	}
	f.admin("GET", "/v1/admin/apps/"+f.app+"/releases/android/2.0.0+2", nil, 200, &got)
	if got.Fingerprint["engine/arm64"] != fp["engine/arm64"] || got.Fingerprint["assets"] != fp["assets"] || got.Base["arm64"] == "" {
		t.Fatalf("got %+v", got)
	}
	f.admin("POST", "/v1/admin/apps/"+f.app+"/releases", map[string]any{
		"version": "3.0.0+3", "platform": "android", "base": map[string]string{"arm64": sum([]byte("b"))},
		"fingerprint": map[string]string{"assets": "not a digest"},
	}, 400, nil)
}

func TestEventCountsSurviveARestart(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	st.Update(func(s *store.State) error {
		s.Apps = append(s.Apps, &store.App{ID: "app_x", Releases: []*store.Release{{
			Version: "1.0.0+1", Platform: "android", Patches: []*store.Patch{{Number: 1}},
		}}})
		return nil
	})
	count := func(s *store.Store) error {
		return s.Count(func(st *store.State) error {
			p := st.App("app_x").Release("android", "1.0.0+1").Patch(1)
			if p.Events == nil {
				p.Events = map[string]int64{}
			}
			p.Events["install"]++
			return nil
		})
	}
	read := func() int64 {
		s, err := store.Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		var n int64
		s.View(func(st *store.State) error {
			n = st.App("app_x").Release("android", "1.0.0+1").Patch(1).Events["install"]
			return nil
		})
		return n
	}
	count(st)
	count(st)
	if n := read(); n != 0 {
		t.Fatalf("counts reached the disk before a flush: %d", n)
	}
	if err := st.Flush(); err != nil {
		t.Fatal(err)
	}
	if n := read(); n != 2 {
		t.Fatalf("after flush: %d, want 2", n)
	}
	// A failed admin change reloads from disk; pending counts must survive it.
	count(st)
	st.Update(func(*store.State) error { return fmt.Errorf("refused") })
	if n := read(); n != 3 {
		t.Fatalf("a failed update lost a pending count: %d, want 3", n)
	}
}
