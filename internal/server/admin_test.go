package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"testing"

	"patchline/internal/signing"
)

// as calls the admin API with the given bearer token.
func (f *fixture) as(tok, method, path string, body any, wantStatus int, out any) {
	f.t.Helper()
	var r io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		r = bytes.NewReader(b)
	}
	f.do(method, path, r, map[string]string{"Authorization": "Bearer " + tok}, wantStatus, out)
}

// newToken creates a token on app with the given role and returns its secret.
func (f *fixture) newToken(app, name, role string) string {
	f.t.Helper()
	var out struct{ ID, Token string }
	f.admin("POST", "/v1/admin/apps/"+app+"/tokens", map[string]string{"name": name, "role": role}, 201, &out)
	if out.Token == "" || out.ID == "" {
		f.t.Fatalf("no token in answer: %+v", out)
	}
	return out.Token
}

// secondApp registers another app with its own key and release.
func (f *fixture) secondApp() (id string, priv *signing.PrivateKey) {
	f.t.Helper()
	pubText, privText, err := signing.GenerateKey()
	if err != nil {
		f.t.Fatal(err)
	}
	priv, _ = signing.ParsePrivateKey(privText)
	var app struct{ ID string }
	f.admin("POST", "/v1/admin/apps", map[string]string{"name": "second", "public_key": pubText}, 201, &app)
	f.admin("POST", "/v1/admin/apps/"+app.ID+"/releases", map[string]any{
		"version": "1.0.0+1", "platform": "android", "base": map[string]string{"arm64": sum([]byte("base"))},
	}, 201, nil)
	return app.ID, priv
}

func TestAppTokenIsConfinedToItsApp(t *testing.T) {
	f := newFixture(t)
	other, _ := f.secondApp()
	tok := f.newToken(f.app, "ci", "publish")

	var me struct {
		Root      bool
		App, Role string
	}
	f.as(tok, "GET", "/v1/admin/whoami", nil, 200, &me)
	if me.Root || me.App != f.app || me.Role != "publish" {
		t.Fatalf("whoami: %+v", me)
	}

	// Its own app: reading and publishing work.
	f.as(tok, "GET", "/v1/admin/apps/"+f.app, nil, 200, nil)
	f.as(tok, "POST", "/v1/admin/apps/"+f.app+relPath+"/patches", nil, 201, nil)

	// The other app is closed to it, for reading and for writing.
	f.as(tok, "GET", "/v1/admin/apps/"+other, nil, 403, nil)
	f.as(tok, "GET", "/v1/admin/apps/"+other+relPath+"/patches", nil, 403, nil)
	f.as(tok, "POST", "/v1/admin/apps/"+other+relPath+"/patches", nil, 403, nil)

	// The app list shows only its own app.
	var apps []struct{ ID string }
	f.as(tok, "GET", "/v1/admin/apps", nil, 200, &apps)
	if len(apps) != 1 || apps[0].ID != f.app {
		t.Fatalf("app list for an app token: %+v", apps)
	}
	f.admin("GET", "/v1/admin/apps", nil, 200, &apps)
	if len(apps) != 2 {
		t.Fatalf("app list for root: %+v", apps)
	}
}

func TestRolesLimitWhatATokenCanDo(t *testing.T) {
	f := newFixture(t)
	read := f.newToken(f.app, "viewer", "read")
	publish := f.newToken(f.app, "ci", "publish")
	admin := f.newToken(f.app, "owner", "admin")
	app := "/v1/admin/apps/" + f.app
	newApp := map[string]string{"name": "x", "public_key": "x"}

	// read: look, do not touch.
	f.as(read, "GET", app+"/releases", nil, 200, nil)
	f.as(read, "GET", app+"/audit", nil, 200, nil)
	f.as(read, "POST", app+relPath+"/patches", nil, 403, nil)
	f.as(read, "GET", app+"/tokens", nil, 403, nil)

	// publish: patches yes, tokens and renaming no.
	f.as(publish, "POST", app+relPath+"/patches", nil, 201, nil)
	f.as(publish, "POST", app+"/tokens", map[string]string{"name": "more", "role": "admin"}, 403, nil)
	f.as(publish, "PATCH", app, map[string]string{"name": "renamed"}, 403, nil)

	// admin: tokens and renaming yes; creating or deleting apps is root only.
	f.as(admin, "PATCH", app, map[string]string{"name": "renamed"}, 200, nil)
	f.as(admin, "GET", app+"/tokens", nil, 200, nil)
	f.as(admin, "POST", "/v1/admin/apps", newApp, 403, nil)
	f.as(admin, "DELETE", app+"?name=renamed", nil, 403, nil)
}

func TestRevokedTokenStopsWorking(t *testing.T) {
	f := newFixture(t)
	tok := f.newToken(f.app, "ci", "publish")
	var list []struct {
		ID, Name, Role string
		Hash, Token    string
	}
	f.admin("GET", "/v1/admin/apps/"+f.app+"/tokens", nil, 200, &list)
	if len(list) != 1 || list[0].Name != "ci" || list[0].Hash != "" || list[0].Token != "" {
		t.Fatalf("token list must show the token without its secret or hash: %+v", list)
	}
	f.as(tok, "GET", "/v1/admin/whoami", nil, 200, nil)
	f.admin("DELETE", "/v1/admin/apps/"+f.app+"/tokens/"+list[0].ID, nil, 204, nil)
	f.as(tok, "GET", "/v1/admin/whoami", nil, 401, nil)

	// A token name is unique within the app, and the role must be known.
	f.newToken(f.app, "again", "read")
	f.admin("POST", "/v1/admin/apps/"+f.app+"/tokens", map[string]string{"name": "again", "role": "read"}, 409, nil)
	f.admin("POST", "/v1/admin/apps/"+f.app+"/tokens", map[string]string{"name": "boss", "role": "root"}, 400, nil)
}

// A patch signed for one app must not be accepted by, or served to, another:
// the server holds many apps but each has its own signing key.
func TestAppsDoNotShareKeysOrPatches(t *testing.T) {
	f := newFixture(t)
	other, _ := f.secondApp()
	content := []byte("patched for the first app")

	number := f.push(content, 100)
	if got := f.check(0, "device"); !got.PatchAvailable {
		t.Fatal("the first app's device is not offered its patch")
	}

	// The same signed upload against the other app's release is refused.
	var created struct{ Number int }
	f.admin("POST", "/v1/admin/apps/"+other+relPath+"/patches", nil, 201, &created)
	sigs := f.sign(f.priv, created.Number, content)
	f.do("PUT", fmt.Sprintf("/v1/admin/apps/%s%s/patches/%d/artifacts/arm64", other, relPath, created.Number),
		bytes.NewReader(content), map[string]string{
			"Authorization": "Bearer " + token, "X-Patchline-Signature-Ed25519": sigs.Ed25519, "X-Patchline-Signature-Mldsa65": sigs.MLDSA65,
		}, 403, nil)

	// And the other app's devices are offered nothing.
	first := f.app
	f.app = other
	if got := f.check(0, "device"); got.PatchAvailable {
		t.Fatalf("the second app's device was offered patch %d of the first", got.Patch.Number)
	}
	f.app = first
	_ = number
}

func TestDeletingAnAppRemovesItAndOnlyItsBlobs(t *testing.T) {
	f := newFixture(t)
	other, otherPriv := f.secondApp()
	shared := []byte("identical bytes in both apps")
	mine := []byte("only in the first app")
	f.push(shared, 100)
	f.push(mine, 100)

	// The second app publishes the same bytes under its own key.
	first, firstPriv := f.app, f.priv
	f.app, f.priv = other, otherPriv
	f.push(shared, 100)
	f.app, f.priv = first, firstPriv

	app := "/v1/admin/apps/" + f.app
	f.admin("DELETE", app, nil, 409, nil)               // no confirmation
	f.admin("DELETE", app+"?name=wrong", nil, 409, nil) // wrong name
	f.admin("DELETE", app+"?name="+url.QueryEscape("demo"), nil, 204, nil)
	f.admin("GET", app, nil, 404, nil)

	if got := f.check(0, "device"); got.PatchAvailable {
		t.Fatal("a deleted app still offers a patch")
	}
	f.do("GET", "/v1/blobs/"+sum(mine), nil, nil, 404, nil)   // its own blob is gone
	f.do("GET", "/v1/blobs/"+sum(shared), nil, nil, 200, nil) // the shared one is kept
	f.app = other
	if got := f.check(0, "device"); !got.PatchAvailable {
		t.Fatal("deleting one app broke the other")
	}
}

func TestAppDetailAndAuditLog(t *testing.T) {
	f := newFixture(t)
	tok := f.newToken(f.app, "ci", "publish")
	app := "/v1/admin/apps/" + f.app

	var created struct{ Number int }
	f.as(tok, "POST", app+relPath+"/patches", map[string]string{"note": "fix checkout crash"}, 201, &created)
	content := []byte("patched")
	f.upload(created.Number, content, f.sign(f.priv, created.Number, content), 200)
	f.as(tok, "PATCH", fmt.Sprintf("%s%s/patches/%d", app, relPath, created.Number), map[string]int{"rollout_percent": 25}, 200, nil)

	var detail struct {
		Name      string
		PublicKey string `json:"public_key"`
		Tokens    int
		Releases  []struct {
			Version string
			Patches []struct {
				Number         int
				RolloutPercent int    `json:"rollout_percent"`
				CreatedBy      string `json:"created_by"`
				Note           string
				Archs          []string
			}
		}
	}
	f.admin("GET", app, nil, 200, &detail)
	if detail.Name != "demo" || detail.PublicKey == "" || detail.Tokens != 1 || len(detail.Releases) != 1 {
		t.Fatalf("detail: %+v", detail)
	}
	p := detail.Releases[0].Patches
	if len(p) != 1 || p[0].RolloutPercent != 25 || p[0].CreatedBy != "ci" || p[0].Note != "fix checkout crash" || len(p[0].Archs) != 1 {
		t.Fatalf("patch summary: %+v", p)
	}

	var log []struct{ Actor, Action, Detail string }
	f.admin("GET", app+"/audit", nil, 200, &log)
	var got []string
	for _, e := range log {
		got = append(got, e.Actor+" "+e.Action)
	}
	// Newest first.
	want := []string{"ci patch.rollout", "root patch.upload", "ci patch.create", "root token.create", "root release.create", "root app.create"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("audit log:\n got %v\nwant %v", got, want)
	}
}

func TestChecksAreCountedByRunningPatch(t *testing.T) {
	f := newFixture(t)
	number := f.push([]byte("patched"), 100)
	f.check(0, "a")
	f.check(0, "b")
	f.check(number, "c")
	f.check(999, "d") // not a real patch: must not create its own bucket
	f.srv.FlushStats()

	var rels []struct {
		Checks map[string]map[string]int64
	}
	f.admin("GET", "/v1/admin/apps/"+f.app+"/releases", nil, 200, &rels)
	if len(rels) != 1 || len(rels[0].Checks) != 1 {
		t.Fatalf("checks: %+v", rels)
	}
	for _, day := range rels[0].Checks {
		if day["0"] != 2 || day[fmt.Sprint(number)] != 1 || day["other"] != 1 || len(day) != 3 {
			t.Fatalf("checks by patch: %v", day)
		}
	}
}
