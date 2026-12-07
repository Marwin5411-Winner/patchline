package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"net/http"
	"slices"
	"strings"
	"time"

	"patchline/internal/signing"
	"patchline/internal/store"
)

// Access to the admin API.
//
// The root token (PATCHLINE_ADMIN_TOKEN) can do everything, including create
// and delete apps. Every other token belongs to one app and carries a role:
//
//	read     see the app, its releases, patches, counters and audit log
//	publish  read, plus create releases and patches, roll out and roll back
//	admin    publish, plus rename the app and manage its tokens
type role int

const (
	roleRead role = iota + 1
	rolePublish
	roleAdmin
	roleRoot
)

var roleByName = map[string]role{"read": roleRead, "publish": rolePublish, "admin": roleAdmin}

// tokenPrefix marks an app token, so one pasted in the wrong place is easy to
// recognise.
const tokenPrefix = "plt_"

type principal struct {
	Root bool
	App  string // the one app a token may touch; empty for root
	Role string
	Name string
}

func (p *principal) role() role {
	if p.Root {
		return roleRoot
	}
	return roleByName[p.Role]
}

type principalKey struct{}

// who returns the caller of an admin request.
func who(r *http.Request) *principal {
	p, _ := r.Context().Value(principalKey{}).(*principal)
	if p == nil {
		return &principal{Name: "unknown"}
	}
	return p
}

func hashToken(secret string) string {
	h := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(h[:])
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func (s *Server) authenticate(r *http.Request) *principal {
	got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || got == "" {
		return nil
	}
	if subtle.ConstantTimeCompare([]byte(got), []byte(s.adminToken)) == 1 {
		return &principal{Root: true, Role: "root", Name: "root"}
	}
	if !strings.HasPrefix(got, tokenPrefix) {
		return nil
	}
	// Tokens are long random strings, so looking one up by its hash leaks
	// nothing useful through timing.
	hash := hashToken(got)
	var p *principal
	stale := false
	s.store.View(func(st *store.State) error {
		for _, a := range st.Apps {
			for _, t := range a.Tokens {
				if t.Hash == hash {
					p = &principal{App: a.ID, Role: t.Role, Name: t.Name}
					stale = time.Since(t.LastUsedAt) > time.Minute
					return nil
				}
			}
		}
		return nil
	})
	if p != nil && stale {
		s.store.Count(func(st *store.State) error {
			if a := st.App(p.App); a != nil {
				for _, t := range a.Tokens {
					if t.Hash == hash {
						t.LastUsedAt = time.Now().UTC()
					}
				}
			}
			return nil
		})
	}
	return p
}

// admin guards a handler: the caller must hold at least the given role, and
// an app token only works on its own app.
func (s *Server) admin(need role, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p := s.authenticate(r)
		if p == nil {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "missing or wrong token"})
			return
		}
		if !p.Root {
			if app := r.PathValue("app"); app != "" && app != p.App {
				writeJSON(w, http.StatusForbidden, map[string]string{"error": "this token belongs to another app"})
				return
			}
			if p.role() < need {
				msg := "this token's role (" + p.Role + ") does not allow that"
				if need == roleRoot {
					msg = "only the root token can do that"
				}
				writeJSON(w, http.StatusForbidden, map[string]string{"error": msg})
				return
			}
		}
		h(w, r.WithContext(context.WithValue(r.Context(), principalKey{}, p)))
	}
}

func (s *Server) whoami(w http.ResponseWriter, r *http.Request) {
	p := who(r)
	writeJSON(w, http.StatusOK, map[string]any{"root": p.Root, "app": p.App, "role": p.Role, "name": p.Name})
}

// --- apps ---

type patchSummary struct {
	Number         int              `json:"number"`
	RolloutPercent int              `json:"rollout_percent"`
	RolledBack     bool             `json:"rolled_back"`
	Archs          []string         `json:"archs"`
	Note           string           `json:"note,omitempty"`
	CreatedBy      string           `json:"created_by,omitempty"`
	CreatedAt      time.Time        `json:"created_at"`
	Events         map[string]int64 `json:"events"`
}

type releaseSummary struct {
	Platform       string                      `json:"platform"`
	Version        string                      `json:"version"`
	FlutterVersion string                      `json:"flutter_version,omitempty"`
	Archs          []string                    `json:"archs"`
	CreatedAt      time.Time                   `json:"created_at"`
	Patches        []patchSummary              `json:"patches"`
	Checks         map[string]map[string]int64 `json:"checks"`
}

type appSummary struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"created_at"`
	Releases  int       `json:"releases"`
	Patches   int       `json:"patches"`
	// LastPatchAt is when the newest patch was created; nil if there is none.
	LastPatchAt *time.Time `json:"last_patch_at"`
}

type appDetail struct {
	appSummary
	PublicKey string           `json:"public_key"`
	Tokens    int              `json:"tokens"`
	Releases  []releaseSummary `json:"releases"`
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func summarisePatch(p *store.Patch) patchSummary {
	events := map[string]int64{}
	for k, v := range p.Events {
		events[k] = v
	}
	return patchSummary{
		Number: p.Number, RolloutPercent: p.RolloutPercent, RolledBack: p.RolledBack,
		Archs: sortedKeys(p.Artifacts), Note: p.Note, CreatedBy: p.CreatedBy, CreatedAt: p.CreatedAt, Events: events,
	}
}

func summariseRelease(rel *store.Release) releaseSummary {
	out := releaseSummary{
		Platform: rel.Platform, Version: rel.Version, FlutterVersion: rel.FlutterVersion,
		Archs: sortedKeys(rel.Base), CreatedAt: rel.CreatedAt,
		Patches: []patchSummary{}, Checks: map[string]map[string]int64{},
	}
	for _, p := range rel.Patches {
		out.Patches = append(out.Patches, summarisePatch(p))
	}
	for day, byPatch := range rel.Checks {
		copied := map[string]int64{}
		for k, v := range byPatch {
			copied[k] = v
		}
		out.Checks[day] = copied
	}
	return out
}

func summariseApp(a *store.App) appSummary {
	out := appSummary{ID: a.ID, Name: a.Name, CreatedAt: a.CreatedAt, Releases: len(a.Releases)}
	for _, rel := range a.Releases {
		out.Patches += len(rel.Patches)
		for _, p := range rel.Patches {
			if out.LastPatchAt == nil || p.CreatedAt.After(*out.LastPatchAt) {
				at := p.CreatedAt
				out.LastPatchAt = &at
			}
		}
	}
	return out
}

func (s *Server) createApp(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name      string `json:"name"`
		PublicKey string `json:"public_key"`
	}
	if err := readJSON(w, r, &req); err != nil {
		writeErr(w, err)
		return
	}
	name, err := cleanName(req.Name)
	if err != nil {
		writeErr(w, err)
		return
	}
	if _, err := signing.ParsePublicKey(req.PublicKey); err != nil {
		writeErr(w, fail(http.StatusBadRequest, "public_key: %v", err))
		return
	}
	id, err := randomHex(8)
	if err != nil {
		writeErr(w, err)
		return
	}
	app := &store.App{
		ID:        "app_" + id,
		Name:      name,
		PublicKey: strings.TrimSpace(req.PublicKey),
		CreatedAt: time.Now().UTC(),
	}
	app.Log(who(r).Name, "app.create", name)
	if err := s.store.Update(func(st *store.State) error {
		st.Apps = append(st.Apps, app)
		return nil
	}); err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{"id": app.ID, "name": app.Name})
}

func cleanName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 100 || strings.ContainsAny(name, "\r\n") {
		return "", fail(http.StatusBadRequest, "name is required (one line, max 100 characters)")
	}
	return name, nil
}

// listApps returns every app for the root token, and just its own app for an
// app token.
func (s *Server) listApps(w http.ResponseWriter, r *http.Request) {
	p := who(r)
	out := []appSummary{}
	s.store.View(func(st *store.State) error {
		for _, a := range st.Apps {
			if p.Root || a.ID == p.App {
				out = append(out, summariseApp(a))
			}
		}
		return nil
	})
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) getApp(w http.ResponseWriter, r *http.Request) {
	var out appDetail
	err := s.store.View(func(st *store.State) error {
		a := st.App(r.PathValue("app"))
		if a == nil {
			return fail(http.StatusNotFound, "app %q not found", r.PathValue("app"))
		}
		out = appDetail{appSummary: summariseApp(a), PublicKey: a.PublicKey, Tokens: len(a.Tokens), Releases: []releaseSummary{}}
		for _, rel := range a.Releases {
			out.Releases = append(out.Releases, summariseRelease(rel))
		}
		return nil
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) updateApp(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name string `json:"name"`
	}
	if err := readJSON(w, r, &req); err != nil {
		writeErr(w, err)
		return
	}
	name, err := cleanName(req.Name)
	if err != nil {
		writeErr(w, err)
		return
	}
	err = s.store.Update(func(st *store.State) error {
		a := st.App(r.PathValue("app"))
		if a == nil {
			return fail(http.StatusNotFound, "app %q not found", r.PathValue("app"))
		}
		a.Log(who(r).Name, "app.rename", a.Name+" -> "+name)
		a.Name = name
		return nil
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"id": r.PathValue("app"), "name": name})
}

// deleteApp removes an app with its releases, patches and tokens. Devices of
// that app stop being offered patches; ones they already installed stay. The
// caller repeats the app's name in ?name= so a wrong id cannot delete the
// wrong app.
func (s *Server) deleteApp(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("app")
	var orphans []string
	err := s.store.Update(func(st *store.State) error {
		a := st.App(id)
		if a == nil {
			return fail(http.StatusNotFound, "app %q not found", id)
		}
		if r.URL.Query().Get("name") != a.Name {
			return fail(http.StatusConflict, "pass ?name= with the app's exact name (%q) to confirm", a.Name)
		}
		mine := blobsOf(a)
		st.Apps = slices.DeleteFunc(st.Apps, func(x *store.App) bool { return x == a })
		// Blobs are shared by content, so keep any that another app uses.
		for _, other := range st.Apps {
			for sha := range blobsOf(other) {
				delete(mine, sha)
			}
		}
		orphans = sortedKeys(mine)
		return nil
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	for _, sha := range orphans {
		s.store.RemoveBlob(sha)
	}
	w.WriteHeader(http.StatusNoContent)
}

func blobsOf(a *store.App) map[string]bool {
	out := map[string]bool{}
	for _, rel := range a.Releases {
		for _, p := range rel.Patches {
			for _, art := range p.Artifacts {
				out[art.SHA256] = true
			}
		}
	}
	return out
}

func (s *Server) listReleases(w http.ResponseWriter, r *http.Request) {
	out := []releaseSummary{}
	err := s.store.View(func(st *store.State) error {
		a := st.App(r.PathValue("app"))
		if a == nil {
			return fail(http.StatusNotFound, "app %q not found", r.PathValue("app"))
		}
		for _, rel := range a.Releases {
			out = append(out, summariseRelease(rel))
		}
		return nil
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// --- tokens ---

type tokenView struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	Role       string     `json:"role"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at"`
}

// MaxTokens is how many tokens one app may have.
const MaxTokens = 50

// createToken makes a token for one app. The secret is in the answer and is
// not stored, so it cannot be shown again.
func (s *Server) createToken(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name string `json:"name"`
		Role string `json:"role"`
	}
	if err := readJSON(w, r, &req); err != nil {
		writeErr(w, err)
		return
	}
	name, err := cleanName(req.Name)
	if err != nil {
		writeErr(w, err)
		return
	}
	if roleByName[req.Role] == 0 {
		writeErr(w, fail(http.StatusBadRequest, "role must be read, publish or admin"))
		return
	}
	id, err := randomHex(6)
	if err != nil {
		writeErr(w, err)
		return
	}
	secret, err := randomHex(24)
	if err != nil {
		writeErr(w, err)
		return
	}
	secret = tokenPrefix + secret
	tok := &store.Token{ID: "tok_" + id, Name: name, Role: req.Role, Hash: hashToken(secret), CreatedAt: time.Now().UTC()}
	err = s.store.Update(func(st *store.State) error {
		a := st.App(r.PathValue("app"))
		if a == nil {
			return fail(http.StatusNotFound, "app %q not found", r.PathValue("app"))
		}
		if len(a.Tokens) >= MaxTokens {
			return fail(http.StatusConflict, "this app already has %d tokens; revoke one first", MaxTokens)
		}
		for _, t := range a.Tokens {
			if t.Name == name {
				return fail(http.StatusConflict, "a token named %q already exists", name)
			}
		}
		a.Tokens = append(a.Tokens, tok)
		a.Log(who(r).Name, "token.create", name+" ("+req.Role+")")
		return nil
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{"id": tok.ID, "name": tok.Name, "role": tok.Role, "token": secret})
}

func (s *Server) listTokens(w http.ResponseWriter, r *http.Request) {
	out := []tokenView{}
	err := s.store.View(func(st *store.State) error {
		a := st.App(r.PathValue("app"))
		if a == nil {
			return fail(http.StatusNotFound, "app %q not found", r.PathValue("app"))
		}
		for _, t := range a.Tokens {
			v := tokenView{ID: t.ID, Name: t.Name, Role: t.Role, CreatedAt: t.CreatedAt}
			if !t.LastUsedAt.IsZero() {
				at := t.LastUsedAt
				v.LastUsedAt = &at
			}
			out = append(out, v)
		}
		return nil
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) deleteToken(w http.ResponseWriter, r *http.Request) {
	err := s.store.Update(func(st *store.State) error {
		a := st.App(r.PathValue("app"))
		if a == nil {
			return fail(http.StatusNotFound, "app %q not found", r.PathValue("app"))
		}
		i := slices.IndexFunc(a.Tokens, func(t *store.Token) bool { return t.ID == r.PathValue("token") })
		if i < 0 {
			return fail(http.StatusNotFound, "token %q not found", r.PathValue("token"))
		}
		a.Log(who(r).Name, "token.revoke", a.Tokens[i].Name)
		a.Tokens = slices.Delete(a.Tokens, i, i+1)
		return nil
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// audit returns the app's change log, newest first.
func (s *Server) audit(w http.ResponseWriter, r *http.Request) {
	out := []store.AuditEntry{}
	err := s.store.View(func(st *store.State) error {
		a := st.App(r.PathValue("app"))
		if a == nil {
			return fail(http.StatusNotFound, "app %q not found", r.PathValue("app"))
		}
		out = append(out, a.Audit...)
		return nil
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	slices.Reverse(out)
	writeJSON(w, http.StatusOK, out)
}
