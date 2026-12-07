// Package server is patchline's HTTP API: an admin half protected by a bearer
// token and a device half that is public.
package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"patchline/internal/protocol"
	"patchline/internal/rollout"
	"patchline/internal/signing"
	"patchline/internal/store"
)

const (
	maxJSONBytes     = 1 << 20
	maxArtifactBytes = 512 << 20
)

type Server struct {
	store      *store.Store
	adminToken string
	publicURL  string
	mux        *http.ServeMux
	// checks holds update-check counts that have not reached the store yet.
	// The check handler is the hot path, so it only bumps a counter here.
	checks sync.Map // checkKey -> *atomic.Int64
}

type checkKey struct{ app, platform, version, day, patch string }

// checkDays is how many days of check counts a release keeps.
const checkDays = 30

// New builds the API. publicURL is the base address devices use to download
// artifacts (for example a CDN in front of this server); if empty, the
// address of the incoming request is used.
func New(st *store.Store, adminToken, publicURL string) *Server {
	s := &Server{
		store:      st,
		adminToken: adminToken,
		publicURL:  strings.TrimRight(publicURL, "/"),
		mux:        http.NewServeMux(),
	}
	const rel = "/v1/admin/apps/{app}/releases/{platform}/{version}"
	s.mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, 200, map[string]bool{"ok": true}) })

	s.mux.HandleFunc("GET /v1/admin/whoami", s.admin(roleRead, s.whoami))
	s.mux.HandleFunc("POST /v1/admin/apps", s.admin(roleRoot, s.createApp))
	s.mux.HandleFunc("GET /v1/admin/apps", s.admin(roleRead, s.listApps))
	s.mux.HandleFunc("GET /v1/admin/apps/{app}", s.admin(roleRead, s.getApp))
	s.mux.HandleFunc("PATCH /v1/admin/apps/{app}", s.admin(roleAdmin, s.updateApp))
	s.mux.HandleFunc("DELETE /v1/admin/apps/{app}", s.admin(roleRoot, s.deleteApp))
	s.mux.HandleFunc("GET /v1/admin/apps/{app}/audit", s.admin(roleRead, s.audit))
	s.mux.HandleFunc("POST /v1/admin/apps/{app}/tokens", s.admin(roleAdmin, s.createToken))
	s.mux.HandleFunc("GET /v1/admin/apps/{app}/tokens", s.admin(roleAdmin, s.listTokens))
	s.mux.HandleFunc("DELETE /v1/admin/apps/{app}/tokens/{token}", s.admin(roleAdmin, s.deleteToken))

	s.mux.HandleFunc("GET /v1/admin/apps/{app}/releases", s.admin(roleRead, s.listReleases))
	s.mux.HandleFunc("POST /v1/admin/apps/{app}/releases", s.admin(rolePublish, s.createRelease))
	s.mux.HandleFunc("GET "+rel, s.admin(roleRead, s.getRelease))
	s.mux.HandleFunc("POST "+rel+"/patches", s.admin(rolePublish, s.createPatch))
	s.mux.HandleFunc("DELETE "+rel+"/patches/{number}", s.admin(rolePublish, s.deletePatch))
	s.mux.HandleFunc("GET "+rel+"/patches", s.admin(roleRead, s.listPatches))
	s.mux.HandleFunc("PUT "+rel+"/patches/{number}/artifacts/{arch}", s.admin(rolePublish, s.uploadArtifact))
	s.mux.HandleFunc("PATCH "+rel+"/patches/{number}", s.admin(rolePublish, s.updatePatch))

	s.mux.HandleFunc("POST /v1/patches/check", s.check)
	s.mux.HandleFunc("POST /v1/events", s.event)
	s.mux.HandleFunc("GET /v1/blobs/{sha}", s.blob)
	return s
}

func (s *Server) Handler() http.Handler { return s.mux }

// httpError carries a status code out of a store transaction.
type httpError struct {
	status int
	msg    string
}

func (e *httpError) Error() string { return e.msg }

func fail(status int, format string, args ...any) error {
	return &httpError{status, fmt.Sprintf(format, args...)}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, err error) {
	var he *httpError
	if errors.As(err, &he) {
		writeJSON(w, he.status, map[string]string{"error": he.msg})
		return
	}
	var tooBig *http.MaxBytesError
	if errors.As(err, &tooBig) {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "request body too large"})
		return
	}
	writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
}

func readJSON(w http.ResponseWriter, r *http.Request, v any) error {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxJSONBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			return err
		}
		return fail(http.StatusBadRequest, "invalid JSON body: %v", err)
	}
	return nil
}

// releaseRef reads and validates the {app}/{platform}/{version} path values.
func releaseRef(r *http.Request) (app, platform, version string, err error) {
	app, platform, version = r.PathValue("app"), r.PathValue("platform"), r.PathValue("version")
	if !protocol.ValidIdent(app) || !protocol.ValidIdent(platform) || !protocol.ValidVersion(version) {
		return "", "", "", fail(http.StatusBadRequest, "invalid app, platform or version")
	}
	return app, platform, version, nil
}

func findRelease(st *store.State, app, platform, version string) (*store.App, *store.Release, error) {
	a := st.App(app)
	if a == nil {
		return nil, nil, fail(http.StatusNotFound, "app %q not found", app)
	}
	rel := a.Release(platform, version)
	if rel == nil {
		return nil, nil, fail(http.StatusNotFound, "release %s %s not found", platform, version)
	}
	return a, rel, nil
}

func findPatch(st *store.State, r *http.Request) (*store.App, *store.Release, *store.Patch, error) {
	app, platform, version, err := releaseRef(r)
	if err != nil {
		return nil, nil, nil, err
	}
	number, err := strconv.Atoi(r.PathValue("number"))
	if err != nil || number < 1 {
		return nil, nil, nil, fail(http.StatusBadRequest, "invalid patch number")
	}
	a, rel, err := findRelease(st, app, platform, version)
	if err != nil {
		return nil, nil, nil, err
	}
	p := rel.Patch(number)
	if p == nil {
		return nil, nil, nil, fail(http.StatusNotFound, "patch %d not found", number)
	}
	return a, rel, p, nil
}

// --- admin ---

func (s *Server) createRelease(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Version        string            `json:"version"`
		Platform       string            `json:"platform"`
		FlutterVersion string            `json:"flutter_version"`
		Base           map[string]string `json:"base"`
		Fingerprint    map[string]string `json:"fingerprint"`
	}
	if err := readJSON(w, r, &req); err != nil {
		writeErr(w, err)
		return
	}
	appID := r.PathValue("app")
	if !protocol.ValidIdent(appID) || !protocol.ValidIdent(req.Platform) || !protocol.ValidVersion(req.Version) {
		writeErr(w, fail(http.StatusBadRequest, "invalid app, platform or version"))
		return
	}
	if len(req.Base) == 0 {
		writeErr(w, fail(http.StatusBadRequest, "base must list at least one architecture"))
		return
	}
	for arch, sha := range req.Base {
		if !protocol.ValidIdent(arch) || !protocol.ValidSHA256(sha) {
			writeErr(w, fail(http.StatusBadRequest, "base[%q] must be a lowercase hex sha256", arch))
			return
		}
	}
	if len(req.Fingerprint) > 64 {
		writeErr(w, fail(http.StatusBadRequest, "fingerprint has too many entries"))
		return
	}
	for key, sum := range req.Fingerprint {
		if len(key) == 0 || len(key) > 64 || !protocol.ValidSHA256(sum) {
			writeErr(w, fail(http.StatusBadRequest, "fingerprint[%q] must be a lowercase hex sha256", key))
			return
		}
	}
	err := s.store.Update(func(st *store.State) error {
		a := st.App(appID)
		if a == nil {
			return fail(http.StatusNotFound, "app %q not found", appID)
		}
		if a.Release(req.Platform, req.Version) != nil {
			return fail(http.StatusConflict, "release %s %s already exists", req.Platform, req.Version)
		}
		a.Releases = append(a.Releases, &store.Release{
			Version:        req.Version,
			Platform:       req.Platform,
			FlutterVersion: req.FlutterVersion,
			Base:           req.Base,
			Fingerprint:    req.Fingerprint,
			CreatedAt:      time.Now().UTC(),
		})
		a.Log(who(r).Name, "release.create", req.Platform+" "+req.Version)
		return nil
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{"version": req.Version, "platform": req.Platform})
}

// createPatch reserves the next patch number. The patch starts with no
// artifacts and a rollout of 0, so no device sees it until it is published.
func (s *Server) createPatch(w http.ResponseWriter, r *http.Request) {
	app, platform, version, err := releaseRef(r)
	if err != nil {
		writeErr(w, err)
		return
	}
	// The body is optional: {"note": "..."} describes the patch for people.
	var req struct {
		Note string `json:"note"`
	}
	if r.ContentLength != 0 {
		if err := readJSON(w, r, &req); err != nil && !errors.Is(err, io.EOF) {
			writeErr(w, err)
			return
		}
	}
	req.Note = strings.TrimSpace(req.Note)
	if len(req.Note) > 500 {
		writeErr(w, fail(http.StatusBadRequest, "note is too long (max 500 characters)"))
		return
	}
	var number int
	err = s.store.Update(func(st *store.State) error {
		a, rel, err := findRelease(st, app, platform, version)
		if err != nil {
			return err
		}
		// Never reuse a number: a deleted draft may have left signatures for
		// it behind on the publisher's side.
		number = rel.LastPatch
		for _, p := range rel.Patches {
			number = max(number, p.Number)
		}
		number++
		rel.LastPatch = number
		rel.Patches = append(rel.Patches, &store.Patch{
			Number:    number,
			Artifacts: map[string]store.Artifact{},
			Events:    map[string]int64{},
			CreatedAt: time.Now().UTC(),
			Note:      req.Note,
			CreatedBy: who(r).Name,
		})
		a.Log(who(r).Name, "patch.create", fmt.Sprintf("%s %s #%d", platform, version, number))
		return nil
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]int{"number": number})
}

func (s *Server) getRelease(w http.ResponseWriter, r *http.Request) {
	app, platform, version, err := releaseRef(r)
	if err != nil {
		writeErr(w, err)
		return
	}
	var out map[string]any
	err = s.store.View(func(st *store.State) error {
		_, rel, err := findRelease(st, app, platform, version)
		if err != nil {
			return err
		}
		out = map[string]any{
			"version": rel.Version, "platform": rel.Platform, "flutter_version": rel.FlutterVersion,
			"base": maps.Clone(rel.Base), "fingerprint": maps.Clone(rel.Fingerprint), "patches": len(rel.Patches),
		}
		return nil
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// deletePatch removes a patch that was never published, so a failed push
// does not leave an empty patch behind. Its number is not reused.
func (s *Server) deletePatch(w http.ResponseWriter, r *http.Request) {
	err := s.store.Update(func(st *store.State) error {
		a, rel, p, err := findPatch(st, r)
		if err != nil {
			return err
		}
		if p.RolloutPercent > 0 || p.RolledBack || len(p.Events) > 0 {
			return fail(http.StatusConflict, "patch %d has been published; roll it back instead", p.Number)
		}
		rel.Patches = slices.DeleteFunc(rel.Patches, func(x *store.Patch) bool { return x == p })
		a.Log(who(r).Name, "patch.delete", fmt.Sprintf("%s %s #%d", rel.Platform, rel.Version, p.Number))
		return nil
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) listPatches(w http.ResponseWriter, r *http.Request) {
	app, platform, version, err := releaseRef(r)
	if err != nil {
		writeErr(w, err)
		return
	}
	var out []byte
	err = s.store.View(func(st *store.State) error {
		_, rel, err := findRelease(st, app, platform, version)
		if err != nil {
			return err
		}
		patches := rel.Patches
		if patches == nil {
			patches = []*store.Patch{}
		}
		out, err = json.Marshal(patches) // serialised while the lock is held
		return err
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write(out)
}

// uploadArtifact stores one architecture's artifact. The signature is checked
// against the app's public key before anything is kept, so the server never
// serves a file the signing key holder did not approve.
func (s *Server) uploadArtifact(w http.ResponseWriter, r *http.Request) {
	arch := r.PathValue("arch")
	sigs := signing.Signatures{
		Ed25519: strings.TrimSpace(r.Header.Get(protocol.HeaderSignatureEd25519)),
		MLDSA65: strings.TrimSpace(r.Header.Get(protocol.HeaderSignatureMLDSA65)),
	}
	format := r.Header.Get("X-Patchline-Format")
	if format == "" {
		format = protocol.FormatFull
	}
	if !protocol.ValidIdent(arch) || sigs.Ed25519 == "" || sigs.MLDSA65 == "" || format != protocol.FormatFull {
		writeErr(w, fail(http.StatusBadRequest, "need a valid arch, both signature headers (%s, %s) and format %q",
			protocol.HeaderSignatureEd25519, protocol.HeaderSignatureMLDSA65, protocol.FormatFull))
		return
	}

	// Look the patch up first so a bad request is refused before the upload
	// is read.
	var appID, publicKey, platform, version string
	var number int
	err := s.store.View(func(st *store.State) error {
		a, rel, p, err := findPatch(st, r)
		if err != nil {
			return err
		}
		if _, ok := rel.Base[arch]; !ok {
			return fail(http.StatusBadRequest, "release has no base artifact for arch %q", arch)
		}
		if p.RolloutPercent > 0 {
			return fail(http.StatusConflict, "patch %d is already published; create a new patch instead", p.Number)
		}
		appID, publicKey, platform, version, number = a.ID, a.PublicKey, rel.Platform, rel.Version, p.Number
		return nil
	})
	if err != nil {
		writeErr(w, err)
		return
	}

	blob, err := s.store.StageBlob(http.MaxBytesReader(w, r.Body, maxArtifactBytes))
	if err != nil {
		writeErr(w, err)
		return
	}
	if blob.Size == 0 {
		blob.Discard()
		writeErr(w, fail(http.StatusBadRequest, "artifact is empty"))
		return
	}
	pub, err := signing.ParsePublicKey(publicKey)
	if err != nil {
		blob.Discard()
		writeErr(w, err)
		return
	}
	payload := protocol.SigningPayload(appID, version, platform, arch, number, blob.SHA256, blob.Size)
	if !signing.Verify(pub, payload, sigs) {
		blob.Discard()
		writeErr(w, fail(http.StatusForbidden, "signatures do not match this app's public key"))
		return
	}
	if err := blob.Commit(); err != nil {
		writeErr(w, err)
		return
	}

	art := store.Artifact{SHA256: blob.SHA256, Size: blob.Size, Signatures: sigs, Format: format}
	err = s.store.Update(func(st *store.State) error {
		a, rel, p, err := findPatch(st, r)
		if err != nil {
			return err
		}
		if p.RolloutPercent > 0 {
			return fail(http.StatusConflict, "patch %d is already published; create a new patch instead", p.Number)
		}
		// Deleting an app removes blobs nothing refers to. If that ran
		// between the commit above and here, the file is gone.
		if !s.store.HasBlob(art.SHA256) {
			return fail(http.StatusConflict, "the upload was removed by a concurrent change; send it again")
		}
		p.Artifacts[arch] = art
		a.Log(who(r).Name, "patch.upload", fmt.Sprintf("%s %s #%d %s", rel.Platform, rel.Version, p.Number, arch))
		return nil
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, art)
}

func (s *Server) updatePatch(w http.ResponseWriter, r *http.Request) {
	var req struct {
		RolloutPercent *int  `json:"rollout_percent"`
		RolledBack     *bool `json:"rolled_back"`
	}
	if err := readJSON(w, r, &req); err != nil {
		writeErr(w, err)
		return
	}
	if req.RolloutPercent != nil && (*req.RolloutPercent < 0 || *req.RolloutPercent > 100) {
		writeErr(w, fail(http.StatusBadRequest, "rollout_percent must be 0-100"))
		return
	}
	var out store.Patch
	err := s.store.Update(func(st *store.State) error {
		a, rel, p, err := findPatch(st, r)
		if err != nil {
			return err
		}
		ref := fmt.Sprintf("%s %s #%d", rel.Platform, rel.Version, p.Number)
		if req.RolloutPercent != nil {
			if *req.RolloutPercent > 0 && len(p.Artifacts) == 0 {
				return fail(http.StatusConflict, "patch %d has no artifacts yet", p.Number)
			}
			if p.RolloutPercent != *req.RolloutPercent {
				a.Log(who(r).Name, "patch.rollout", fmt.Sprintf("%s %d%% -> %d%%", ref, p.RolloutPercent, *req.RolloutPercent))
			}
			p.RolloutPercent = *req.RolloutPercent
		}
		if req.RolledBack != nil {
			if p.RolledBack != *req.RolledBack {
				action := "patch.rollback"
				if !*req.RolledBack {
					action = "patch.restore"
				}
				a.Log(who(r).Name, action, ref)
			}
			p.RolledBack = *req.RolledBack
		}
		out = store.Patch{Number: p.Number, RolloutPercent: p.RolloutPercent, RolledBack: p.RolledBack, CreatedAt: p.CreatedAt}
		return nil
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"number": out.Number, "rollout_percent": out.RolloutPercent, "rolled_back": out.RolledBack,
	})
}

// --- device ---

func (s *Server) check(w http.ResponseWriter, r *http.Request) {
	var req protocol.CheckRequest
	if err := readJSON(w, r, &req); err != nil {
		writeErr(w, err)
		return
	}
	if !protocol.ValidIdent(req.AppID) || !protocol.ValidIdent(req.Platform) || !protocol.ValidIdent(req.Arch) ||
		!protocol.ValidIdent(req.ClientID) || !protocol.ValidVersion(req.ReleaseVersion) || req.PatchNumber < 0 {
		writeErr(w, fail(http.StatusBadRequest, "invalid check request"))
		return
	}
	resp := protocol.CheckResponse{RolledBack: []int{}}
	s.store.View(func(st *store.State) error {
		a := st.App(req.AppID)
		if a == nil {
			return nil
		}
		rel := a.Release(req.Platform, req.ReleaseVersion)
		if rel == nil {
			return nil // unknown release: nothing to offer
		}
		// Count by the patch the device runs. The number comes from the
		// device, so anything that is not a real patch shares one bucket.
		running := "other"
		if req.PatchNumber == 0 || rel.Patch(req.PatchNumber) != nil {
			running = strconv.Itoa(req.PatchNumber)
		}
		s.countCheck(checkKey{a.ID, rel.Platform, rel.Version, time.Now().UTC().Format(time.DateOnly), running})
		var best *store.Patch
		for _, p := range rel.Patches {
			if p.RolledBack {
				resp.RolledBack = append(resp.RolledBack, p.Number)
				continue
			}
			if _, ok := p.Artifacts[req.Arch]; !ok {
				continue
			}
			bucket := rollout.Bucket(a.ID, rel.Version, rel.Platform, p.Number, req.ClientID)
			if !rollout.Includes(p.RolloutPercent, bucket) {
				continue
			}
			if best == nil || p.Number > best.Number {
				best = p
			}
		}
		if best != nil && best.Number != req.PatchNumber {
			// A device on a newer patch than the best one it is entitled to
			// keeps what it has, unless that patch was rolled back.
			current := rel.Patch(req.PatchNumber)
			if best.Number > req.PatchNumber || (current != nil && current.RolledBack) {
				art := best.Artifacts[req.Arch]
				resp.PatchAvailable = true
				resp.Patch = &protocol.PatchInfo{
					Number:      best.Number,
					DownloadURL: s.baseURL(r) + "/v1/blobs/" + art.SHA256,
					SHA256:      art.SHA256,
					Size:        art.Size,
					Signatures:  art.Signatures,
					Format:      art.Format,
				}
			}
		}
		return nil
	})
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) baseURL(r *http.Request) string {
	if s.publicURL != "" {
		return s.publicURL
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

func (s *Server) event(w http.ResponseWriter, r *http.Request) {
	var ev protocol.Event
	if err := readJSON(w, r, &ev); err != nil {
		writeErr(w, err)
		return
	}
	if !protocol.ValidIdent(ev.AppID) || !protocol.ValidIdent(ev.Platform) || !protocol.ValidVersion(ev.ReleaseVersion) ||
		!protocol.EventTypes[ev.Type] || ev.PatchNumber < 1 {
		writeErr(w, fail(http.StatusBadRequest, "invalid event"))
		return
	}
	err := s.store.Count(func(st *store.State) error {
		_, rel, err := findRelease(st, ev.AppID, ev.Platform, ev.ReleaseVersion)
		if err != nil {
			return err
		}
		p := rel.Patch(ev.PatchNumber)
		if p == nil {
			return fail(http.StatusNotFound, "patch %d not found", ev.PatchNumber)
		}
		if p.Events == nil {
			p.Events = map[string]int64{}
		}
		p.Events[ev.Type]++
		return nil
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// blob serves an artifact by digest. Blobs never change, so they can be
// cached forever by a CDN.
func (s *Server) blob(w http.ResponseWriter, r *http.Request) {
	sha := r.PathValue("sha")
	if !protocol.ValidSHA256(sha) {
		writeErr(w, fail(http.StatusBadRequest, "invalid digest"))
		return
	}
	f, err := s.store.OpenBlob(sha)
	if err != nil {
		writeErr(w, fail(http.StatusNotFound, "blob not found"))
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	http.ServeContent(w, r, "", time.Time{}, io.ReadSeeker(f))
}

func (s *Server) countCheck(k checkKey) {
	n, ok := s.checks.Load(k)
	if !ok {
		n, _ = s.checks.LoadOrStore(k, new(atomic.Int64))
	}
	n.(*atomic.Int64).Add(1)
}

// FlushStats moves the check counts gathered since the last call into the
// store, and drops days older than checkDays. Call it before Store.Flush.
func (s *Server) FlushStats() {
	pending := map[checkKey]int64{}
	today := time.Now().UTC().Format(time.DateOnly)
	s.checks.Range(func(k, v any) bool {
		key := k.(checkKey)
		if n := v.(*atomic.Int64).Swap(0); n > 0 {
			pending[key] = n
		} else if key.day != today {
			s.checks.Delete(k) // a finished day; nothing more will arrive
		}
		return true
	})
	if len(pending) == 0 {
		return
	}
	oldest := time.Now().UTC().AddDate(0, 0, -checkDays).Format(time.DateOnly)
	s.store.Count(func(st *store.State) error {
		for k, n := range pending {
			a := st.App(k.app)
			if a == nil {
				continue
			}
			rel := a.Release(k.platform, k.version)
			if rel == nil {
				continue
			}
			if rel.Checks == nil {
				rel.Checks = map[string]map[string]int64{}
			}
			if rel.Checks[k.day] == nil {
				rel.Checks[k.day] = map[string]int64{}
			}
			rel.Checks[k.day][k.patch] += n
			for day := range rel.Checks {
				if day < oldest {
					delete(rel.Checks, day)
				}
			}
		}
		return nil
	})
}
