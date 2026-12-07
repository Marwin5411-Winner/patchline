// Package store keeps patchline's metadata and artifact blobs.
//
// This implementation is a single JSON file plus a directory of blobs, with
// the whole state held in memory. Reads never touch the disk. Admin changes
// rewrite the file at once; event counters are written by Flush. It serves
// one server process: running several needs a database-backed store behind
// the same View/Update shape.
package store

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"patchline/internal/signing"
)

type Artifact struct {
	SHA256     string             `json:"sha256"`
	Size       int64              `json:"size"`
	Signatures signing.Signatures `json:"signatures"`
	Format     string             `json:"format"`
}

type Patch struct {
	Number         int                 `json:"number"`
	Artifacts      map[string]Artifact `json:"artifacts"` // keyed by arch
	RolloutPercent int                 `json:"rollout_percent"`
	RolledBack     bool                `json:"rolled_back"`
	CreatedAt      time.Time           `json:"created_at"`
	Events         map[string]int64    `json:"events"`
	Note           string              `json:"note,omitempty"`
	CreatedBy      string              `json:"created_by,omitempty"`
}

type Release struct {
	Version        string            `json:"version"`
	Platform       string            `json:"platform"`
	FlutterVersion string            `json:"flutter_version,omitempty"`
	Base           map[string]string `json:"base"` // arch -> sha256 of the shipped file
	// Fingerprint describes the parts of the build a patch cannot change
	// (engine, native libraries, dex, assets). The server only stores it; the
	// CLI compares a patch build against it before publishing.
	Fingerprint map[string]string `json:"fingerprint,omitempty"`
	Patches     []*Patch          `json:"patches"`
	// LastPatch is the highest number ever handed out. Numbers are never
	// reused, even after a draft is deleted, because signatures name them.
	LastPatch int       `json:"last_patch"`
	CreatedAt time.Time `json:"created_at"`
	// Checks counts update checks per UTC day ("2006-01-02") by the patch
	// number the device was running ("0" is the store build). It counts
	// requests, not devices.
	Checks map[string]map[string]int64 `json:"checks,omitempty"`
}

// Token lets a person or a CI job act on one app. Only a hash of the secret
// is kept.
type Token struct {
	ID         string    `json:"id"`
	Name       string    `json:"name"`
	Role       string    `json:"role"`
	Hash       string    `json:"hash"` // hex sha256 of the secret
	CreatedAt  time.Time `json:"created_at"`
	LastUsedAt time.Time `json:"last_used_at,omitzero"`
}

// AuditEntry records one change made through the admin API.
type AuditEntry struct {
	At     time.Time `json:"at"`
	Actor  string    `json:"actor"` // "root" or a token's name
	Action string    `json:"action"`
	Detail string    `json:"detail,omitempty"`
}

// MaxAudit is how many audit entries an app keeps; older ones are dropped.
const MaxAudit = 500

type App struct {
	ID        string       `json:"id"`
	Name      string       `json:"name"`
	PublicKey string       `json:"public_key"`
	Releases  []*Release   `json:"releases"`
	Tokens    []*Token     `json:"tokens,omitempty"`
	Audit     []AuditEntry `json:"audit,omitempty"`
	CreatedAt time.Time    `json:"created_at"`
}

// Log appends an audit entry, dropping the oldest beyond MaxAudit.
func (a *App) Log(actor, action, detail string) {
	a.Audit = append(a.Audit, AuditEntry{At: time.Now().UTC(), Actor: actor, Action: action, Detail: detail})
	if n := len(a.Audit) - MaxAudit; n > 0 {
		a.Audit = append(a.Audit[:0], a.Audit[n:]...)
	}
}

// State is everything the store persists apart from blobs.
type State struct {
	Apps []*App `json:"apps"`
}

func (s *State) App(id string) *App {
	for _, a := range s.Apps {
		if a.ID == id {
			return a
		}
	}
	return nil
}

func (a *App) Release(platform, version string) *Release {
	for _, r := range a.Releases {
		if r.Platform == platform && r.Version == version {
			return r
		}
	}
	return nil
}

func (r *Release) Patch(number int) *Patch {
	for _, p := range r.Patches {
		if p.Number == number {
			return p
		}
	}
	return nil
}

type Store struct {
	mu    sync.RWMutex
	dir   string
	state State
	dirty bool // in-memory state is ahead of the file
}

// Open loads the store in dir, creating it if needed.
func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(filepath.Join(dir, "blobs"), 0o750); err != nil {
		return nil, err
	}
	s := &Store{dir: dir}
	b, err := os.ReadFile(s.statePath())
	switch {
	case errors.Is(err, os.ErrNotExist):
		return s, nil
	case err != nil:
		return nil, err
	}
	if err := json.Unmarshal(b, &s.state); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) statePath() string { return filepath.Join(s.dir, "state.json") }

// View runs fn with read access to the state. fn must not keep pointers into
// the state after it returns.
func (s *Store) View(fn func(*State) error) error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return fn(&s.state)
}

// Update runs fn and, if it returns nil, writes the state to disk. If fn
// fails the in-memory state is reloaded from disk, so a half-applied change
// is not kept.
func (s *Store) Update(fn func(*State) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	// Write pending counters first, so a reload below cannot lose them.
	if s.dirty {
		if err := s.save(); err != nil {
			return err
		}
	}
	if err := fn(&s.state); err != nil {
		s.reload()
		return err
	}
	return s.save()
}

// Count runs fn, which may only change event counters and must change
// nothing if it returns an error. The change is kept in memory and reaches
// the disk on the next Flush or Update, so a crash can lose the last few
// counts but never anything else.
func (s *Store) Count(fn func(*State) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := fn(&s.state); err != nil {
		return err
	}
	s.dirty = true
	return nil
}

// Flush writes pending counters to disk. Call it periodically and before
// exiting.
func (s *Store) Flush() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.dirty {
		return nil
	}
	return s.save()
}

func (s *Store) reload() {
	var st State
	if b, err := os.ReadFile(s.statePath()); err == nil {
		if json.Unmarshal(b, &st) != nil {
			return
		}
	}
	s.state = st
}

func (s *Store) save() error {
	b, err := json.MarshalIndent(&s.state, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.statePath() + ".tmp"
	if err := os.WriteFile(tmp, b, 0o640); err != nil {
		return err
	}
	if err := os.Rename(tmp, s.statePath()); err != nil {
		return err
	}
	s.dirty = false
	return nil
}

// StagedBlob is an uploaded artifact that has been hashed but is not yet
// visible. Call Commit to keep it or Discard to drop it.
type StagedBlob struct {
	SHA256 string
	Size   int64
	tmp    string
	final  string
}

// StageBlob reads r into a temporary file and returns its digest and size.
func (s *Store) StageBlob(r io.Reader) (*StagedBlob, error) {
	f, err := os.CreateTemp(filepath.Join(s.dir, "blobs"), "upload-*")
	if err != nil {
		return nil, err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), r)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(f.Name())
		return nil, err
	}
	sum := hex.EncodeToString(h.Sum(nil))
	return &StagedBlob{SHA256: sum, Size: n, tmp: f.Name(), final: s.blobPath(sum)}, nil
}

func (b *StagedBlob) Commit() error {
	if _, err := os.Stat(b.final); err == nil {
		return os.Remove(b.tmp) // identical content is already stored
	}
	return os.Rename(b.tmp, b.final)
}

func (b *StagedBlob) Discard() { os.Remove(b.tmp) }

// HasBlob reports whether a committed blob exists.
func (s *Store) HasBlob(sha string) bool {
	_, err := os.Stat(s.blobPath(sha))
	return err == nil
}

// RemoveBlob deletes a committed blob. The caller makes sure nothing refers
// to it.
func (s *Store) RemoveBlob(sha string) error {
	err := os.Remove(s.blobPath(sha))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func (s *Store) blobPath(sha string) string { return filepath.Join(s.dir, "blobs", sha) }

// OpenBlob opens a committed blob by digest. The caller validates sha.
func (s *Store) OpenBlob(sha string) (*os.File, error) { return os.Open(s.blobPath(sha)) }
