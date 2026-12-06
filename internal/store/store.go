// Package store keeps patchline's metadata and artifact blobs.
//
// This implementation is a single JSON file plus a directory of blobs. It is
// meant for development and small installs: every change rewrites the file.
// A database-backed store goes behind the same View/Update shape.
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
}

type Release struct {
	Version        string            `json:"version"`
	Platform       string            `json:"platform"`
	FlutterVersion string            `json:"flutter_version,omitempty"`
	Base           map[string]string `json:"base"` // arch -> sha256 of the shipped file
	Patches        []*Patch          `json:"patches"`
	CreatedAt      time.Time         `json:"created_at"`
}

type App struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	PublicKey string     `json:"public_key"`
	Releases  []*Release `json:"releases"`
	CreatedAt time.Time  `json:"created_at"`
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
	mu    sync.Mutex
	dir   string
	state State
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
	s.mu.Lock()
	defer s.mu.Unlock()
	return fn(&s.state)
}

// Update runs fn and, if it returns nil, writes the state to disk. If fn
// fails the in-memory state is reloaded from disk, so a half-applied change
// is not kept.
func (s *Store) Update(fn func(*State) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := fn(&s.state); err != nil {
		s.reload()
		return err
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
	return os.Rename(tmp, s.statePath())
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

func (s *Store) blobPath(sha string) string { return filepath.Join(s.dir, "blobs", sha) }

// OpenBlob opens a committed blob by digest. The caller validates sha.
func (s *Store) OpenBlob(sha string) (*os.File, error) { return os.Open(s.blobPath(sha)) }
