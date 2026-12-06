// Package protocol defines the wire format shared by the server, the CLI and
// the device SDKs. docs/protocol.md is the human-readable version; keep the
// two in step.
package protocol

import (
	"fmt"
	"regexp"

	"patchline/internal/signing"
)

// SignatureDomain is the first line of every signed payload. Changing the
// payload layout means changing this string, so old signatures stop verifying
// instead of being misread.
const SignatureDomain = "patchline-patch-v1"

const (
	FormatFull = "full" // the artifact is the complete replacement file
)

// Event types a device may report.
var EventTypes = map[string]bool{
	"download":    true,
	"install":     true,
	"launch_ok":   true,
	"launch_fail": true,
	"rollback":    true,
}

var (
	identRe   = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	versionRe = regexp.MustCompile(`^[A-Za-z0-9._+-]{1,64}$`)
	sha256Re  = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// ValidIdent reports whether s is usable as an app id, platform, arch or
// client id. None of these may contain a newline: they are lines of the
// signed payload.
func ValidIdent(s string) bool { return identRe.MatchString(s) }

// ValidVersion reports whether s is a usable release version such as
// "1.4.2+57".
func ValidVersion(s string) bool { return versionRe.MatchString(s) }

// ValidSHA256 reports whether s is a lowercase hex SHA-256 digest.
func ValidSHA256(s string) bool { return sha256Re.MatchString(s) }

// Headers carrying the two signatures on an artifact upload.
const (
	HeaderSignatureEd25519 = "X-Patchline-Signature-Ed25519"
	HeaderSignatureMLDSA65 = "X-Patchline-Signature-Mldsa65"
)

// SigningPayload is the exact byte string that the patch signing key signs
// and that a device verifies before installing. It binds the artifact to one
// app, release, platform, architecture and patch number, so a validly signed
// artifact cannot be replayed against a different release.
func SigningPayload(appID, releaseVersion, platform, arch string, number int, sha256hex string, size int64) []byte {
	return []byte(fmt.Sprintf("%s\n%s\n%s\n%s\n%s\n%d\n%s\n%d\n",
		SignatureDomain, appID, releaseVersion, platform, arch, number, sha256hex, size))
}

// CheckRequest is sent by a device to POST /v1/patches/check.
type CheckRequest struct {
	AppID          string `json:"app_id"`
	ReleaseVersion string `json:"release_version"`
	Platform       string `json:"platform"`
	Arch           string `json:"arch"`
	// PatchNumber is the patch the device is running now; 0 means the store
	// build with no patch.
	PatchNumber int `json:"patch_number"`
	// ClientID is a random per-install id. It is used only to place the
	// device in a rollout bucket.
	ClientID string `json:"client_id"`
}

// PatchInfo describes one downloadable artifact.
type PatchInfo struct {
	Number      int                `json:"number"`
	DownloadURL string             `json:"download_url"`
	SHA256      string             `json:"sha256"`
	Size        int64              `json:"size"`
	Signatures  signing.Signatures `json:"signatures"`
	Format      string             `json:"format"`
}

// CheckResponse is the answer to a CheckRequest.
type CheckResponse struct {
	PatchAvailable bool       `json:"patch_available"`
	Patch          *PatchInfo `json:"patch,omitempty"`
	// RolledBack lists patch numbers of this release that were withdrawn. A
	// device running one of them must return to the store build.
	RolledBack []int `json:"rolled_back_patch_numbers"`
}

// Event is sent by a device to POST /v1/events.
type Event struct {
	AppID          string `json:"app_id"`
	ReleaseVersion string `json:"release_version"`
	Platform       string `json:"platform"`
	PatchNumber    int    `json:"patch_number"`
	Type           string `json:"type"`
}
