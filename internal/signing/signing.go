// Package signing implements patchline's hybrid patch signatures.
//
// Every patch carries two signatures over the same payload: Ed25519 and
// ML-DSA-65 (FIPS 204). A patch is accepted only if both verify, so forging
// one means breaking a classical and a post-quantum scheme at once.
//
// Keys are single-line text:
//
//	patchline-pub-v1:<base64 Ed25519 public key>:<base64 ML-DSA-65 public key>
//	patchline-priv-v1:<base64 Ed25519 seed>:<base64 ML-DSA-65 seed>
package signing

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"
)

const (
	publicPrefix  = "patchline-pub-v1"
	privatePrefix = "patchline-priv-v1"
)

type PublicKey struct {
	ed ed25519.PublicKey
	ml *mldsa.PublicKey
}

type PrivateKey struct {
	ed ed25519.PrivateKey
	ml *mldsa.PrivateKey
}

// Signatures is the pair of base64 signatures carried with every artifact.
type Signatures struct {
	Ed25519 string `json:"ed25519"`
	MLDSA65 string `json:"mldsa65"`
}

var b64 = base64.StdEncoding

func encodeKey(prefix string, parts ...[]byte) string {
	out := prefix
	for _, p := range parts {
		out += ":" + b64.EncodeToString(p)
	}
	return out
}

func decodeKey(s, prefix string) (ed, ml []byte, err error) {
	fields := strings.Split(strings.TrimSpace(s), ":")
	if len(fields) != 3 || fields[0] != prefix {
		return nil, nil, errors.New("expected " + prefix + ":<base64>:<base64>")
	}
	if ed, err = b64.DecodeString(fields[1]); err != nil {
		return nil, nil, errors.New("Ed25519 part is not base64")
	}
	if ml, err = b64.DecodeString(fields[2]); err != nil {
		return nil, nil, errors.New("ML-DSA-65 part is not base64")
	}
	return ed, ml, nil
}

// NewPrivateKey builds a key from its two 32-byte seeds.
func NewPrivateKey(edSeed, mlSeed []byte) (*PrivateKey, error) {
	if len(edSeed) != ed25519.SeedSize {
		return nil, errors.New("Ed25519 seed must be 32 bytes")
	}
	ml, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), mlSeed)
	if err != nil {
		return nil, err
	}
	return &PrivateKey{ed: ed25519.NewKeyFromSeed(edSeed), ml: ml}, nil
}

// GenerateKey returns a new key pair in text form.
func GenerateKey() (publicKey, privateKey string, err error) {
	edSeed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(edSeed); err != nil {
		return "", "", err
	}
	ml, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return "", "", err
	}
	priv := &PrivateKey{ed: ed25519.NewKeyFromSeed(edSeed), ml: ml}
	return priv.Public(), encodeKey(privatePrefix, edSeed, ml.Bytes()), nil
}

// Public returns the text form of the matching public key.
func (k *PrivateKey) Public() string {
	return encodeKey(publicPrefix, k.ed.Public().(ed25519.PublicKey), k.ml.PublicKey().Bytes())
}

func ParsePublicKey(s string) (*PublicKey, error) {
	ed, mlBytes, err := decodeKey(s, publicPrefix)
	if err != nil {
		return nil, err
	}
	if len(ed) != ed25519.PublicKeySize {
		return nil, errors.New("Ed25519 public key must be 32 bytes")
	}
	ml, err := mldsa.NewPublicKey(mldsa.MLDSA65(), mlBytes)
	if err != nil {
		return nil, errors.New("invalid ML-DSA-65 public key")
	}
	return &PublicKey{ed: ed, ml: ml}, nil
}

func ParsePrivateKey(s string) (*PrivateKey, error) {
	ed, ml, err := decodeKey(s, privatePrefix)
	if err != nil {
		return nil, err
	}
	return NewPrivateKey(ed, ml)
}

// Sign signs payload with both schemes.
func Sign(priv *PrivateKey, payload []byte) (Signatures, error) {
	ml, err := priv.ml.Sign(rand.Reader, payload, &mldsa.Options{})
	if err != nil {
		return Signatures{}, err
	}
	return Signatures{
		Ed25519: b64.EncodeToString(ed25519.Sign(priv.ed, payload)),
		MLDSA65: b64.EncodeToString(ml),
	}, nil
}

// Verify reports whether both signatures are valid for payload. A missing or
// malformed signature is a failure: there is no single-scheme mode.
func Verify(pub *PublicKey, payload []byte, sigs Signatures) bool {
	ed, err := b64.DecodeString(strings.TrimSpace(sigs.Ed25519))
	if err != nil || len(ed) != ed25519.SignatureSize {
		return false
	}
	ml, err := b64.DecodeString(strings.TrimSpace(sigs.MLDSA65))
	if err != nil || len(ml) != mldsa.MLDSA65SignatureSize {
		return false
	}
	return ed25519.Verify(pub.ed, payload, ed) && mldsa.Verify(pub.ml, payload, ml, &mldsa.Options{}) == nil
}
