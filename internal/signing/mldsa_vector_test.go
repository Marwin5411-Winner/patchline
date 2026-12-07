package signing_test

import (
	"bytes"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"testing"
)

// mldsaVectorPath holds ML-DSA-65 signatures made by Go's crypto/mldsa. The
// Dart verifier (sdk/flutter/lib/src/mldsa65.dart) is tested against it, so
// an independent implementation vouches for ours.
//
// Regenerate with: PATCHLINE_UPDATE_VECTOR=1 go test ./internal/signing/
const mldsaVectorPath = "../../sdk/flutter/test/mldsa65_vectors.json"

type mldsaVector struct {
	PublicKey string `json:"public_key"`
	Message   string `json:"message"`
	Signature string `json:"signature"`
}

func TestMLDSAVectors(t *testing.T) {
	b64 := base64.StdEncoding
	if os.Getenv("PATCHLINE_UPDATE_VECTOR") != "" {
		var out []mldsaVector
		for i := 0; i < 24; i++ {
			key, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed(byte(i*7)))
			if err != nil {
				t.Fatal(err)
			}
			// Lengths from empty to several hash blocks.
			msg := bytes.Repeat([]byte{byte(i)}, i*29)
			sig, err := key.Sign(rand.Reader, msg, &mldsa.Options{})
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, mldsaVector{b64.EncodeToString(key.PublicKey().Bytes()), b64.EncodeToString(msg), b64.EncodeToString(sig)})
		}
		b, _ := json.Marshal(out)
		if err := os.WriteFile(mldsaVectorPath, append(b, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile(mldsaVectorPath)
	if err != nil {
		t.Fatal(err)
	}
	var vectors []mldsaVector
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}
	if len(vectors) < 20 {
		t.Fatalf("only %d vectors", len(vectors))
	}
	for i, v := range vectors {
		pk, _ := b64.DecodeString(v.PublicKey)
		msg, _ := b64.DecodeString(v.Message)
		sig, _ := b64.DecodeString(v.Signature)
		pub, err := mldsa.NewPublicKey(mldsa.MLDSA65(), pk)
		if err != nil {
			t.Fatal(err)
		}
		if err := mldsa.Verify(pub, msg, sig, &mldsa.Options{}); err != nil {
			t.Fatalf("vector %d does not verify: %v", i, err)
		}
	}
}
