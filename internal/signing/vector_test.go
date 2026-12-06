package signing_test

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"patchline/internal/protocol"
	"patchline/internal/signing"
)

// vectorPath is one fixture checked by all three implementations: this test,
// the Dart test (sdk/flutter/test/protocol_test.dart) and the Kotlin test
// (MldsaVerifierTest). It pins the payload layout, the key format and the
// signature encodings, so the sides cannot drift apart unnoticed.
//
// Regenerate with: PATCHLINE_UPDATE_VECTOR=1 go test ./internal/signing/
const vectorPath = "../../sdk/flutter/android/src/test/resources/hybrid_vector.json"

type vector struct {
	PublicKey  string             `json:"public_key"`
	Payload    string             `json:"payload"`
	Signatures signing.Signatures `json:"signatures"`
}

func seed(first byte) []byte {
	b := make([]byte, 32)
	for i := range b {
		b[i] = first + byte(i)
	}
	return b
}

func vectorPayload() []byte {
	return protocol.SigningPayload("app_demo", "1.0.0+1", "android", "arm64", 3, strings.Repeat("ab", 32), 1234)
}

func TestSharedVector(t *testing.T) {
	priv, err := signing.NewPrivateKey(seed(1), seed(101))
	if err != nil {
		t.Fatal(err)
	}
	if os.Getenv("PATCHLINE_UPDATE_VECTOR") != "" {
		sigs, err := signing.Sign(priv, vectorPayload())
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.MarshalIndent(vector{priv.Public(), string(vectorPayload()), sigs}, "", "  ")
		if err := os.WriteFile(vectorPath, append(b, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	b, err := os.ReadFile(vectorPath)
	if err != nil {
		t.Fatal(err)
	}
	var v vector
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	if v.PublicKey != priv.Public() {
		t.Fatal("fixture public key is not the one derived from the fixed seeds")
	}
	if v.Payload != string(vectorPayload()) {
		t.Fatalf("payload layout changed:\n%q\nfixture has\n%q", vectorPayload(), v.Payload)
	}
	pub, err := signing.ParsePublicKey(v.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if !signing.Verify(pub, []byte(v.Payload), v.Signatures) {
		t.Fatal("fixture signatures do not verify")
	}
}

func TestBothSignaturesAreRequired(t *testing.T) {
	pubText, privText, err := signing.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	priv, err := signing.ParsePrivateKey(privText)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := signing.ParsePublicKey(pubText)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("payload")
	good, err := signing.Sign(priv, payload)
	if err != nil {
		t.Fatal(err)
	}
	if !signing.Verify(pub, payload, good) {
		t.Fatal("a fresh hybrid signature does not verify")
	}
	other, _ := signing.Sign(priv, []byte("something else"))

	cases := map[string]signing.Signatures{
		"Ed25519 missing":        {MLDSA65: good.MLDSA65},
		"ML-DSA missing":         {Ed25519: good.Ed25519},
		"Ed25519 for other data": {Ed25519: other.Ed25519, MLDSA65: good.MLDSA65},
		"ML-DSA for other data":  {Ed25519: good.Ed25519, MLDSA65: other.MLDSA65},
		"signatures swapped":     {Ed25519: good.MLDSA65, MLDSA65: good.Ed25519},
		"both empty":             {},
	}
	for name, sigs := range cases {
		if signing.Verify(pub, payload, sigs) {
			t.Errorf("%s: accepted", name)
		}
	}
}
