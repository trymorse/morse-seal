// test-kind: Recorded data and cross-app parity checks

package morsereceipt

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/trymorse/morse-seal/verify"
)

type mldsa65Vector struct {
	Name               string          `json:"name"`
	Environment        string          `json:"environment"`
	SeedHex            string          `json:"seed_hex"`
	PublicKeyBase64    string          `json:"public_key_base64"`
	KeyID              string          `json:"key_id"`
	KeyBindingNonceHex string          `json:"key_binding_nonce_hex"`
	CanonicalUnsigned  string          `json:"canonical_unsigned"`
	SigningInputHex    string          `json:"signing_input_hex"`
	SignatureBase64    string          `json:"signature_base64"`
	SignedReceipt      json.RawMessage `json:"signed_receipt"`
}

type mldsa65VectorFile struct {
	Vectors []mldsa65Vector `json:"vectors"`
}

func readReceiptVectorFile(t *testing.T, path string) mldsa65VectorFile {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var vf mldsa65VectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("unmarshal %s: %v", path, err)
	}
	return vf
}

func verifyMLDSA65VectorKeyAndInput(t *testing.T, v mldsa65Vector) ([]byte, [32]byte) {
	t.Helper()
	seed, err := hex.DecodeString(v.SeedHex)
	if err != nil {
		t.Fatalf("seed hex: %v", err)
	}
	priv, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil {
		t.Fatalf("NewPrivateKey: %v", err)
	}
	pub := priv.PublicKey().Bytes()
	if got := base64.StdEncoding.EncodeToString(pub); got != v.PublicKeyBase64 {
		t.Fatalf("public key mismatch: got len %d, want len %d", len(got), len(v.PublicKeyBase64))
	}
	if got := KeyID(pub); got != v.KeyID {
		t.Fatalf("KeyID = %q, want %q", got, v.KeyID)
	}
	nonce, err := KeyBindingNonce(v.Environment, pub)
	if err != nil || hex.EncodeToString(nonce[:]) != v.KeyBindingNonceHex {
		t.Fatalf("KeyBindingNonce err=%v got=%x want=%s", err, nonce, v.KeyBindingNonceHex)
	}
	input, sig, err := SigningInput(v.SignedReceipt)
	if err != nil || hex.EncodeToString(input) != v.SigningInputHex || len(sig) != MLDSA65SignatureSize {
		t.Fatalf("SigningInput err=%v sigLen=%d", err, len(sig))
	}
	return pub, nonce
}

func TestMLDSA65GoldenVectors(t *testing.T) {
	vf := readReceiptVectorFile(t, "testdata/vectors_mldsa65.json")
	if len(vf.Vectors) < 2 {
		t.Fatalf("expected at least 2 ML-DSA-65 vectors, got %d", len(vf.Vectors))
	}
	for _, v := range vf.Vectors {
		t.Run(v.Name, func(t *testing.T) {
			pub, nonce := verifyMLDSA65VectorKeyAndInput(t, v)
			verified, err := Verify(v.SignedReceipt, pub)
			if err != nil {
				t.Fatalf("Verify: %v", err)
			}
			if verified.Version != VersionMLDSA65 || verified.Environment != v.Environment || verified.KeyID != v.KeyID {
				t.Fatalf("unexpected verified receipt metadata: %+v", verified)
			}
			standInDoc := verify.StandIn{
				Environment: v.Environment,
				PublicKey:   make([]byte, 32),
				Nonce:       nonce[:],
				IssuedAt:    time.Unix(1765100123, 0),
			}.Document()
			bundleRaw, _ := json.Marshal(Bundle{
				Receipt: v.SignedReceipt,
				KeyAttestation: KeyAttestation{
					KeyID:     v.KeyID,
					PublicKey: v.PublicKeyBase64,
					Document:  base64.StdEncoding.EncodeToString(standInDoc),
				},
			})
			bRes, err := VerifyBundle(bundleRaw, v.Environment, true, verify.Expectation{})
			if err != nil || bRes.ReceiptID != verified.ReceiptID {
				t.Fatalf("VerifyBundle stand-in: err=%v id=%q want=%q", err, bRes.ReceiptID, verified.ReceiptID)
			}
		})
	}
}

func flipReceiptSig(t *testing.T, raw []byte) []byte {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("unmarshal receipt: %v", err)
	}
	sigStr, ok := m["signature"].(string)
	if !ok {
		t.Fatalf("expected string signature field")
	}
	sigBytes, err := base64.StdEncoding.DecodeString(sigStr)
	if err != nil {
		t.Fatalf("decode sig: %v", err)
	}
	sigBytes[0] ^= 0x01
	m["signature"] = base64.StdEncoding.EncodeToString(sigBytes)
	out, _ := json.Marshal(m)
	return out
}

func TestMLDSA65BoundedVersionKeyBinding(t *testing.T) {
	vf1 := readReceiptVectorFile(t, "testdata/vectors.json")
	vf2 := readReceiptVectorFile(t, "testdata/vectors_mldsa65.json")

	edPub, _ := base64.StdEncoding.DecodeString(vf1.Vectors[0].PublicKeyBase64)
	mlPub, _ := base64.StdEncoding.DecodeString(vf2.Vectors[0].PublicKeyBase64)
	v1Raw := vf1.Vectors[0].SignedReceipt
	v2Raw := vf2.Vectors[0].SignedReceipt

	var v3Map map[string]any
	_ = json.Unmarshal(v2Raw, &v3Map)
	v3Map["version"] = 3
	v3Raw, _ := json.Marshal(v3Map)

	payloads := []struct {
		name  string
		ver   int
		valid bool
		raw   []byte
	}{
		{"v1-valid", 1, true, v1Raw},
		{"v1-flipped", 1, false, flipReceiptSig(t, v1Raw)},
		{"v2-valid", 2, true, v2Raw},
		{"v2-flipped", 2, false, flipReceiptSig(t, v2Raw)},
		{"v3-unknown", 3, false, v3Raw},
	}
	keys := []struct {
		name string
		ver  int
		pub  []byte
	}{
		{"ed25519", 1, edPub},
		{"mldsa65", 2, mlPub},
		{"bad-len", 0, []byte{1, 2, 3, 4}},
	}
	for _, p := range payloads {
		for _, k := range keys {
			wantOK := p.valid && p.ver == k.ver
			_, err := Verify(p.raw, k.pub)
			if wantOK && err != nil {
				t.Errorf("payload=%s key=%s: unexpected err %v", p.name, k.name, err)
			}
			if !wantOK && err == nil {
				t.Errorf("payload=%s key=%s: expected rejection, got nil", p.name, k.name)
			}
		}
	}
	if _, err := Verify(v2Raw, ed25519.PublicKey(edPub)); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("v2 receipt with Ed25519 key: err = %v, want ErrInvalidSignature", err)
	}
	if _, err := Verify(v1Raw, mlPub); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("v1 receipt with ML-DSA-65 key: err = %v, want ErrInvalidSignature", err)
	}
}
