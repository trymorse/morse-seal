// test-kind: Recorded data and cross-app parity checks

package morsereceipt

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/trymorse/morse-seal/verify"
	"github.com/trymorse/morse-seal/verify/verifytest"
)

type goldenFile struct {
	Description string         `json:"description"`
	Vectors     []goldenVector `json:"vectors"`
}

type goldenVector struct {
	Name              string          `json:"name"`
	Environment       string          `json:"environment"`
	SeedHex           string          `json:"seed_hex"`
	PublicKeyBase64   string          `json:"public_key_base64"`
	KeyID             string          `json:"key_id"`
	KeyBindingNonce   string          `json:"key_binding_nonce_hex"`
	CanonicalUnsigned string          `json:"canonical_unsigned"`
	SigningInputHex   string          `json:"signing_input_hex"`
	SignatureBase64   string          `json:"signature_base64"`
	SignedReceipt     json.RawMessage `json:"signed_receipt"`
}

func TestSignAndVerifyRoundTrip(t *testing.T) {
	signer, err := NewSigner("prod")
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}
	id := NewReceiptID()
	if !IsReceiptID(id) {
		t.Fatalf("generated id %q is not a valid receipt id", id)
	}
	reqHash := sha256.Sum256([]byte(`{"model":"claude-sonnet-4","messages":[{"role":"user","content":"hi"}]}`))
	resHash := sha256.Sum256([]byte(`data: {"choices":[{"delta":{"content":"hello"}}]}\n\ndata: [DONE]\n\n`))

	r := Receipt{
		ReceiptID: id,
		IssuedAt:  1765100000,
		Enclave: EnclaveInfo{
			PCR0:               strings.Repeat("a", 96),
			RoutesSHA256:       strings.Repeat("b", 64),
			VendorPinsSequence: 723,
			VendorPinsSHA256:   strings.Repeat("c", 64),
		},
		Request: RequestInfo{
			Dialect:    "chat_completions",
			Method:     "POST",
			Path:       "/v1/chat/completions",
			BodySHA256: hex.EncodeToString(reqHash[:]),
			Nonce:      "test-nonce-123",
			Transport:  "sealed",
		},
		Route: RouteInfo{
			Model:     "claude-sonnet-4",
			Tier:      "tee",
			Provider:  "phala",
			Endpoint:  "phala/claude-sonnet-4",
			Retention: "zero",
			Framing:   "none",
		},
		PrivacyVeil: VeilInfo{Applied: true, EntitiesMasked: 2},
		Upstream: &UpstreamInfo{
			Attester:        "phala",
			Transport:       "attested_pinned_tls",
			TLSSPKISHA256:   strings.Repeat("d", 64),
			VendorReceiptID: "rcpt-0123456789abcdef01234567",
			SessionID:       "sess-1",
		},
		Response: ResponseInfo{
			Status:       200,
			Stream:       true,
			BodySHA256:   hex.EncodeToString(resHash[:]),
			FinishReason: "stop",
			Usage:        &UsageInfo{PromptTokens: 12, CompletionTokens: 34, ReasoningTokens: 5},
		},
	}

	raw, err := signer.Sign(r)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	got, err := Verify(raw, signer.PublicKey())
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if got.ReceiptID != id || got.KeyID != signer.KeyID() || got.Environment != "prod" {
		t.Fatalf("unexpected verified header fields: %+v", got)
	}
	if got.Upstream == nil || got.Upstream.VendorReceiptID != "rcpt-0123456789abcdef01234567" {
		t.Fatalf("unexpected upstream: %+v", got.Upstream)
	}
	if got.PrivacyVeil.EntitiesMasked != 2 || !got.PrivacyVeil.Applied {
		t.Fatalf("unexpected privacy_veil: %+v", got.PrivacyVeil)
	}
}

func TestVerifyRejectsTamperingAndWrongKey(t *testing.T) {
	signer, err := NewSigner("dev")
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}
	other, err := NewSigner("dev")
	if err != nil {
		t.Fatalf("NewSigner other: %v", err)
	}
	raw, err := signer.Sign(Receipt{
		ReceiptID: NewReceiptID(),
		IssuedAt:  1765100001,
		Request:   RequestInfo{Dialect: "chat_completions", Method: "POST", Path: "/v1/chat/completions", BodySHA256: strings.Repeat("1", 64), Transport: "plain"},
		Route:     RouteInfo{Model: "m", Tier: "private", Endpoint: "ep", Framing: "none"},
		Response:  ResponseInfo{Status: 200, BodySHA256: strings.Repeat("2", 64)},
	})
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if _, err := Verify(raw, other.PublicKey()); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("wrong key: got %v, want ErrInvalidSignature", err)
	}
	tampered := bytes.Replace(raw, []byte(`"private"`), []byte(`"tee"`), 1)
	if _, err := Verify(tampered, signer.PublicKey()); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("tampered payload: got %v, want ErrInvalidSignature", err)
	}
	injected := bytes.Replace(raw, []byte(`"version":1`), []byte(`"extra":true,"version":1`), 1)
	if _, err := Verify(injected, signer.PublicKey()); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("injected field: got %v, want ErrInvalidSignature", err)
	}
	if _, err := Verify([]byte("{not-json"), signer.PublicKey()); !errors.Is(err, ErrInvalidPayload) {
		t.Fatalf("malformed json: got %v, want ErrInvalidPayload", err)
	}
	input, _, err := SigningInput(raw)
	if err != nil {
		t.Fatalf("SigningInput: %v", err)
	}
	wrongDomainInput := append([]byte("wrong-domain/1\x00"), input[len(SigningDomain):]...)
	wrongSig := base64.StdEncoding.EncodeToString(ed25519.Sign(signer.priv, wrongDomainInput))
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	obj["signature"] = wrongSig
	wrongDomainRaw, _ := json.Marshal(obj)
	if _, err := Verify(wrongDomainRaw, signer.PublicKey()); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("wrong domain separator: got %v, want ErrInvalidSignature", err)
	}
}

func TestVerifyBundleStandInAndNonceMismatch(t *testing.T) {
	signer, err := NewSigner("dev")
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}
	hpkePub := make([]byte, 32)
	doc := verify.StandIn{
		Environment: "dev",
		PublicKey:   hpkePub,
		Nonce:       signer.Nonce(),
		IssuedAt:    time.Unix(1765100000, 0),
	}.Document()

	rawReceipt, err := signer.Sign(Receipt{
		ReceiptID: NewReceiptID(),
		IssuedAt:  1765100000,
		Request:   RequestInfo{Dialect: "chat_completions", Method: "POST", Path: "/v1/chat/completions", BodySHA256: strings.Repeat("a", 64), Transport: "sealed"},
		Route:     RouteInfo{Model: "m", Tier: "anon", Endpoint: "ep", Framing: "none"},
		Response:  ResponseInfo{Status: 200, BodySHA256: strings.Repeat("b", 64)},
	})
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	bundleBytes, err := json.Marshal(Bundle{
		Receipt:        rawReceipt,
		KeyAttestation: signer.KeyAttestation(doc),
	})
	if err != nil {
		t.Fatalf("marshal bundle: %v", err)
	}
	if _, err := VerifyBundle(bundleBytes, "dev", true, verify.Expectation{}); err != nil {
		t.Fatalf("VerifyBundle stand-in: %v", err)
	}
	if _, err := VerifyBundle(bundleBytes, "prod", true, verify.Expectation{}); !errors.Is(err, ErrEnvMismatch) {
		t.Fatalf("VerifyBundle wrong env: got %v, want ErrEnvMismatch", err)
	}

	badDoc := verify.StandIn{
		Environment: "dev",
		PublicKey:   hpkePub,
		Nonce:       make([]byte, 32),
		IssuedAt:    time.Unix(1765100000, 0),
	}.Document()
	badBundle, _ := json.Marshal(Bundle{
		Receipt:        rawReceipt,
		KeyAttestation: signer.KeyAttestation(badDoc),
	})
	if _, err := VerifyBundle(badBundle, "dev", true, verify.Expectation{}); !errors.Is(err, ErrNonceMismatch) {
		t.Fatalf("VerifyBundle bad nonce: got %v, want ErrNonceMismatch", err)
	}
}

func TestVerifyBundleRealCOSESign1(t *testing.T) {
	signer, err := NewSigner("prod")
	if err != nil {
		t.Fatal(err)
	}
	n := verifytest.New()
	pcr := strings.Repeat("ab", 48)
	at := time.Now().UTC().Truncate(time.Millisecond)
	doc := n.Sign(verifytest.Document{
		Environment: "prod",
		PCRs:        [3]string{pcr, pcr, pcr},
		PublicKey:   make([]byte, 32),
		TLS:         []byte("tls"),
		Nonce:       signer.Nonce(),
		Timestamp:   at,
	})
	expect := verify.Expectation{
		Environment: "prod",
		Pins:        []verify.Pin{{Image: verify.Built("c0ffee", "v1"), Environment: "prod", PCR0: pcr, PCR1: pcr, PCR2: pcr}},
		Root:        n.Root,
		Now:         at,
	}
	rawReceipt, err := signer.Sign(Receipt{
		ReceiptID: NewReceiptID(),
		IssuedAt:  at.Unix(),
		Enclave:   EnclaveInfo{PCR0: pcr},
		Request:   RequestInfo{Dialect: "chat_completions", Method: "POST", Path: "/v1/chat/completions", BodySHA256: strings.Repeat("1", 64), Transport: "sealed"},
		Route:     RouteInfo{Model: "m", Tier: "tee", Endpoint: "phala/m", Framing: "none"},
		Response:  ResponseInfo{Status: 200, BodySHA256: strings.Repeat("2", 64)},
	})
	if err != nil {
		t.Fatal(err)
	}
	bundleBytes, _ := json.Marshal(Bundle{
		Receipt:        rawReceipt,
		KeyAttestation: signer.KeyAttestation(doc),
	})
	got, err := VerifyBundle(bundleBytes, "prod", false, expect)
	if err != nil {
		t.Fatalf("VerifyBundle real COSE_Sign1: %v", err)
	}
	if got.Enclave.PCR0 != pcr {
		t.Fatalf("PCR0 = %q, want %q", got.Enclave.PCR0, pcr)
	}
	badReceipt, _ := signer.Sign(Receipt{
		ReceiptID: NewReceiptID(),
		IssuedAt:  at.Unix(),
		Enclave:   EnclaveInfo{PCR0: strings.Repeat("cd", 48)},
		Request:   RequestInfo{Dialect: "chat_completions", Method: "POST", Path: "/v1/chat/completions", BodySHA256: strings.Repeat("1", 64), Transport: "sealed"},
		Route:     RouteInfo{Model: "m", Tier: "tee", Endpoint: "phala/m", Framing: "none"},
		Response:  ResponseInfo{Status: 200, BodySHA256: strings.Repeat("2", 64)},
	})
	badBundle, _ := json.Marshal(Bundle{Receipt: badReceipt, KeyAttestation: signer.KeyAttestation(doc)})
	if _, err := VerifyBundle(badBundle, "prod", false, expect); !errors.Is(err, ErrPCR0Mismatch) {
		t.Fatalf("VerifyBundle mismatched PCR0: got %v, want ErrPCR0Mismatch", err)
	}
}

func TestIsReceiptID(t *testing.T) {
	valid := []string{
		"mrcpt_0123456789abcdef0123456789abcdef",
		"mrcpt_ffffffffffffffffffffffffffffffff",
	}
	for _, id := range valid {
		if !IsReceiptID(id) {
			t.Errorf("IsReceiptID(%q) = false, want true", id)
		}
	}
	invalid := []string{
		"",
		"rcpt-0123456789abcdef01234567",
		"mrcpt_0123456789ABCDEF0123456789abcdef",
		"mrcpt_0123456789abcdef",
		"mrcpt_0123456789abcdef0123456789abcdef0",
		"mrcpt_0123456789abcdef0123456789abcdeg",
	}
	for _, id := range invalid {
		if IsReceiptID(id) {
			t.Errorf("IsReceiptID(%q) = true, want false", id)
		}
	}
}

func TestGoldenVectors(t *testing.T) {
	path := filepath.Join("testdata", "vectors.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read golden vectors: %v", err)
	}
	var gf goldenFile
	if err := json.Unmarshal(raw, &gf); err != nil {
		t.Fatalf("unmarshal golden vectors: %v", err)
	}
	if len(gf.Vectors) < 2 {
		t.Fatalf("expected at least 2 golden vectors, got %d", len(gf.Vectors))
	}
	for _, v := range gf.Vectors {
		t.Run(v.Name, func(t *testing.T) {
			seed, err := hex.DecodeString(v.SeedHex)
			if err != nil {
				t.Fatalf("decode seed: %v", err)
			}
			signer, err := NewSignerFromSeed(v.Environment, seed)
			if err != nil {
				t.Fatalf("NewSignerFromSeed: %v", err)
			}
			if got := base64.StdEncoding.EncodeToString(signer.PublicKey()); got != v.PublicKeyBase64 {
				t.Fatalf("public_key mismatch: got %s, want %s", got, v.PublicKeyBase64)
			}
			if got := signer.KeyID(); got != v.KeyID {
				t.Fatalf("key_id mismatch: got %s, want %s", got, v.KeyID)
			}
			if got := hex.EncodeToString(signer.Nonce()); got != v.KeyBindingNonce {
				t.Fatalf("key_binding_nonce mismatch: got %s, want %s", got, v.KeyBindingNonce)
			}
			input, sig, err := SigningInput(v.SignedReceipt)
			if err != nil {
				t.Fatalf("SigningInput: %v", err)
			}
			if got := string(input[len(SigningDomain):]); got != v.CanonicalUnsigned {
				t.Fatalf("canonical_unsigned mismatch:\ngot:  %s\nwant: %s", got, v.CanonicalUnsigned)
			}
			if got := hex.EncodeToString(input); got != v.SigningInputHex {
				t.Fatalf("signing_input_hex mismatch: got %s, want %s", got, v.SigningInputHex)
			}
			if got := base64.StdEncoding.EncodeToString(sig); got != v.SignatureBase64 {
				t.Fatalf("signature mismatch: got %s, want %s", got, v.SignatureBase64)
			}
			pubBytes, _ := base64.StdEncoding.DecodeString(v.PublicKeyBase64)
			gotReceipt, err := Verify(v.SignedReceipt, ed25519.PublicKey(pubBytes))
			if err != nil {
				t.Fatalf("Verify golden vector: %v", err)
			}
			resigned, err := signer.Sign(gotReceipt)
			if err != nil {
				t.Fatalf("re-Sign golden vector: %v", err)
			}
			var compact bytes.Buffer
			if err := json.Compact(&compact, v.SignedReceipt); err != nil {
				t.Fatalf("compact golden signed_receipt: %v", err)
			}
			if !bytes.Equal(resigned, compact.Bytes()) {
				t.Fatalf("re-signed bytes differ:\ngot:  %s\nwant: %s", resigned, compact.Bytes())
			}
		})
	}
}
