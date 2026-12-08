package morsereceipt

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/trymorse/morse-seal/jcs"
	"github.com/trymorse/morse-seal/verify"
)

const (
	Version            = 1
	ReceiptIDPrefix    = "mrcpt_"
	ReceiptIDHexLen    = 32
	KeyBindingPrefix   = "morse-receipt-key-v1|"
	SigningDomain      = "morse-receipt/1\x00"
	HeaderReceiptID    = "X-Morse-Receipt-Id"
	HeaderReceiptNonce = "X-Morse-Receipt-Nonce"
	MaxNonceLength     = 128
)

var (
	ErrInvalidReceiptID = errors.New("morsereceipt: invalid receipt id")
	ErrInvalidPublicKey = errors.New("morsereceipt: invalid ed25519 public key")
	ErrInvalidSignature = errors.New("morsereceipt: invalid ed25519 signature")
	ErrUnsupportedVer   = errors.New("morsereceipt: unsupported receipt version")
	ErrKeyIDMismatch    = errors.New("morsereceipt: key_id does not match public key")
	ErrNonceMismatch    = errors.New("morsereceipt: attestation nonce does not bind public key")
	ErrEnvMismatch      = errors.New("morsereceipt: environment mismatch")
	ErrPCR0Mismatch     = errors.New("morsereceipt: receipt pcr0 does not match attestation")
	ErrMissingSignature = errors.New("morsereceipt: missing signature")
	ErrInvalidPayload   = errors.New("morsereceipt: invalid receipt payload")
	ErrInvalidAttestDoc = errors.New("morsereceipt: invalid key attestation document")
)

type Receipt struct {
	Version     int           `json:"version"`
	ReceiptID   string        `json:"receipt_id"`
	KeyID       string        `json:"key_id"`
	IssuedAt    int64         `json:"issued_at"`
	Environment string        `json:"environment"`
	Enclave     EnclaveInfo   `json:"enclave"`
	Request     RequestInfo   `json:"request"`
	Route       RouteInfo     `json:"route"`
	PrivacyVeil VeilInfo      `json:"privacy_veil"`
	Upstream    *UpstreamInfo `json:"upstream,omitempty"`
	Response    ResponseInfo  `json:"response"`
	Signature   string        `json:"signature,omitempty"`
}

type EnclaveInfo struct {
	PCR0               string `json:"pcr0,omitempty"`
	RoutesSHA256       string `json:"routes_sha256,omitempty"`
	VendorPinsSequence uint64 `json:"vendor_pins_sequence,omitempty"`
	VendorPinsSHA256   string `json:"vendor_pins_sha256,omitempty"`
}

type RequestInfo struct {
	Dialect    string `json:"dialect"`
	Method     string `json:"method"`
	Path       string `json:"path"`
	BodySHA256 string `json:"body_sha256"`
	Nonce      string `json:"nonce,omitempty"`
	Transport  string `json:"transport"`
}

type RouteInfo struct {
	Model     string `json:"model"`
	Tier      string `json:"tier"`
	Provider  string `json:"provider,omitempty"`
	Endpoint  string `json:"endpoint"`
	Retention string `json:"retention,omitempty"`
	Framing   string `json:"framing"`
}

type VeilInfo struct {
	Applied        bool `json:"applied"`
	EntitiesMasked int  `json:"entities_masked"`
}

type UpstreamInfo struct {
	Attester        string `json:"attester,omitempty"`
	Transport       string `json:"transport"`
	TLSSPKISHA256   string `json:"tls_spki_sha256,omitempty"`
	VendorReceiptID string `json:"vendor_receipt_id,omitempty"`
	SessionID       string `json:"session_id,omitempty"`
}

type ResponseInfo struct {
	Status       int        `json:"status"`
	Stream       bool       `json:"stream"`
	BodySHA256   string     `json:"body_sha256"`
	FinishReason string     `json:"finish_reason,omitempty"`
	Usage        *UsageInfo `json:"usage,omitempty"`
}

type UsageInfo struct {
	PromptTokens     int `json:"prompt_tokens"`
	CompletionTokens int `json:"completion_tokens"`
	ReasoningTokens  int `json:"reasoning_tokens,omitempty"`
}

type KeyAttestation struct {
	KeyID     string `json:"key_id"`
	PublicKey string `json:"public_key"`
	Document  string `json:"document"`
}

type Bundle struct {
	Receipt          json.RawMessage `json:"receipt"`
	KeyAttestation   KeyAttestation  `json:"key_attestation"`
	EnclaveStatement json.RawMessage `json:"enclave_statement,omitempty"`
}

func KeyBindingNonce(environment string, pub ed25519.PublicKey) ([32]byte, error) {
	if environment == "" {
		return [32]byte{}, ErrEnvMismatch
	}
	if len(pub) != ed25519.PublicKeySize {
		return [32]byte{}, ErrInvalidPublicKey
	}
	h := sha256.New()
	h.Write([]byte(KeyBindingPrefix))
	h.Write([]byte(environment))
	h.Write([]byte{'|'})
	h.Write(pub)
	var out [32]byte
	h.Sum(out[:0])
	return out, nil
}

func KeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:8])
}

func NewReceiptID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(fmt.Sprintf("morsereceipt: rand.Read: %v", err))
	}
	return ReceiptIDPrefix + hex.EncodeToString(b[:])
}

func HasReceiptPrefix(id string) bool {
	return strings.HasPrefix(id, ReceiptIDPrefix)
}

func IsReceiptID(id string) bool {
	if len(id) != len(ReceiptIDPrefix)+ReceiptIDHexLen || !strings.HasPrefix(id, ReceiptIDPrefix) {
		return false
	}
	for i := len(ReceiptIDPrefix); i < len(id); i++ {
		c := id[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func SanitizeNonce(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) == 0 || len(s) > MaxNonceLength {
		return ""
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return ""
		}
	}
	return s
}

type Signer struct {
	priv        ed25519.PrivateKey
	pub         ed25519.PublicKey
	keyID       string
	environment string
	nonce       [32]byte
}

func NewSigner(environment string) (*Signer, error) {
	if environment == "" {
		return nil, ErrEnvMismatch
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return newSigner(environment, priv, pub)
}

func NewSignerFromSeed(environment string, seed []byte) (*Signer, error) {
	if environment == "" {
		return nil, ErrEnvMismatch
	}
	if len(seed) != ed25519.SeedSize {
		return nil, errors.New("morsereceipt: seed must be 32 bytes")
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	return newSigner(environment, priv, pub)
}

func newSigner(environment string, priv ed25519.PrivateKey, pub ed25519.PublicKey) (*Signer, error) {
	nonce, err := KeyBindingNonce(environment, pub)
	if err != nil {
		return nil, err
	}
	return &Signer{
		priv:        priv,
		pub:         pub,
		keyID:       KeyID(pub),
		environment: environment,
		nonce:       nonce,
	}, nil
}

func (s *Signer) Environment() string          { return s.environment }
func (s *Signer) KeyID() string                { return s.keyID }
func (s *Signer) PublicKey() ed25519.PublicKey { return bytes.Clone(s.pub) }
func (s *Signer) Nonce() []byte                { return bytes.Clone(s.nonce[:]) }

func (s *Signer) KeyAttestation(document []byte) KeyAttestation {
	return KeyAttestation{
		KeyID:     s.keyID,
		PublicKey: base64.StdEncoding.EncodeToString(s.pub),
		Document:  base64.StdEncoding.EncodeToString(document),
	}
}

func (s *Signer) Sign(r Receipt) (json.RawMessage, error) {
	r.Version = Version
	r.KeyID = s.keyID
	r.Environment = s.environment
	r.Signature = ""
	if !IsReceiptID(r.ReceiptID) {
		return nil, ErrInvalidReceiptID
	}
	if r.IssuedAt <= 0 || r.Request.BodySHA256 == "" || r.Response.BodySHA256 == "" {
		return nil, ErrInvalidPayload
	}
	unsignedRaw, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	canonicalUnsigned, err := jcs.Canonicalize(unsignedRaw)
	if err != nil {
		return nil, err
	}
	signingInput := make([]byte, 0, len(SigningDomain)+len(canonicalUnsigned))
	signingInput = append(signingInput, SigningDomain...)
	signingInput = append(signingInput, canonicalUnsigned...)

	sig := ed25519.Sign(s.priv, signingInput)
	r.Signature = base64.StdEncoding.EncodeToString(sig)

	signedRaw, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	canonicalSigned, err := jcs.Canonicalize(signedRaw)
	if err != nil {
		return nil, err
	}
	return json.RawMessage(canonicalSigned), nil
}

func SigningInput(raw []byte) (signingInput []byte, signature []byte, err error) {
	decoded, err := jcs.DecodeIJSON(raw)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrInvalidPayload, err)
	}
	obj, ok := decoded.(map[string]any)
	if !ok {
		return nil, nil, ErrInvalidPayload
	}
	sigVal, ok := obj["signature"]
	if !ok {
		return nil, nil, ErrMissingSignature
	}
	sigStr, ok := sigVal.(string)
	if !ok || sigStr == "" {
		return nil, nil, ErrInvalidSignature
	}
	sig, err := base64.StdEncoding.DecodeString(sigStr)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, nil, ErrInvalidSignature
	}
	delete(obj, "signature")
	canonical, err := jcs.Marshal(obj)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrInvalidPayload, err)
	}
	input := make([]byte, 0, len(SigningDomain)+len(canonical))
	input = append(input, SigningDomain...)
	input = append(input, canonical...)
	return input, sig, nil
}

func Verify(raw []byte, pub ed25519.PublicKey) (Receipt, error) {
	if len(pub) != ed25519.PublicKeySize {
		return Receipt{}, ErrInvalidPublicKey
	}
	input, sig, err := SigningInput(raw)
	if err != nil {
		return Receipt{}, err
	}
	if !ed25519.Verify(pub, input, sig) {
		return Receipt{}, ErrInvalidSignature
	}
	var r Receipt
	if err := json.Unmarshal(raw, &r); err != nil {
		return Receipt{}, fmt.Errorf("%w: %v", ErrInvalidPayload, err)
	}
	if r.Version != Version {
		return Receipt{}, ErrUnsupportedVer
	}
	if !IsReceiptID(r.ReceiptID) {
		return Receipt{}, ErrInvalidReceiptID
	}
	if r.KeyID != KeyID(pub) {
		return Receipt{}, ErrKeyIDMismatch
	}
	return r, nil
}

func VerifyKeyAttestation(ka KeyAttestation, environment string, allowStandIn bool, expect verify.Expectation) (ed25519.PublicKey, string, error) {
	pubBytes, err := base64.StdEncoding.DecodeString(ka.PublicKey)
	if err != nil || len(pubBytes) != ed25519.PublicKeySize {
		return nil, "", ErrInvalidPublicKey
	}
	pub := ed25519.PublicKey(pubBytes)
	if ka.KeyID != KeyID(pub) {
		return nil, "", ErrKeyIDMismatch
	}
	doc, err := base64.StdEncoding.DecodeString(ka.Document)
	if err != nil || len(doc) == 0 {
		return nil, "", ErrInvalidAttestDoc
	}
	wantNonce, err := KeyBindingNonce(environment, pub)
	if err != nil {
		return nil, "", err
	}
	if allowStandIn {
		if si, err := verify.ParseStandIn(doc); err == nil {
			if si.Environment != environment {
				return nil, "", ErrEnvMismatch
			}
			if !bytes.Equal(si.Nonce, wantNonce[:]) {
				return nil, "", ErrNonceMismatch
			}
			return pub, "", nil
		}
	}
	if expect.Environment == "" {
		expect.Environment = environment
	}
	k, err := verify.Document(doc, expect)
	if err != nil {
		return nil, "", fmt.Errorf("%w: %v", ErrInvalidAttestDoc, err)
	}
	if !bytes.Equal(k.Nonce, wantNonce[:]) {
		return nil, "", ErrNonceMismatch
	}
	return pub, k.Pin.PCR0, nil
}

func VerifyBundle(raw []byte, environment string, allowStandIn bool, expect verify.Expectation) (Receipt, error) {
	var b Bundle
	if err := json.Unmarshal(raw, &b); err != nil {
		return Receipt{}, fmt.Errorf("%w: %v", ErrInvalidPayload, err)
	}
	pub, pcr0, err := VerifyKeyAttestation(b.KeyAttestation, environment, allowStandIn, expect)
	if err != nil {
		return Receipt{}, err
	}
	r, err := Verify(b.Receipt, pub)
	if err != nil {
		return Receipt{}, err
	}
	if r.Environment != environment {
		return Receipt{}, ErrEnvMismatch
	}
	if pcr0 != "" && r.Enclave.PCR0 != "" && r.Enclave.PCR0 != pcr0 {
		return Receipt{}, ErrPCR0Mismatch
	}
	return r, nil
}

func ExtractUnverifiedKeyID(raw []byte) string {
	var head struct {
		KeyID string `json:"key_id"`
	}
	if json.Unmarshal(raw, &head) != nil {
		return ""
	}
	return head.KeyID
}
