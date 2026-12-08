package main

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/trymorse/morse-seal/verify"
	"github.com/trymorse/morse-seal/verify/verifytest"
)

func TestContentHeadersIncludeReceiptNonce(t *testing.T) {
	if !slices.Contains(contentHeaders, "X-Morse-Receipt-Nonce") {
		t.Fatalf("expected X-Morse-Receipt-Nonce in contentHeaders: %v", contentHeaders)
	}
}

func TestVerifyReceiptSubcommand(t *testing.T) {
	rawVectors, err := os.ReadFile(filepath.Join("..", "..", "internal", "morsereceipt", "testdata", "vectors.json"))
	if os.IsNotExist(err) {
		rawVectors, err = os.ReadFile(filepath.Join("..", "..", "morsereceipt", "testdata", "vectors.json"))
	}
	if err != nil {
		t.Fatalf("read golden vectors: %v", err)
	}
	var vf struct {
		Vectors []struct {
			Name            string          `json:"name"`
			Environment     string          `json:"environment"`
			PublicKeyBase64 string          `json:"public_key_base64"`
			KeyID           string          `json:"key_id"`
			KeyBindingNonce string          `json:"key_binding_nonce_hex"`
			SignedReceipt   json.RawMessage `json:"signed_receipt"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(rawVectors, &vf); err != nil {
		t.Fatalf("unmarshal vectors: %v", err)
	}

	t.Run("dev stand-in bundle passes with --dev and fails when tampered", func(t *testing.T) {
		v := vf.Vectors[1]
		nonceBytes, _ := hex.DecodeString(v.KeyBindingNonce)
		standInDoc, _ := json.Marshal(map[string]any{
			"object":      "proxy_attestation_stand_in",
			"environment": "dev",
			"user_data":   base64.StdEncoding.EncodeToString(append([]byte("morse-proxy-hpke-v1|dev|"), make([]byte, 32)...)),
			"nonce":       base64.StdEncoding.EncodeToString(nonceBytes),
			"timestamp":   time.Unix(1765100123, 0).UnixMilli(),
		})
		bundleBytes, _ := json.Marshal(map[string]any{
			"receipt": json.RawMessage(v.SignedReceipt),
			"key_attestation": map[string]string{
				"key_id":     v.KeyID,
				"public_key": v.PublicKeyBase64,
				"document":   base64.StdEncoding.EncodeToString(standInDoc),
			},
		})
		dir := t.TempDir()
		bundlePath := filepath.Join(dir, "bundle.json")
		if err := os.WriteFile(bundlePath, bundleBytes, 0o600); err != nil {
			t.Fatalf("write bundle: %v", err)
		}

		var out, errBuf bytes.Buffer
		code := runVerifyReceiptIO([]string{"--env", "dev", "--dev", bundlePath}, verify.Root, &out, &errBuf)
		if code != 0 {
			t.Fatalf("expected exit 0, got %d (stderr=%s)", code, errBuf.String())
		}
		if !strings.Contains(out.String(), "mrcpt_fedcba9876543210fedcba9876543210") {
			t.Fatalf("unexpected stdout: %s", out.String())
		}

		tamperedPath := filepath.Join(dir, "tampered.json")
		tampered := bytes.Replace(bundleBytes, []byte("claude-sonnet-4"), []byte("tampered-model"), 1)
		_ = os.WriteFile(tamperedPath, tampered, 0o600)
		out.Reset()
		errBuf.Reset()
		if code := runVerifyReceiptIO([]string{"--env", "dev", "--dev", tamperedPath}, verify.Root, &out, &errBuf); code != 1 {
			t.Fatalf("expected exit 1 on tampered bundle, got %d", code)
		}
	})

	t.Run("historical Nitro COSE_Sign1 bundle passes with matching --pins and fails unpinned or without --pins", func(t *testing.T) {
		dir := t.TempDir()
		var out, errBuf bytes.Buffer
		prodVec := vf.Vectors[0]
		prodNonce, _ := hex.DecodeString(prodVec.KeyBindingNonce)
		issuedAt := time.Unix(1765100000, 0).UTC()
		ca := verifytest.New()
		pcr0 := strings.Repeat("a", 96)
		pcr1 := strings.Repeat("1", 96)
		pcr2 := strings.Repeat("2", 96)
		nitroDoc := ca.Sign(verifytest.Document{
			Timestamp:   issuedAt,
			Environment: "prod",
			PublicKey:   bytes.Repeat([]byte{0x42}, 32),
			PCRs:        [3]string{pcr0, pcr1, pcr2},
			Nonce:       prodNonce,
		})
		nitroBundle, _ := json.Marshal(map[string]any{
			"receipt": json.RawMessage(prodVec.SignedReceipt),
			"key_attestation": map[string]string{
				"key_id":     prodVec.KeyID,
				"public_key": prodVec.PublicKeyBase64,
				"document":   base64.StdEncoding.EncodeToString(nitroDoc),
			},
		})
		nitroBundlePath := filepath.Join(dir, "nitro-bundle.json")
		_ = os.WriteFile(nitroBundlePath, nitroBundle, 0o600)

		pinsPath := filepath.Join(dir, "pins.json")
		pinsJSON := `[{"version":"v1","commit":"abc1234","environment":"prod","pcr0":"` + pcr0 + `","pcr1":"` + pcr1 + `","pcr2":"` + pcr2 + `","built_at":"2026-12-01T00:00:00Z","revoked":false}]`
		_ = os.WriteFile(pinsPath, []byte(pinsJSON), 0o600)

		out.Reset()
		errBuf.Reset()
		if code := runVerifyReceiptIO([]string{"--env", "prod", "--pins", pinsPath, nitroBundlePath}, ca.Root, &out, &errBuf); code != 0 {
			t.Fatalf("expected exit 0 on valid historical Nitro bundle, got %d (stderr=%s)", code, errBuf.String())
		}
		if !strings.Contains(out.String(), "mrcpt_0123456789abcdef0123456789abcdef") {
			t.Fatalf("unexpected nitro stdout: %s", out.String())
		}

		out.Reset()
		errBuf.Reset()
		if code := runVerifyReceiptIO([]string{"--env", "prod", nitroBundlePath}, ca.Root, &out, &errBuf); code != 2 {
			t.Fatalf("expected exit 2 without --pins, got %d", code)
		}

		badPinsPath := filepath.Join(dir, "bad-pins.json")
		badPinsJSON := `[{"version":"v1","commit":"abc1234","environment":"prod","pcr0":"` + strings.Repeat("f", 96) + `","pcr1":"` + pcr1 + `","pcr2":"` + pcr2 + `","built_at":"2026-12-01T00:00:00Z","revoked":false}]`
		_ = os.WriteFile(badPinsPath, []byte(badPinsJSON), 0o600)
		out.Reset()
		errBuf.Reset()
		if code := runVerifyReceiptIO([]string{"--env", "prod", "--pins", badPinsPath, nitroBundlePath}, ca.Root, &out, &errBuf); code != 1 {
			t.Fatalf("expected exit 1 on unpinned Nitro image, got %d", code)
		}
	})
}
