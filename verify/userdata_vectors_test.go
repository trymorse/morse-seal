package verify_test

import (
	"bytes"
	"crypto/sha256"
	"testing"

	"github.com/trymorse/morse-seal/verify"
)

func TestRecordedNitroUserDataV1AndV2LayoutsAndRefusals(t *testing.T) {
	t.Parallel()
	x25519Key := bytes.Repeat([]byte{1}, 32)
	xwingKey := bytes.Repeat([]byte{2}, 1216)
	wantHash := sha256.Sum256(xwingKey)

	v1 := verify.UserData("prod", x25519Key)
	wantV1 := append([]byte("morse-proxy-hpke-v1|prod|"), x25519Key...)
	if !bytes.Equal(v1, wantV1) {
		t.Fatalf("UserData v1 = %x, want %x", v1, wantV1)
	}

	v2 := verify.UserDataXWing("prod", x25519Key, xwingKey)
	wantV2 := append(append([]byte("morse-proxy-hpke-v2|prod|"), x25519Key...), wantHash[:]...)
	if !bytes.Equal(v2, wantV2) {
		t.Fatalf("UserData v2 = %x, want %x", v2, wantV2)
	}
	if len(v2) > 1024 {
		t.Fatalf("UserData v2 len = %d, exceeds 1024-byte NSM limit", len(v2))
	}

	for name, tc := range map[string]struct {
		userData []byte
		wantHash [32]byte
	}{
		"v1": {v1, [32]byte{}},
		"v2": {v2, wantHash},
	} {
		key, gotHash, err := verify.KeysInUserData(tc.userData, "prod")
		if err != nil || !bytes.Equal(key, x25519Key) || gotHash != tc.wantHash {
			t.Fatalf("%s: KeysInUserData = (%x, %x, %v)", name, key, gotHash, err)
		}
		if key, err := verify.KeyInUserData(tc.userData, "prod"); err != nil || !bytes.Equal(key, x25519Key) {
			t.Fatalf("%s: KeyInUserData = (%x, %v)", name, key, err)
		}
		if _, _, err := verify.KeysInUserData(tc.userData, "dev"); err == nil {
			t.Fatalf("%s: KeysInUserData accepted wrong environment", name)
		}
	}

	for name, bad := range map[string][]byte{
		"v2_cut_hash":      v2[:len(v2)-1],
		"v2_extended_hash": append(bytes.Clone(v2), 0),
		"v1_with_hash":     append(bytes.Clone(v1), wantHash[:]...),
		"v2_with_v1_width": append([]byte("morse-proxy-hpke-v2|prod|"), x25519Key...),
	} {
		if _, _, err := verify.KeysInUserData(bad, "prod"); err == nil {
			t.Fatalf("%s: KeysInUserData accepted malformed width", name)
		}
	}
}
