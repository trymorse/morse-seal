package verify_test

import (
	"bytes"
	"crypto/sha256"
	"testing"

	"github.com/trymorse/morse-seal/verify"
)

func TestUserDataOfEitherLayoutNamesTheX25519KeyAndV2AlsoTheHashOfTheXWingKey(t *testing.T) {
	x25519, xwing := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 1216)
	hash := sha256.Sum256(xwing)
	v1, v2 := verify.UserData("prod", x25519), verify.UserDataXWing("prod", x25519, xwing)
	if !bytes.HasPrefix(v2, []byte("morse-proxy-hpke-v2|prod|")) || len(v2) != len("morse-proxy-hpke-v2|prod|")+64 || !bytes.Equal(v2[len(v2)-32:], hash[:]) {
		t.Fatalf("user_data v2 is %x", v2)
	}
	if len(v2) > 1024 {
		t.Errorf("user_data v2 is %d bytes, past the 1024 a document carries", len(v2))
	}
	for name, c := range map[string]struct {
		userData []byte
		hash     [32]byte
	}{"v1": {v1, [32]byte{}}, "v2": {v2, hash}} {
		key, got, err := verify.KeysInUserData(c.userData, "prod")
		if err != nil || !bytes.Equal(key, x25519) || got != c.hash {
			t.Errorf("%s: %x %x %v", name, key, got, err)
		}
		if key, err := verify.KeyInUserData(c.userData, "prod"); err != nil || !bytes.Equal(key, x25519) {
			t.Errorf("%s: KeyInUserData %x %v", name, key, err)
		}
		if _, _, err := verify.KeysInUserData(c.userData, "dev"); err == nil {
			t.Errorf("%s: another environment's key was named", name)
		}
	}
	for name, bad := range map[string][]byte{
		"v2 with the hash cut":   v2[:len(v2)-1],
		"v2 with a longer hash":  append(bytes.Clone(v2), 0),
		"v1 carrying a hash":     append(bytes.Clone(v1), hash[:]...),
		"v2 carrying v1's width": append([]byte("morse-proxy-hpke-v2|prod|"), x25519...),
	} {
		if _, _, err := verify.KeysInUserData(bad, "prod"); err == nil {
			t.Errorf("%s: read as a key", name)
		}
	}
}
