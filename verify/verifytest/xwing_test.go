package verifytest_test

import (
	"bytes"
	"crypto/sha256"
	"testing"
	"time"

	"github.com/trymorse/morse-seal/verify"
	"github.com/trymorse/morse-seal/verify/verifytest"
)

func TestADocumentOfEitherLayoutNamesItsKeysBeforeAndAfterVerification(t *testing.T) {
	x25519, xwing := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 1216)
	hash := sha256.Sum256(xwing)
	now := time.Now()
	nitro := verifytest.New()
	for name, c := range map[string]struct {
		xwing []byte
		hash  [32]byte
	}{"v1": {nil, [32]byte{}}, "v2": {xwing, hash}} {
		signed := nitro.Sign(verifytest.Document{Environment: "dev", PublicKey: x25519, XWingPublicKey: c.xwing, TLS: []byte("tls"), Timestamp: now})
		key, got, err := verify.KeysUnverified(signed)
		if err != nil || !bytes.Equal(key, x25519) || got != c.hash {
			t.Errorf("%s signed: %x %x %v", name, key, got, err)
		}
		stand := verify.StandIn{Environment: "dev", PublicKey: x25519, XWingPublicKey: c.xwing, TLS: []byte("tls"), IssuedAt: now}.Document()
		if key, got, err := verify.KeysUnverified(stand); err != nil || !bytes.Equal(key, x25519) || got != c.hash {
			t.Errorf("%s stand-in: %x %x %v", name, key, got, err)
		}
		if parsed, err := verify.ParseStandIn(stand); err != nil || parsed.XWingSHA256 != c.hash || !bytes.Equal(parsed.PublicKey, x25519) {
			t.Errorf("%s stand-in parsed: %+v %v", name, parsed, err)
		}
	}
}
