package verifytest_test

import (
	"bytes"
	"crypto/sha256"
	"strings"
	"testing"
	"time"

	"github.com/trymorse/morse-seal/verify"
	"github.com/trymorse/morse-seal/verify/verifytest"
)

func TestAForgedDocumentVerifiesUnderItsRootAndCarriesItsNonceAndTimestamp(t *testing.T) {
	n := verifytest.New()
	pcr := strings.Repeat("ab", 48)
	nonce := sha256.Sum256([]byte("blob"))
	at := time.Now().UTC().Truncate(time.Millisecond)
	document := n.Sign(verifytest.Document{Environment: "prod", PCRs: [3]string{pcr, pcr, pcr}, PublicKey: make([]byte, 32), TLS: []byte("tls"), Nonce: nonce[:], Timestamp: at})
	pins := []verify.Pin{{Image: verify.Built("c0ffee", "v1"), Environment: "prod", PCR0: pcr, PCR1: pcr, PCR2: pcr}}
	key, err := verify.Document(document, verify.Expectation{Environment: "prod", Pins: pins, Root: n.Root, Now: at})
	if err != nil || !bytes.Equal(key.Nonce, nonce[:]) || !key.IssuedAt.Equal(at) {
		t.Fatalf("key %+v, %v", key, err)
	}
	if stamped, err := verify.TimestampUnverified(document); err != nil || !stamped.Equal(at) {
		t.Fatalf("timestamp %s, %v", stamped, err)
	}
	if _, err := verify.Document(document, verify.Expectation{Environment: "prod", Pins: pins, Root: verify.Root, Now: at}); err == nil {
		t.Fatal("a forged document verified under the AWS root")
	}
}
