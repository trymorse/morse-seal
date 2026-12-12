package seal

import (
	"bytes"
	"crypto/hkdf"
	"crypto/sha256"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"strconv"
	"testing"
)

const xwingSeeds = 12

func seedOf(t *testing.T, n uint64) *rand.Rand {
	t.Helper()
	if text := os.Getenv("MORSE_SEAL_SEED"); text != "" {
		v, err := strconv.ParseUint(text, 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		n = v
	}
	return rand.New(rand.NewPCG(n, n^0x9e3779b97f4a7c15))
}

func TestSeededRequestsOpenUnderTheirSuiteAndAreRefusedUnderEveryOtherKey(t *testing.T) {
	for n := range uint64(xwingSeeds) {
		if os.Getenv("MORSE_SEAL_SEED") != "" && n > 0 {
			break
		}
		rng := seedOf(t, n)
		xwing := rng.IntN(2) == 1
		count := 1 + rng.IntN(MaxKeys)
		body := make([]byte, rng.IntN(5000))
		for i := range body {
			body[i] = byte(rng.IntN(256))
		}
		var ids []*Identity
		var keys [][]byte
		for range count {
			id := newSeededIdentity(t)
			ids = append(ids, id)
			if xwing {
				keys = append(keys, id.XWingPublicKey())
			} else {
				keys = append(keys, id.PublicKey())
			}
		}
		fail := func(format string, args ...any) {
			t.Helper()
			t.Errorf("seed %d (xwing %t, %d keys, %d-byte body): %s; replay with MORSE_SEAL_SEED=%d go test ./internal/seal -run TestSeededRequests", n, xwing, count, len(body), fmt.Sprintf(format, args...), n)
		}
		sealed, cek, err := Seal(keys, seededChatHead, body)
		if err != nil {
			fail("seal: %v", err)
			continue
		}
		wantVersion, entry := byte(Version), entrySize
		if xwing {
			wantVersion, entry = VersionXWing, entrySizeXWing
		}
		if sealed[0] != wantVersion || int(sealed[1]) != count || (len(sealed)-prefixSize-count*entry)%Pad != 0 {
			fail("wire starts %v with %d bytes, want version %d, %d entries of %d bytes and whole KiB", sealed[:2], len(sealed), wantVersion, count, entry)
		}
		for _, id := range ids {
			r, err := id.Open(sealed)
			if err != nil || !bytes.Equal(r.Body, body) || r.CEK != cek || r.Version != wantVersion || r.Path != seededChatHead.Path {
				fail("a recipient opened %v with %v", r.Version, err)
			}
		}
		if _, err := newSeededIdentity(t).Open(sealed); !errors.Is(err, ErrKeyUnknown) {
			fail("a stranger's key opened it: %v", err)
		}
		for at := range sealed {
			if at < prefixSize || rng.IntN(31) != 0 {
				continue
			}
			tampered := bytes.Clone(sealed)
			tampered[at] ^= 1
			if _, err := ids[0].Open(tampered); !errors.Is(err, ErrInvalid) && !errors.Is(err, ErrKeyUnknown) {
				fail("a flip at byte %d opened or failed oddly: %v", at, err)
			}
		}
	}
}

func TestKeysOfBothSuitesInOneRequestAreRefused(t *testing.T) {
	id := newSeededIdentity(t)
	for name, keys := range map[string][][]byte{
		"x25519 then x-wing": {id.PublicKey(), id.XWingPublicKey()},
		"x-wing then x25519": {id.XWingPublicKey(), id.PublicKey()},
		"a odd key length":   {id.PublicKey(), id.PublicKey()[:31]},
	} {
		if sealed, _, err := Seal(keys, seededChatHead, []byte("hi")); err == nil || sealed != nil {
			t.Errorf("%s: sealed %d bytes, %v", name, len(sealed), err)
		}
	}
	if _, _, err := Seal([][]byte{id.PublicKey(), id.XWingPublicKey()}, seededChatHead, nil); !errors.Is(err, ErrMixedKeys) {
		t.Errorf("a mixed set is refused with %v, want ErrMixedKeys", err)
	}
}

func TestAnIdentityOpensVersionOneWithItsX25519KeyAndVersionTwoWithItsXWingKeyAndNeitherWithTheOther(t *testing.T) {
	id := newSeededIdentity(t)
	v1, _, err := Seal([][]byte{id.PublicKey()}, seededChatHead, []byte("one"))
	if err != nil {
		t.Fatal(err)
	}
	v2, _, err := Seal([][]byte{id.XWingPublicKey()}, seededChatHead, []byte("two"))
	if err != nil {
		t.Fatal(err)
	}
	for body, sealed := range map[string][]byte{"one": v1, "two": v2} {
		if r, err := id.Open(sealed); err != nil || string(r.Body) != body {
			t.Errorf("%s: %q, %v", body, r.Body, err)
		}
	}
	if v1[0] != 1 || v2[0] != 2 {
		t.Errorf("versions %d and %d, want 1 and 2", v1[0], v2[0])
	}
	other := newSeededIdentity(t)
	for name, sealed := range map[string][]byte{"version 1": v1, "version 2": v2} {
		if _, err := other.Open(sealed); !errors.Is(err, ErrKeyUnknown) {
			t.Errorf("%s to another identity: %v, want ErrKeyUnknown", name, err)
		}
	}
	retagged := bytes.Clone(v2)
	retagged[0] = Version
	if _, err := id.Open(retagged); err == nil {
		t.Error("a version 2 request relabelled version 1 opened")
	}
}

func TestADevKeyFixesBothKeysAndDerivesTheXWingSeedByHKDF(t *testing.T) {
	dev := fixed("dev key")
	a, err := IdentityFromKey(dev)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := IdentityFromKey(dev)
	if !bytes.Equal(a.XWingPublicKey(), b.XWingPublicKey()) || a.XWingKeyID() != b.XWingKeyID() || len(a.XWingPublicKey()) != XWingPublicKeySize {
		t.Error("one dev key gave two X-Wing keys")
	}
	seed, err := hkdf.Key(sha256.New, dev, nil, "morse-xwing-dev-v1", 32)
	if err != nil {
		t.Fatal(err)
	}
	k, err := xkem.NewPrivateKey(seed)
	if err != nil || !bytes.Equal(k.PublicKey().Bytes(), a.XWingPublicKey()) || a.XWingKeyID() != KeyIDOf(a.XWingPublicKey()) {
		t.Errorf("the X-Wing key is not the one HKDF-SHA256(dev key, info morse-xwing-dev-v1) seeds: %v", err)
	}
}

func TestTheOverheadCoversAFullVersionTwoRequest(t *testing.T) {
	var keys [][]byte
	for range MaxKeys {
		keys = append(keys, newSeededIdentity(t).XWingPublicKey())
	}
	body := bytes.Repeat([]byte("x"), 70000)
	head := seededChatHead
	head.Headers = map[string]string{"X-Pad": string(bytes.Repeat([]byte("h"), MaxHead-300))}
	sealed, _, err := Seal(keys, head, body)
	if err != nil || len(sealed) > len(body)+Overhead {
		t.Errorf("sealed %d bytes (%v), past %d + Overhead %d", len(sealed), err, len(body), Overhead)
	}
}
