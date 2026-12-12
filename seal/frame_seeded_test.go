package seal

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand/v2"
	"runtime"
	"testing"
)

func newSeededIdentity(t *testing.T) *Identity {
	t.Helper()
	id, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

var seededChatHead = Head{Method: "POST", Path: "/v1/chat/completions?x=1", Headers: map[string]string{"Content-Type": "application/json", "X-E2EE-Version": "2"}, TS: 1792216730}

func seededAllocatedBy(f func()) uint64 {
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	f()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

func TestSeededSealFrameValidationAndErrorPaths(t *testing.T) {
	id := newSeededIdentity(t)
	if _, err := IdentityFromKey([]byte{1, 2, 3}); err == nil {
		t.Fatal("IdentityFromKey accepted invalid key")
	}
	var empty Inner
	if _, _, err := empty.Seal(nil, Head{Method: "POST", Path: "/v1/chat"}); err == nil {
		t.Fatal("Seal with 0 keys succeeded, want error")
	}
	sealed, _, err := empty.Seal([][]byte{id.PublicKey()}, Head{Method: "POST", Path: "/v1/chat"})
	if err != nil {
		t.Fatalf("Seal empty Inner: %v", err)
	}
	req, err := id.Open(sealed)
	if err != nil || len(req.Body) != 0 {
		t.Fatalf("Open empty Inner: %+v, %v", req, err)
	}

	badVer := bytes.Clone(sealed)
	badVer[0] = 99
	if _, err := id.Open(badVer); !errors.Is(err, ErrInvalid) {
		t.Fatalf("bad version err = %v, want ErrInvalid", err)
	}
	badEntries := bytes.Clone(sealed)
	badEntries[1] = 0
	if _, err := id.Open(badEntries); !errors.Is(err, ErrInvalid) {
		t.Fatalf("0 entries err = %v, want ErrInvalid", err)
	}
	if _, err := id.Open(sealed[:len(sealed)-1]); !errors.Is(err, ErrInvalid) {
		t.Fatalf("misaligned ct err = %v, want ErrInvalid", err)
	}

	reencrypt := func(inner []byte) []byte {
		pad := (Pad - (len(inner)+16)%Pad) % Pad
		plain := append(bytes.Clone(inner), make([]byte, pad)...)
		aadLen := 2 + 1*(8+32+48)
		aad := sealed[:aadLen]
		block, _ := aes.NewCipher(req.CEK[:])
		aead, _ := cipher.NewGCM(block)
		var zero [12]byte
		ct := aead.Seal(nil, zero[:], plain, aad)
		return append(bytes.Clone(aad), ct...)
	}
	withHead := func(head []byte, body []byte, nonzeroPad bool) []byte {
		buf := binary.BigEndian.AppendUint32(nil, uint32(len(head)))
		buf = append(buf, head...)
		buf = append(buf, body...)
		if nonzeroPad {
			buf = append(buf, 0x01)
		}
		return reencrypt(buf)
	}
	innerCases := []struct {
		name string
		wire []byte
	}{
		{"short_inner", reencrypt([]byte{1, 2})},
		{"bad_head_len", reencrypt(binary.BigEndian.AppendUint32(nil, 999999))},
		{"repeated_headers", withHead([]byte(`{"method":"POST","path":"/","headers":{"a":"1"},"headers":{"b":"2"},"body_len":0}`), nil, false)},
		{"non_string_header", withHead([]byte(`{"method":"POST","path":"/","headers":{"a":1},"body_len":0}`), nil, false)},
		{"bad_head_json", withHead([]byte(`not-json`), nil, false)},
		{"bad_body_len", withHead([]byte(`{"method":"POST","path":"/","body_len":999999}`), nil, false)},
		{"nonzero_padding", withHead([]byte(`{"method":"POST","path":"/","body_len":0}`), nil, true)},
	}
	for _, tc := range innerCases {
		if _, err := id.Open(tc.wire); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s: Open err = %v, want ErrInvalid", tc.name, err)
		}
	}
}

func TestSeededSealAndOpenRoundtrip(t *testing.T) {
	id := newSeededIdentity(t)
	rng := rand.New(rand.NewPCG(4272, 41))
	for i := range 8 {
		body := []byte(fmt.Sprintf("payload-%d-%x", i, rng.Uint64()))
		wire, _, err := Seal([][]byte{id.PublicKey()}, Head{Method: "POST", Path: fmt.Sprintf("/v1/chat/%d", i), TS: 1792216730 + int64(i)}, body)
		if err != nil {
			t.Fatalf("seed %d: Seal: %v", i, err)
		}
		if got, err := id.Open(wire); err != nil || !bytes.Equal(got.Body, body) {
			t.Fatalf("seed %d: Open = %q, %v; want %q", i, got.Body, err, body)
		}
	}
}
