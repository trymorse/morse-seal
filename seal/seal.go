// Package seal is the sealed transport between the web app and the proxy: a request sealed to the proxy's per-boot
// HPKE key, and a reply framed under the request's content key. It is the wire format POST /v1/sealed takes.
package seal

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"
)

const (
	Version      = 1
	VersionXWing = 2
	MaxKeys      = 4
	Pad          = 1024
	MaxSkew      = 120 * time.Second
	MaxHead      = 8 << 10
	Overhead     = prefixSize + MaxKeys*entrySizeXWing + 4 + MaxHead + Pad + tagSize

	XWingPublicKeySize = 1216
	XWingSeedSize      = 32

	keyIDSize      = 8
	encSize        = 32
	encSizeXWing   = 1120
	cekSize        = 32
	tagSize        = 16
	wrappedSize    = cekSize + tagSize
	entrySize      = keyIDSize + encSize + wrappedSize
	entrySizeXWing = keyIDSize + encSizeXWing + wrappedSize
	prefixSize     = 2
	infoCEK        = "morse-seal-v1 cek"
	// why: a dev worker restarts with the same keys, so its X-Wing seed is HKDF-SHA256 of the dev key under this info.
	infoXWingDevKey = "morse-xwing-dev-v1"
)

var (
	ErrKeyUnknown   = errors.New("seal: no entry is sealed to this key")
	ErrInvalid      = errors.New("seal: the sealed request does not open")
	ErrHeadTooLarge = errors.New("seal: the head is over MaxHead")
	ErrMixedKeys    = errors.New("seal: the keys are not all X25519 or all X-Wing")
)

var (
	kem  = hpke.DHKEM(ecdh.X25519())
	xkem = hpke.MLKEM768X25519()
	kdf  = hpke.HKDFSHA256()
	aead = hpke.AES256GCM()
)

type KeyID [keyIDSize]byte

func KeyIDOf(publicKey []byte) KeyID {
	sum := sha256.Sum256(publicKey)
	return KeyID(sum[:keyIDSize])
}

func (k KeyID) MarshalText() ([]byte, error) { return []byte(hex.EncodeToString(k[:])), nil }

func (k *KeyID) UnmarshalText(text []byte) error {
	if hex.DecodedLen(len(text)) != keyIDSize {
		return fmt.Errorf("seal: a key id is %d hex characters, not %q", 2*keyIDSize, text)
	}
	_, err := hex.Decode(k[:], text)
	return err
}

type Identity struct {
	key  hpke.PrivateKey
	pub  []byte
	id   KeyID
	xkey hpke.PrivateKey
	xpub []byte
	xid  KeyID
}

func NewIdentity() (*Identity, error) {
	key, err := kem.GenerateKey()
	if err != nil {
		return nil, err
	}
	xkey, err := xkem.GenerateKey()
	if err != nil {
		return nil, err
	}
	return identityOf(key, xkey), nil
}

func IdentityFromKey(privateKey []byte) (*Identity, error) {
	key, err := kem.NewPrivateKey(privateKey)
	if err != nil {
		return nil, err
	}
	seed, err := hkdf.Key(sha256.New, privateKey, nil, infoXWingDevKey, XWingSeedSize)
	if err != nil {
		return nil, err
	}
	xkey, err := xkem.NewPrivateKey(seed)
	if err != nil {
		return nil, err
	}
	return identityOf(key, xkey), nil
}

func identityOf(key, xkey hpke.PrivateKey) *Identity {
	pub, xpub := key.PublicKey().Bytes(), xkey.PublicKey().Bytes()
	return &Identity{key: key, pub: pub, id: KeyIDOf(pub), xkey: xkey, xpub: xpub, xid: KeyIDOf(xpub)}
}

func (i *Identity) PublicKey() []byte { return bytes.Clone(i.pub) }

func (i *Identity) KeyID() KeyID { return i.id }

func (i *Identity) XWingPublicKey() []byte { return bytes.Clone(i.xpub) }

func (i *Identity) XWingKeyID() KeyID { return i.xid }

type Head struct {
	Method  string            `json:"method"`
	Path    string            `json:"path"`
	Headers map[string]string `json:"headers"`
	TS      int64             `json:"ts"`
	// PrivacyVeil is a chat's privacy_veil, asked inside the seal so the relay can't drop it. A worker from before the
	// Veil refuses any head that carries it, rather than serve the chat unveiled. PrivacyVeilPartition is the client's
	// random id for the chat, at least 16 bytes in base64url, under which the worker may cache where details were.
	PrivacyVeil          json.RawMessage `json:"privacy_veil,omitempty"`
	PrivacyVeilPartition string          `json:"privacy_veil_partition,omitempty"`
	// why: the map above keeps one value of a repeated header, so a head that repeats one lists every value here for the worker to classify.
	Seen http.Header `json:"-"`
	// why: inside the seal so a build from before it, which refuses a head with an unknown field, refuses the call before reserving; beside the seal an older instance would ignore it and draw the included use.
	CreditsOnly bool `json:"credits_only,omitempty"`
	// why: a build from before photos sent ahead refuses this head before any charge, rather than send a model photo names it cannot read.
	Photos bool `json:"photos,omitempty"`
}

type wireHead struct {
	Head
	BodyLen int `json:"body_len"`
}

type Request struct {
	Head
	Body    []byte
	CEK     [cekSize]byte
	Enc     [encSize]byte
	Version byte
}

func (r Request) Fresh(now, started time.Time) bool {
	skew := now.Unix() - r.TS
	return skew <= int64(MaxSkew/time.Second) && -skew <= int64(MaxSkew/time.Second) && r.TS >= started.Unix()
}

type entryParts struct {
	id      KeyID
	enc     []byte
	wrapped []byte
}

func (i *Identity) Open(sealed []byte) (Request, error) {
	if len(sealed) < prefixSize || (sealed[0] != Version && sealed[0] != VersionXWing) {
		return Request{}, fmt.Errorf("%w: version", ErrInvalid)
	}
	version := sealed[0]
	entry, encLen, id, key := entrySize, encSize, i.id, i.key
	if version == VersionXWing {
		entry, encLen, id, key = entrySizeXWing, encSizeXWing, i.xid, i.xkey
	}
	count := int(sealed[1])
	if count < 1 || count > MaxKeys || len(sealed) < prefixSize+count*entry {
		return Request{}, fmt.Errorf("%w: entries", ErrInvalid)
	}
	aad, ct := sealed[:prefixSize+count*entry], sealed[prefixSize+count*entry:]
	var own *entryParts
	for n := range count {
		e := parseEntry(aad[prefixSize+n*entry:], encLen)
		if e.id == id {
			own = &e
			break
		}
	}
	if own == nil {
		return Request{}, ErrKeyUnknown
	}
	if len(ct) < Pad || len(ct)%Pad != 0 {
		return Request{}, fmt.Errorf("%w: ciphertext length", ErrInvalid)
	}
	recipient, err := hpke.NewRecipient(own.enc, key, kdf, aead, []byte(infoCEK))
	if err != nil {
		return Request{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	cek, err := recipient.Open(own.id[:], own.wrapped)
	if err != nil || len(cek) != cekSize {
		return Request{}, fmt.Errorf("%w: wrapped key", ErrInvalid)
	}
	content, err := contentCipher(cek)
	if err != nil {
		return Request{}, err
	}
	inner, err := content.Open(nil, zeroNonce[:], ct, aad)
	if err != nil {
		return Request{}, fmt.Errorf("%w: content", ErrInvalid)
	}
	head, body, err := parseInner(inner)
	if err != nil {
		return Request{}, err
	}
	r := Request{Head: head, Body: body, CEK: [cekSize]byte(cek), Version: version}
	if version == VersionXWing {
		r.Enc = sha256.Sum256(own.enc)
	} else {
		r.Enc = [encSize]byte(own.enc)
	}
	return r, nil
}

var zeroNonce [12]byte

func contentCipher(cek []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(cek)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func parseEntry(b []byte, encLen int) entryParts {
	return entryParts{id: KeyID(b[:keyIDSize]), enc: b[keyIDSize : keyIDSize+encLen], wrapped: b[keyIDSize+encLen : keyIDSize+encLen+wrappedSize]}
}

// why: Open refuses a ciphertext shorter than Pad, so inner holds at least Pad less the 16-byte tag, never under 4.
func parseInner(inner []byte) (Head, []byte, error) {
	headLen := int(binary.BigEndian.Uint32(inner))
	if headLen > len(inner)-4 || headLen > MaxHead {
		return Head{}, nil, fmt.Errorf("%w: head length", ErrInvalid)
	}
	repeated, container := repeatsAHeader(inner[4 : 4+headLen])
	if container {
		return Head{}, nil, fmt.Errorf("%w: repeated headers object", ErrInvalid)
	}
	var head wireHead
	dec := json.NewDecoder(bytes.NewReader(inner[4 : 4+headLen]))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&head); err != nil || dec.More() {
		return Head{}, nil, fmt.Errorf("%w: head", ErrInvalid)
	}
	rest := inner[4+headLen:]
	if head.BodyLen < 0 || head.BodyLen > len(rest) {
		return Head{}, nil, fmt.Errorf("%w: body length", ErrInvalid)
	}
	body, padding := rest[:head.BodyLen], rest[head.BodyLen:]
	for _, b := range padding {
		if b != 0 {
			return Head{}, nil, fmt.Errorf("%w: padding", ErrInvalid)
		}
	}
	head.Head.Seen = repeated
	return head.Head, body[:len(body):len(body)], nil
}

type Inner struct{ buf []byte }

const (
	innerFront = prefixSize + MaxKeys*entrySizeXWing + 4 + MaxHead
	innerTail  = Pad + tagSize
)

func (i Inner) Len() int { return max(0, len(i.buf)-innerFront) }

func (i Inner) Room() int { return max(0, cap(i.buf)-innerFront-innerTail) }

func (i Inner) Body() []byte {
	if len(i.buf) < innerFront {
		return nil
	}
	return i.buf[innerFront:]
}

func (i *Inner) Grow(room int) {
	grown := make([]byte, innerFront+i.Len(), innerFront+max(room, i.Len())+innerTail)
	copy(grown[innerFront:], i.Body())
	i.buf = grown
}

func (i *Inner) Fill(r io.Reader) error {
	if i.buf == nil {
		i.Grow(0)
	}
	for i.Len() < i.Room() {
		n, err := r.Read(i.buf[len(i.buf) : innerFront+i.Room()])
		i.buf = i.buf[:len(i.buf)+n]
		if err != nil {
			return err
		}
	}
	return nil
}

func (i Inner) Seal(keys [][]byte, head Head) (sealed []byte, cek [cekSize]byte, err error) {
	rand.Read(cek[:])
	sealed, err = i.sealUnder(keys, head, cek, wrapCEK)
	return sealed, cek, err
}

func Seal(keys [][]byte, head Head, body []byte) ([]byte, [cekSize]byte, error) {
	var inner Inner
	inner.Grow(len(body))
	inner.Fill(bytes.NewReader(body))
	return inner.Seal(keys, head)
}

type wrapper func(publicKey []byte, id KeyID, cek []byte) (enc, wrapped []byte, err error)

func wrapCEK(publicKey []byte, id KeyID, cek []byte) ([]byte, []byte, error) {
	suite := kem
	if len(publicKey) == XWingPublicKeySize {
		suite = xkem
	}
	pk, err := suite.NewPublicKey(publicKey)
	if err != nil {
		return nil, nil, err
	}
	enc, sender, err := hpke.NewSender(pk, kdf, aead, []byte(infoCEK))
	if err != nil {
		return nil, nil, err
	}
	wrapped, err := sender.Seal(id[:], cek)
	return enc, wrapped, err
}

func (i Inner) sealUnder(keys [][]byte, head Head, cek [cekSize]byte, wrap wrapper) ([]byte, error) {
	if len(keys) < 1 || len(keys) > MaxKeys {
		return nil, fmt.Errorf("seal: %d keys, want 1 to %d", len(keys), MaxKeys)
	}
	headJSON, err := json.Marshal(wireHead{Head: head, BodyLen: i.Len()})
	if err != nil {
		return nil, err
	}
	if len(headJSON) > MaxHead {
		return nil, fmt.Errorf("%w: %d bytes", ErrHeadTooLarge, len(headJSON))
	}
	if i.buf == nil {
		i.Grow(0)
	}
	version, entry, encLen := byte(Version), entrySize, encSize
	switch {
	case slices.ContainsFunc(keys, func(k []byte) bool { return len(k) != len(keys[0]) }):
		return nil, ErrMixedKeys
	case len(keys[0]) == XWingPublicKeySize:
		version, entry, encLen = VersionXWing, entrySizeXWing, encSizeXWing
	}
	start := innerFront - 4 - len(headJSON) - prefixSize - len(keys)*entry
	out := append(i.buf[start:start], version, byte(len(keys)))
	for _, key := range keys {
		id := KeyIDOf(key)
		enc, wrapped, err := wrap(key, id, cek[:])
		if err != nil {
			return nil, err
		}
		if len(enc) != encLen || len(wrapped) != wrappedSize {
			return nil, fmt.Errorf("seal: wrapped a %d-byte enc and a %d-byte key", len(enc), len(wrapped))
		}
		out = append(out, id[:]...)
		out = append(out, enc...)
		out = append(out, wrapped...)
	}
	aad := out
	out = binary.BigEndian.AppendUint32(out, uint32(len(headJSON)))
	out = append(out, headJSON...)
	plain := i.buf[start+len(aad) : len(i.buf)]
	pad := padding(len(plain) + tagSize)
	plain = plain[:len(plain)+pad]
	clear(plain[len(plain)-pad:])
	content, err := contentCipher(cek[:])
	if err != nil {
		return nil, err
	}
	sealed := content.Seal(plain[:0], zeroNonce[:], plain, aad)
	return i.buf[start : start+len(aad)+len(sealed)], nil
}

func padding(n int) int { return (Pad - n%Pad) % Pad }

func repeatsAHeader(head []byte) (seen http.Header, container bool) {
	dec := json.NewDecoder(bytes.NewReader(head))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil, false
	}
	containers := 0
	for dec.More() {
		key, err := dec.Token()
		name, ok := key.(string)
		if err != nil || !ok {
			return nil, false
		}
		var value json.RawMessage
		if dec.Decode(&value) != nil {
			return nil, false
		}
		if !strings.EqualFold(name, "headers") {
			continue
		}
		if containers++; containers > 1 {
			return nil, true
		}
		seen = headerValues(value)
	}
	for _, values := range seen {
		if len(values) > 1 {
			return seen, false
		}
	}
	return nil, false
}

func headerValues(object []byte) http.Header {
	dec := json.NewDecoder(bytes.NewReader(object))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil
	}
	seen := http.Header{}
	for dec.More() {
		key, err := dec.Token()
		name, ok := key.(string)
		if err != nil || !ok {
			return nil
		}
		var value string
		if dec.Decode(&value) != nil {
			return nil
		}
		seen.Add(name, value)
	}
	return seen
}
