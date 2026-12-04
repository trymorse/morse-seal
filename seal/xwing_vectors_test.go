package seal

import (
	"bytes"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/json"
	"flag"
	"os"
	"testing"
)

const xwingVectorsFile = "testdata/xwing_vectors.json"

var updateXWingVectors = flag.Bool("update-xwing-vectors", false, "seal fresh requests into "+xwingVectorsFile+"; crypto/hpke draws its own randomness, so the sealed bytes change each time")

type xwingRecipient struct {
	Seed      hexBytes `json:"seed"`
	PublicKey hexBytes `json:"public_key"`
	KeyID     hexBytes `json:"key_id"`
}

type xwingRequest struct {
	Name       string            `json:"name"`
	Recipients []int             `json:"recipients"`
	CEK        hexBytes          `json:"cek"`
	Head       wireHead          `json:"head"`
	Body       hexBytes          `json:"body"`
	Sealed     hexBytes          `json:"sealed"`
	Entries    []xwingEntryParts `json:"entries"`
}

type xwingEntryParts struct {
	KeyID   hexBytes `json:"key_id"`
	Enc     hexBytes `json:"enc"`
	Wrapped hexBytes `json:"wrapped"`
}

type xwingDev struct {
	DevKey    hexBytes `json:"dev_key"`
	Info      string   `json:"info"`
	Seed      hexBytes `json:"xwing_seed"`
	PublicKey hexBytes `json:"xwing_public_key"`
	KeyID     hexBytes `json:"xwing_key_id"`
}

type xwingVectors struct {
	Suite      map[string]string `json:"suite"`
	Dev        xwingDev          `json:"dev_derivation"`
	Recipients []xwingRecipient  `json:"recipients"`
	Requests   []xwingRequest    `json:"requests"`
}

func xwingIdentity(t *testing.T, seed []byte) *Identity {
	t.Helper()
	key, err := xkem.NewPrivateKey(seed)
	if err != nil {
		t.Fatal(err)
	}
	pub := key.PublicKey().Bytes()
	return &Identity{xkey: key, xpub: pub, xid: KeyIDOf(pub)}
}

func buildXWingVectors(t *testing.T) xwingVectors {
	t.Helper()
	v := xwingVectors{Suite: map[string]string{"version": "2", "kem": "MLKEM768-X25519 (X-Wing, 0x647a)", "kdf": "HKDF-SHA256", "aead": "AES-256-GCM", "cek_info": infoCEK, "public_key_bytes": "1216", "enc_bytes": "1120", "entry": "key_id(8) || enc(1120) || wrapped(48), wrapped = HPKE seal of the 32-byte cek with aad = key_id"}}
	dev := fixed("xwing dev key")
	seed, err := hkdf.Key(sha256.New, dev, nil, infoXWingDevKey, XWingSeedSize)
	if err != nil {
		t.Fatal(err)
	}
	devID, err := IdentityFromKey(dev)
	if err != nil {
		t.Fatal(err)
	}
	v.Dev = xwingDev{DevKey: dev, Info: infoXWingDevKey, Seed: seed, PublicKey: devID.XWingPublicKey()}
	devKeyID := devID.XWingKeyID()
	v.Dev.KeyID = devKeyID[:]
	var identities []*Identity
	for _, label := range []string{"xwing recipient a", "xwing recipient b"} {
		id := xwingIdentity(t, fixed(label))
		identities = append(identities, id)
		keyID := id.XWingKeyID()
		v.Recipients = append(v.Recipients, xwingRecipient{Seed: fixed(label), PublicKey: id.XWingPublicKey(), KeyID: keyID[:]})
	}
	requests := []struct {
		name       string
		recipients []int
		head       Head
		body       []byte
	}{
		{"chat to one x-wing key", []int{0}, Head{Method: "POST", Path: "/v1/chat/completions", Headers: map[string]string{"Content-Type": "application/json"}, TS: 1792216730}, []byte(`{"model":"stub","stream":true,"messages":[{"role":"user","content":"hi"}]}`)},
		{"lookup to two x-wing keys", []int{0, 1}, Head{Method: "GET", Path: "/v1/lookup/coingecko/simple/price?ids=bitcoin&vs_currencies=usd", Headers: map[string]string{}, TS: 1792216730}, nil},
	}
	for _, r := range requests {
		var keys [][]byte
		for _, at := range r.recipients {
			keys = append(keys, identities[at].XWingPublicKey())
		}
		sealed, cek, err := Seal(keys, r.head, r.body)
		if err != nil {
			t.Fatal(err)
		}
		req := xwingRequest{Name: r.name, Recipients: r.recipients, CEK: cek[:], Head: wireHead{Head: r.head, BodyLen: len(r.body)}, Body: r.body, Sealed: sealed}
		for n := range r.recipients {
			e := sealed[prefixSize+n*entrySizeXWing:]
			req.Entries = append(req.Entries, xwingEntryParts{KeyID: e[:keyIDSize], Enc: e[keyIDSize : keyIDSize+encSizeXWing], Wrapped: e[keyIDSize+encSizeXWing : entrySizeXWing]})
		}
		v.Requests = append(v.Requests, req)
	}
	return v
}

func TestTheGoSealedXWingVectorsOpenUnderTheirSeedsAndTheKeysDeriveFromThem(t *testing.T) {
	if *updateXWingVectors {
		out, _ := json.MarshalIndent(buildXWingVectors(t), "", "  ")
		if err := os.WriteFile(xwingVectorsFile, append(out, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(xwingVectorsFile)
	if err != nil {
		t.Fatal(err)
	}
	var stored xwingVectors
	if err := json.Unmarshal(raw, &stored); err != nil {
		t.Fatal(err)
	}
	dev, err := IdentityFromKey(stored.Dev.DevKey)
	if err != nil {
		t.Fatal(err)
	}
	seed, _ := hkdf.Key(sha256.New, stored.Dev.DevKey, nil, stored.Dev.Info, XWingSeedSize)
	if stored.Dev.Info != infoXWingDevKey || !bytes.Equal(seed, stored.Dev.Seed) || !bytes.Equal(dev.XWingPublicKey(), stored.Dev.PublicKey) || !bytes.Equal(stored.Dev.KeyID, kidBytes(stored.Dev.PublicKey)) {
		t.Error("the dev key's X-Wing derivation differs from the vector")
	}
	var identities []*Identity
	for _, r := range stored.Recipients {
		id := xwingIdentity(t, r.Seed)
		identities = append(identities, id)
		if !bytes.Equal(id.XWingPublicKey(), r.PublicKey) || len(r.PublicKey) != XWingPublicKeySize || !bytes.Equal(r.KeyID, kidBytes(r.PublicKey)) {
			t.Errorf("a recipient's seed makes a different public key or key id than the vector's")
		}
	}
	for _, r := range stored.Requests {
		if r.Sealed[0] != VersionXWing || int(r.Sealed[1]) != len(r.Recipients) {
			t.Errorf("%s: the sealed bytes start %v", r.Name, r.Sealed[:2])
		}
		for n, at := range r.Recipients {
			e := r.Entries[n]
			if len(e.Enc) != encSizeXWing || len(e.Wrapped) != wrappedSize || !bytes.Equal(e.KeyID, stored.Recipients[at].KeyID) {
				t.Errorf("%s: entry %d is %d+%d bytes for key %x", r.Name, n, len(e.Enc), len(e.Wrapped), e.KeyID)
			}
			opened, err := identities[at].Open(r.Sealed)
			if err != nil {
				t.Errorf("%s: recipient %d: %v", r.Name, at, err)
				continue
			}
			openedHead, _ := json.Marshal(opened.Head)
			storedHead, _ := json.Marshal(r.Head.Head)
			if !bytes.Equal(openedHead, storedHead) || !bytes.Equal(opened.Body, r.Body) || !bytes.Equal(opened.CEK[:], r.CEK) || opened.Version != VersionXWing {
				t.Errorf("%s: recipient %d opened %+v %q", r.Name, at, opened.Head, opened.Body)
			}
		}
	}
}

func kidBytes(publicKey []byte) []byte {
	id := KeyIDOf(publicKey)
	return id[:]
}
