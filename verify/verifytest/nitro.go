package verifytest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"math/big"
	"time"

	"github.com/fxamacker/cbor/v2"

	"github.com/trymorse/morse-seal/verify"
)

type Nitro struct {
	Root    *x509.Certificate
	rootDER []byte
	leafDER []byte
	leaf    *ecdsa.PrivateKey
}

type Document struct {
	Environment    string
	PCRs           [3]string
	PublicKey      []byte
	XWingPublicKey []byte
	TLS            []byte
	Nonce          []byte
	Timestamp      time.Time
}

func New() *Nitro {
	rootKey := mustKey()
	leafKey := mustKey()
	root := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "aws.nitro-enclaves test"}, NotBefore: time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(2050, 1, 1, 0, 0, 0, 0, time.UTC),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign, SignatureAlgorithm: x509.ECDSAWithSHA384}
	rootDER, err := x509.CreateCertificate(rand.Reader, root, root, &rootKey.PublicKey, rootKey)
	if err != nil {
		panic(err)
	}
	rootCert, _ := x509.ParseCertificate(rootDER)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "i-0123.enc0123.aws test"}, NotBefore: root.NotBefore, NotAfter: root.NotAfter,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature, SignatureAlgorithm: x509.ECDSAWithSHA384}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, rootCert, &leafKey.PublicKey, rootKey)
	if err != nil {
		panic(err)
	}
	return &Nitro{Root: rootCert, rootDER: rootDER, leafDER: leafDER, leaf: leafKey}
}

func mustKey() *ecdsa.PrivateKey {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		panic(err)
	}
	return key
}

func (n *Nitro) Sign(d Document) []byte {
	pcrs := map[uint][]byte{3: make([]byte, 48)}
	for i, h := range d.PCRs {
		pcr, err := hex.DecodeString(h)
		if err != nil {
			panic(err)
		}
		pcrs[uint(i)] = pcr
	}
	userData := verify.UserData(d.Environment, d.PublicKey)
	if d.XWingPublicKey != nil {
		userData = verify.UserDataXWing(d.Environment, d.PublicKey, d.XWingPublicKey)
	}
	payload, err := cbor.Marshal(map[string]any{
		"module_id":   "i-0123-enc0123",
		"digest":      "SHA384",
		"timestamp":   d.Timestamp.UnixMilli(),
		"pcrs":        pcrs,
		"certificate": n.leafDER,
		"cabundle":    [][]byte{n.rootDER},
		"public_key":  d.TLS,
		"user_data":   userData,
		"nonce":       d.Nonce,
	})
	if err != nil {
		panic(err)
	}
	protected, _ := cbor.Marshal(map[int64]int64{1: -35})
	signed, _ := cbor.Marshal([]any{"Signature1", protected, []byte{}, payload})
	sum := sha512.Sum384(signed)
	r, s, err := ecdsa.Sign(rand.Reader, n.leaf, sum[:])
	if err != nil {
		panic(err)
	}
	signature := append(r.FillBytes(make([]byte, 48)), s.FillBytes(make([]byte, 48))...)
	document, _ := cbor.Marshal([]any{protected, map[any]any{}, payload, signature})
	return document
}
