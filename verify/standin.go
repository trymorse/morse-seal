package verify

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"time"
)

const (
	standInObject  = "proxy_attestation_stand_in"
	standInWarning = "not an AWS Nitro attestation: this proxy runs outside an enclave"
)

type StandIn struct {
	Environment    string
	PublicKey      []byte
	XWingPublicKey []byte
	XWingSHA256    [32]byte
	TLS            []byte
	Nonce          []byte
	IssuedAt       time.Time
}

type standInDocument struct {
	Object      string `json:"object"`
	Warning     string `json:"warning"`
	Environment string `json:"environment"`
	UserData    []byte `json:"user_data"`
	PublicKey   []byte `json:"public_key"`
	Nonce       []byte `json:"nonce,omitempty"`
	Timestamp   int64  `json:"timestamp"`
}

func UserData(environment string, publicKey []byte) []byte {
	return append([]byte(UserDataPrefix+environment+"|"), publicKey...)
}

func UserDataXWing(environment string, publicKey, xwingPublicKey []byte) []byte {
	sum := sha256.Sum256(xwingPublicKey)
	return append(append([]byte(UserDataPrefixXWing+environment+"|"), publicKey...), sum[:]...)
}

func (s StandIn) userData() []byte {
	if s.XWingPublicKey != nil {
		return UserDataXWing(s.Environment, s.PublicKey, s.XWingPublicKey)
	}
	return UserData(s.Environment, s.PublicKey)
}

func (s StandIn) Document() []byte {
	document, _ := json.Marshal(standInDocument{Object: standInObject, Warning: standInWarning, Environment: s.Environment, UserData: s.userData(), PublicKey: s.TLS, Nonce: s.Nonce, Timestamp: s.IssuedAt.UnixMilli()})
	return document
}

func ParseStandIn(document []byte) (StandIn, error) {
	var d standInDocument
	if err := json.Unmarshal(document, &d); err != nil || d.Object != standInObject {
		return StandIn{}, errors.New("verify: not a stand-in document")
	}
	publicKey, xwing, err := KeysInUserData(d.UserData, d.Environment)
	if err != nil {
		return StandIn{}, errors.New("verify: the stand-in's user data does not name a key")
	}
	return StandIn{Environment: d.Environment, PublicKey: publicKey, XWingSHA256: xwing, TLS: d.PublicKey, Nonce: d.Nonce, IssuedAt: time.UnixMilli(d.Timestamp)}, nil
}
