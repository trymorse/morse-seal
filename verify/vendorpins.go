package verify

import (
	"crypto/sha256"
	"encoding/json"
)

const VendorPinsNoncePrefix = "morse-vendor-pins-v1|"

// VendorPinsNonce is the nonce of the document GET /v1/attestation?model= carries in vendor_pins.document: the
// caller's nonce and the vendor pin set the worker judged the report by. statementSHA256 is "embedded" for the set
// compiled into the image. The fields are a JSON array after the prefix, so no field's bytes can pass for another's.
func VendorPinsNonce(nonce string, sequence uint64, statementSHA256 string) []byte {
	fields, _ := json.Marshal([]any{nonce, sequence, statementSHA256})
	sum := sha256.Sum256(append([]byte(VendorPinsNoncePrefix), fields...))
	return sum[:]
}
