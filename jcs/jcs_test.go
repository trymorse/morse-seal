package jcs_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"strconv"
	"strings"
	"testing"

	"github.com/trymorse/morse-seal/jcs"
)

const (
	probePlaintext        = "Say ok. \u00e9 \"q\" <b>&amp; \u2028 tab\t nl\n \u65e5\u672c"
	probeHead             = `{"model":"moonshotai/kimi-k2.6","messages":[{"role":"user","content":`
	probeBufferedTail     = `}],"max_tokens":16,"provider":{"aci_verified":true,"zdr":true}}`
	probeStreamTail       = `}],"max_tokens":16,"provider":{"aci_verified":true,"zdr":true},"stream":true,"stream_options":{"include_usage":true}}`
	phalaBufferedRequest  = "ec3c055607af73155f9f8098e2f8f3dc1c2ddd08f66f30a2088e0447f6b0e6ed"
	phalaStreamedRequest  = "286c960437992111cf2d8963cd878f95942d1b9575677923fe42f8278e7a2a52"
	probeEscapedPlaintext = "\"Say ok. \u00e9 \\\"q\\\" <b>&amp; \u2028 tab\\t nl\\n \u65e5\u672c\""
)

func TestStringEscapesLikeTheGatewayThatHashedTheProbeRequests(t *testing.T) {
	if got := string(jcs.String(probePlaintext)); got != probeEscapedPlaintext {
		t.Errorf("escaped %q, want %q", got, probeEscapedPlaintext)
	}
	for name, tc := range map[string]struct{ tail, want string }{
		"buffered": {probeBufferedTail, phalaBufferedRequest},
		"streamed": {probeStreamTail, phalaStreamedRequest},
	} {
		restored := probeHead + string(jcs.String(probePlaintext)) + tc.tail
		if got := sha256.Sum256([]byte(restored)); hex.EncodeToString(got[:]) != tc.want {
			t.Errorf("%s: sha256 %x, want Phala's request.received %s", name, got, tc.want)
		}
	}
	goDefault, _ := json.Marshal(probePlaintext)
	if bytes.Equal(goDefault, jcs.String(probePlaintext)) {
		t.Error("the vector does not separate JCS escaping from encoding/json")
	}
}

// why: E2EE 2.1 digests the request body and MACs each reply object over RFC 8785 text, whose numbers Phala
// writes as ECMAScript does. Each pair is a row of RFC 8785 Appendix B: IEEE 754 bits and the text they take.
func TestRFC8785NumbersTakeTheTextOfItsAppendixB(t *testing.T) {
	for bits, want := range map[uint64]string{
		0x0000000000000000: "0", 0x8000000000000000: "0",
		0x0000000000000001: "5e-324", 0x8000000000000001: "-5e-324",
		0x7fefffffffffffff: "1.7976931348623157e+308", 0xffefffffffffffff: "-1.7976931348623157e+308",
		0x4340000000000000: "9007199254740992", 0xc340000000000000: "-9007199254740992",
		0x4430000000000000: "295147905179352830000",
		0x44b52d02c7e14af5: "9.999999999999997e+22", 0x44b52d02c7e14af6: "1e+23", 0x44b52d02c7e14af7: "1.0000000000000001e+23",
		0x444b1ae4d6e2ef4e: "999999999999999700000", 0x444b1ae4d6e2ef4f: "999999999999999900000", 0x444b1ae4d6e2ef50: "1e+21",
		0x3eb0c6f7a0b5ed8c: "9.999999999999997e-7", 0x3eb0c6f7a0b5ed8d: "0.000001",
		0x41b3de4355555553: "333333333.3333332", 0x41b3de4355555554: "333333333.33333325", 0x41b3de4355555555: "333333333.3333333",
		0x41b3de4355555556: "333333333.3333334", 0x41b3de4355555557: "333333333.33333343",
		0xbecbf647612f3696: "-0.0000033333333333333333", 0x43143ff3c1cb0959: "1424953923781206.2",
	} {
		written := strconv.FormatFloat(math.Float64frombits(bits), 'e', 20, 64)
		if got, err := jcs.CanonicalizeRFC8785([]byte("[" + written + "]")); err != nil || string(got) != "["+want+"]" {
			t.Errorf("%016x written %s canonicalizes to %s, %v, want [%s]", bits, written, got, err, want)
		}
		if again, err := jcs.CanonicalizeRFC8785([]byte("[" + want + "]")); err != nil || string(again) != "["+want+"]" {
			t.Errorf("the canonical text %s read back canonicalizes to %s, %v, want itself", want, again, err)
		}
	}
	for _, outside := range []string{"1e400", "1" + strings.Repeat("0", 400)} {
		if got, err := jcs.CanonicalizeRFC8785([]byte("[" + outside + "]")); !errors.Is(err, jcs.ErrNotIJSON) {
			t.Errorf("%s canonicalizes to %s, %v, want it refused as outside I-JSON", outside, got, err)
		}
	}
}

// why: E2EE 2.1 takes I-JSON (spec/e2ee-v2.md §10), whose strings are well-formed Unicode, and a decoder that repairs
// bad text into U+FFFD would digest or authenticate other bytes than it was given.
func TestRFC8785RefusesStringsThatAreNotWellFormedUnicode(t *testing.T) {
	for _, bad := range []string{`"\ud800"`, `"\udc00"`, `"\ud800\u0041"`, `"\ud800x"`, `"\\\ud800"`, `{"\udbff":1}`, "\"a\xff\""} {
		if got, err := jcs.CanonicalizeRFC8785([]byte(bad)); !errors.Is(err, jcs.ErrNotIJSON) {
			t.Errorf("%q canonicalizes to %q, %v, want it refused", bad, got, err)
		}
	}
	for raw, want := range map[string]string{`"\ud83d\ude00"`: "\"\U0001f600\"", `"\\ud800"`: `"\\ud800"`, `"\ufffd"`: "\"\ufffd\"", `"\u0041\n"`: `"A\n"`} {
		if got, err := jcs.CanonicalizeRFC8785([]byte(raw)); err != nil || string(got) != want {
			t.Errorf("%q canonicalizes to %q, %v, want %q", raw, got, err, want)
		}
	}
}
