package seal

import "slices"

type Refusal struct{ Type, Message string }

var (
	RefusalInvalidHeader = &Refusal{"e2ee_invalid_header", "A 2.1 request sends each E2EE header once, in printable ASCII, and X-E2EE-Request-Key as 248 lowercase hexadecimal characters."}
	RefusalRequestKey    = &Refusal{"e2ee_invalid_request_key", "X-E2EE-Request-Key goes with X-E2EE-Version 2.1 alone, and 2.1 needs it."}
)

var headers21 = [...]string{"X-E2EE-Version", "X-Client-Pub-Key", "X-Model-Pub-Key", "X-E2EE-Nonce", "X-E2EE-Timestamp", "X-E2EE-Request-Key"}

// why: morse-seal is published alone and may link no relay package, so the check it shares with the relay and the door lives here.
// A header map or first-value read erases a repeat, so it reads every value before anything flattens or parses them.
func CheckE2EEHeaders(values func(name string) []string) *Refusal {
	asks21 := slices.Contains(values("X-E2EE-Version"), "2.1")
	key := values("X-E2EE-Request-Key")
	if !asks21 && len(key) == 0 {
		return nil
	}
	for _, name := range headers21 {
		v := values(name)
		if len(v) > 1 || len(v) == 1 && !printableASCII(v[0]) {
			return RefusalInvalidHeader
		}
	}
	if len(key) == 1 && key[0] == "" {
		return RefusalRequestKey
	}
	return nil
}

func printableASCII(value string) bool {
	for i := 0; i < len(value); i++ {
		if value[i] < 0x21 || value[i] > 0x7e {
			return false
		}
	}
	return true
}
