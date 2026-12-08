package jcs

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"unicode/utf16"
	"unicode/utf8"
)

const maxSafeInteger = 1 << 53

var (
	ErrNumber   = errors.New("jcs: only integers of magnitude at most 2^53 are canonicalized")
	ErrNotIJSON = errors.New("jcs: the text is not I-JSON: a string is not well-formed Unicode or a number is too large for a double")
	hexDigits   = "0123456789abcdef"
)

func AppendString(dst []byte, s string) []byte {
	dst = append(dst, '"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '"':
			dst = append(dst, '\\', '"')
		case '\\':
			dst = append(dst, '\\', '\\')
		case '\b':
			dst = append(dst, '\\', 'b')
		case '\f':
			dst = append(dst, '\\', 'f')
		case '\n':
			dst = append(dst, '\\', 'n')
		case '\r':
			dst = append(dst, '\\', 'r')
		case '\t':
			dst = append(dst, '\\', 't')
		default:
			if c < 0x20 {
				dst = append(dst, '\\', 'u', '0', '0', hexDigits[c>>4], hexDigits[c&0xf])
			} else {
				dst = append(dst, c)
			}
		}
	}
	return append(dst, '"')
}

func String(s string) []byte { return AppendString(nil, s) }

// why: Marshal and Canonicalize refuse every non-integer, so a verifier never accepts a number two writers could
// spell differently. The RFC8785 forms are for protocols whose peer canonicalizes any I-JSON number.
func Marshal(v any) ([]byte, error) { return appendValue(nil, v, safeInteger) }

func MarshalRFC8785(v any) ([]byte, error) { return appendValue(nil, v, ijsonNumber) }

// why: encoding/json replaces bad UTF-8 and unpaired surrogates with U+FFFD, so a digest or MAC over the decoded text
// would also accept bytes that were never signed.
func DecodeIJSON(raw []byte) (any, error) {
	if !wellFormed(raw) {
		return nil, ErrNotIJSON
	}
	return Decode(raw)
}

// why: a backslash occurs only inside a string in JSON that decodes, so no string boundaries are tracked.
func wellFormed(raw []byte) bool {
	if !utf8.Valid(raw) {
		return false
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] != '\\' {
			continue
		}
		unit := escaped(raw[i:])
		if !utf16.IsSurrogate(unit) {
			i++
			continue
		}
		if utf16.DecodeRune(unit, escaped(raw[min(i+6, len(raw)):])) == utf8.RuneError {
			return false
		}
		i += 11
	}
	return true
}

func escaped(b []byte) rune {
	if len(b) < 6 || b[0] != '\\' || b[1] != 'u' {
		return -1
	}
	unit, err := strconv.ParseUint(string(b[2:6]), 16, 16)
	if err != nil {
		return -1
	}
	return rune(unit)
}

func CanonicalizeRFC8785(raw []byte) ([]byte, error) {
	v, err := DecodeIJSON(raw)
	if err != nil {
		return nil, err
	}
	return MarshalRFC8785(v)
}

type numberForm func(dst []byte, n json.Number) ([]byte, error)

func safeInteger(dst []byte, n json.Number) ([]byte, error) {
	i, err := strconv.ParseInt(n.String(), 10, 64)
	if err != nil || i > maxSafeInteger || i < -maxSafeInteger {
		return nil, ErrNumber
	}
	return strconv.AppendInt(dst, i, 10), nil
}

func ijsonNumber(dst []byte, n json.Number) ([]byte, error) {
	f, err := strconv.ParseFloat(n.String(), 64)
	switch {
	case err != nil:
		return nil, ErrNotIJSON
	case f == 0:
		// why: ECMAScript writes negative zero as 0, and encoding/json as -0.
		return append(dst, '0'), nil
	}
	// why: encoding/json writes a float64 as ECMAScript's Number::toString does, which RFC 8785 requires.
	text, err := json.Marshal(f)
	return append(dst, text...), err
}

func Decode(raw []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, fmt.Errorf("jcs: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("jcs: data follows the JSON value")
	}
	return v, nil
}

func Canonicalize(raw []byte) ([]byte, error) {
	v, err := Decode(raw)
	if err != nil {
		return nil, err
	}
	return Marshal(v)
}

func appendValue(dst []byte, v any, number numberForm) ([]byte, error) {
	switch t := v.(type) {
	case nil:
		return append(dst, "null"...), nil
	case bool:
		return strconv.AppendBool(dst, t), nil
	case string:
		return AppendString(dst, t), nil
	case json.Number:
		return number(dst, t)
	case []any:
		dst = append(dst, '[')
		for i, e := range t {
			if i > 0 {
				dst = append(dst, ',')
			}
			var err error
			if dst, err = appendValue(dst, e, number); err != nil {
				return nil, err
			}
		}
		return append(dst, ']'), nil
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		slices.SortFunc(keys, compareUTF16)
		dst = append(dst, '{')
		for i, k := range keys {
			if i > 0 {
				dst = append(dst, ',')
			}
			dst = AppendString(dst, k)
			dst = append(dst, ':')
			var err error
			if dst, err = appendValue(dst, t[k], number); err != nil {
				return nil, err
			}
		}
		return append(dst, '}'), nil
	default:
		return nil, fmt.Errorf("jcs: %T is not a decoded JSON value", v)
	}
}

func compareUTF16(a, b string) int {
	return slices.Compare(utf16.Encode([]rune(a)), utf16.Encode([]rune(b)))
}
