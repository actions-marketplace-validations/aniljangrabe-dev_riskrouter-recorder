// Package canonicalrecord gives the canonical form of a RiskRouter record and its digest (docs/records.md,
// https://riskrouter.eu/spec#records). Apache-2.0, like the rest of recorders/.
//
// RFC 8785 under the RiskRouter profile, byte for byte the same as tools/records.mjs, the Python verifier and the
// Python and Node recorders, held to spec-vectors.json by tests/canonical-langs.test.mjs:
//
//   - a record is a JSON object; keys match ^[a-z][a-z0-9_]{0,63}$ and are written in byte order;
//   - numbers are whole and within ±(2^53 − 1) ("1.0" is the number 1, as in JavaScript; a fraction is refused);
//   - strings are valid Unicode (a lone surrogate is refused) and escaped exactly as ECMAScript's JSON.stringify does;
//   - at most 32 deep;
//   - record_digest = SHA-256(salt || UTF-8(canonical)), the salt 16 to 64 bytes of lowercase hex.
//
// It reads JSON itself: encoding/json replaces a lone surrogate with U+FFFD without a word, which would give another
// digest. The record and its salt stay with you: send only the digest and the kind (POST /api/v2/evidence), after the
// record is in your own journal. Standard library only.
package canonicalrecord

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"math/big"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// MaxDepth is the deepest a record may nest.
const MaxDepth = 32

var (
	keyPattern  = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
	saltPattern = regexp.MustCompile(`^(?:[0-9a-f]{2}){16,64}$`)
	safe        = big.NewInt(9007199254740991)
)

// RecordError says why a value has no canonical form.
type RecordError struct{ Msg string }

func (e *RecordError) Error() string { return e.Msg }

func refuse(format string, a ...any) error { return &RecordError{Msg: fmt.Sprintf(format, a...)} }

// A JSON string as read: UTF-16 code units, so a lone surrogate written as \ud800 is kept, and refused later.
type jstring []uint16

type member struct {
	key   jstring
	value any
}
type object []member

// Canonical returns the canonical form of a record given as JSON text.
func Canonical(text []byte) (string, error) {
	if !utf8.Valid(text) {
		return "", refuse("the text is not valid UTF-8")
	}
	r := &reader{s: text}
	v, err := r.value(0)
	if err != nil {
		return "", err
	}
	r.space()
	if r.i != len(r.s) {
		return "", refuse("not JSON: text after the value")
	}
	if _, ok := v.(object); !ok {
		return "", refuse("a record is a JSON object")
	}
	var b strings.Builder
	if err := write(v, 1, "$", &b); err != nil {
		return "", err
	}
	return b.String(), nil
}

// Digest returns SHA-256(salt || UTF-8(canonical)) as lowercase hex.
func Digest(saltHex string, text []byte) (string, error) {
	if !saltPattern.MatchString(saltHex) {
		return "", refuse("the salt is 16 to 64 bytes written as lowercase hex (32 to 128 characters)")
	}
	c, err := Canonical(text)
	if err != nil {
		return "", err
	}
	salt, _ := hex.DecodeString(saltHex)
	h := sha256.New()
	h.Write(salt)
	h.Write([]byte(c))
	return hex.EncodeToString(h.Sum(nil)), nil
}

// NewSalt returns 16 random bytes as lowercase hex.
func NewSalt() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func write(v any, depth int, where string, b *strings.Builder) error {
	if depth > MaxDepth {
		return refuse("%s: nested more than %d deep", where, MaxDepth)
	}
	switch x := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		if x {
			b.WriteString("true")
		} else {
			b.WriteString("false")
		}
	case *big.Int:
		b.WriteString(x.String())
	case jstring:
		return writeString(x, where, b)
	case []any:
		b.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := write(e, depth+1, fmt.Sprintf("%s[%d]", where, i), b); err != nil {
				return err
			}
		}
		b.WriteByte(']')
	case object:
		// The last of a repeated key wins, as in JavaScript and Python.
		last := map[string]any{}
		for _, m := range x {
			k := string(utf16.Decode(m.key))
			if !keyPattern.MatchString(k) {
				return refuse("%s: key %q is not lower-case a-z, 0-9 and _ starting with a letter", where, k)
			}
			last[k] = m.value
		}
		keys := make([]string, 0, len(last))
		for k := range last {
			keys = append(keys, k)
		}
		sort.Strings(keys) // ASCII keys: byte order is UTF-16 order (RFC 8785 §3.2.3)
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(`"` + k + `":`)
			if err := write(last[k], depth+1, where+"."+k, b); err != nil {
				return err
			}
		}
		b.WriteByte('}')
	default:
		return refuse("%s: not a JSON value a record may hold", where)
	}
	return nil
}

// writeString writes a string as ECMAScript's JSON.stringify does (RFC 8785 §3.2.2.2).
func writeString(s jstring, where string, b *strings.Builder) error {
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 0xD800 && c <= 0xDBFF:
			if i+1 >= len(s) || s[i+1] < 0xDC00 || s[i+1] > 0xDFFF {
				return refuse("%s: the string is not valid Unicode (a lone surrogate)", where)
			}
			b.WriteRune(utf16.DecodeRune(rune(c), rune(s[i+1])))
			i++
		case c >= 0xDC00 && c <= 0xDFFF:
			return refuse("%s: the string is not valid Unicode (a lone surrogate)", where)
		case c == '"':
			b.WriteString(`\"`)
		case c == '\\':
			b.WriteString(`\\`)
		case c == '\b':
			b.WriteString(`\b`)
		case c == '\f':
			b.WriteString(`\f`)
		case c == '\n':
			b.WriteString(`\n`)
		case c == '\r':
			b.WriteString(`\r`)
		case c == '\t':
			b.WriteString(`\t`)
		case c < 0x20:
			fmt.Fprintf(b, `\u%04x`, c)
		default:
			b.WriteRune(rune(c))
		}
	}
	b.WriteByte('"')
	return nil
}

type reader struct {
	s []byte
	i int
}

func (r *reader) space() {
	for r.i < len(r.s) && (r.s[r.i] == ' ' || r.s[r.i] == '\t' || r.s[r.i] == '\n' || r.s[r.i] == '\r') {
		r.i++
	}
}

func (r *reader) bad(what string) error { return refuse("not JSON: %s at offset %d", what, r.i) }

func (r *reader) value(depth int) (any, error) {
	if depth > 512 {
		return nil, r.bad("nesting too deep")
	}
	r.space()
	if r.i >= len(r.s) {
		return nil, r.bad("the text ends early")
	}
	switch c := r.s[r.i]; {
	case c == '{':
		r.i++
		obj := object{}
		r.space()
		if r.i < len(r.s) && r.s[r.i] == '}' {
			r.i++
			return obj, nil
		}
		for {
			r.space()
			if r.i >= len(r.s) || r.s[r.i] != '"' {
				return nil, r.bad("a key")
			}
			k, err := r.str()
			if err != nil {
				return nil, err
			}
			r.space()
			if r.i >= len(r.s) || r.s[r.i] != ':' {
				return nil, r.bad("a colon")
			}
			r.i++
			v, err := r.value(depth + 1)
			if err != nil {
				return nil, err
			}
			obj = append(obj, member{k, v})
			r.space()
			if r.i < len(r.s) && r.s[r.i] == ',' {
				r.i++
				continue
			}
			if r.i < len(r.s) && r.s[r.i] == '}' {
				r.i++
				return obj, nil
			}
			return nil, r.bad("a comma or a closing brace")
		}
	case c == '[':
		r.i++
		arr := []any{}
		r.space()
		if r.i < len(r.s) && r.s[r.i] == ']' {
			r.i++
			return arr, nil
		}
		for {
			v, err := r.value(depth + 1)
			if err != nil {
				return nil, err
			}
			arr = append(arr, v)
			r.space()
			if r.i < len(r.s) && r.s[r.i] == ',' {
				r.i++
				continue
			}
			if r.i < len(r.s) && r.s[r.i] == ']' {
				r.i++
				return arr, nil
			}
			return nil, r.bad("a comma or a closing bracket")
		}
	case c == '"':
		return r.str()
	case strings.HasPrefix(string(r.s[r.i:min(len(r.s), r.i+5)]), "true"):
		r.i += 4
		return true, nil
	case strings.HasPrefix(string(r.s[r.i:min(len(r.s), r.i+5)]), "false"):
		r.i += 5
		return false, nil
	case strings.HasPrefix(string(r.s[r.i:min(len(r.s), r.i+4)]), "null"):
		r.i += 4
		return nil, nil
	}
	return r.number()
}

func (r *reader) str() (jstring, error) {
	r.i++
	out := jstring{}
	for {
		if r.i >= len(r.s) {
			return nil, r.bad("an unterminated string")
		}
		c := r.s[r.i]
		if c == '"' {
			r.i++
			return out, nil
		}
		if c < 0x20 {
			return nil, r.bad("a control character in a string")
		}
		if c != '\\' {
			ru, n := utf8.DecodeRune(r.s[r.i:])
			r.i += n
			out = append(out, utf16.Encode([]rune{ru})...)
			continue
		}
		r.i++
		if r.i >= len(r.s) {
			return nil, r.bad("an unterminated escape")
		}
		e := r.s[r.i]
		r.i++
		switch e {
		case '"', '\\', '/':
			out = append(out, uint16(e))
		case 'b':
			out = append(out, '\b')
		case 'f':
			out = append(out, '\f')
		case 'n':
			out = append(out, '\n')
		case 'r':
			out = append(out, '\r')
		case 't':
			out = append(out, '\t')
		case 'u':
			if r.i+4 > len(r.s) {
				return nil, r.bad("a short \\u escape")
			}
			n, err := strconv.ParseUint(string(r.s[r.i:r.i+4]), 16, 16)
			if err != nil {
				return nil, r.bad("a \\u escape")
			}
			out = append(out, uint16(n))
			r.i += 4
		default:
			return nil, r.bad("an unknown escape")
		}
	}
}

var errNumber = errors.New("numbers must be whole and within ±(2^53 − 1); write money as integer cents")

// number reads a number as JavaScript does: an integral value within ±(2^53 − 1) is kept; anything else is refused.
func (r *reader) number() (any, error) {
	start := r.i
	digit := func() bool { return r.i < len(r.s) && r.s[r.i] >= '0' && r.s[r.i] <= '9' }
	if r.i < len(r.s) && r.s[r.i] == '-' {
		r.i++
	}
	if !digit() {
		return nil, r.bad("a value")
	}
	if r.s[r.i] == '0' {
		r.i++
	} else {
		for digit() {
			r.i++
		}
	}
	integral := true
	if r.i < len(r.s) && r.s[r.i] == '.' {
		integral = false
		r.i++
		if !digit() {
			return nil, r.bad("a fraction")
		}
		for digit() {
			r.i++
		}
	}
	if r.i < len(r.s) && (r.s[r.i] == 'e' || r.s[r.i] == 'E') {
		integral = false
		r.i++
		if r.i < len(r.s) && (r.s[r.i] == '+' || r.s[r.i] == '-') {
			r.i++
		}
		if !digit() {
			return nil, r.bad("an exponent")
		}
		for digit() {
			r.i++
		}
	}
	t := string(r.s[start:r.i])
	n := new(big.Int)
	if integral {
		n.SetString(t, 10)
	} else {
		// As a double, the way JavaScript and Python read it, then kept only if whole.
		d, err := strconv.ParseFloat(t, 64)
		if err != nil || math.IsInf(d, 0) || math.IsNaN(d) || d != math.Trunc(d) {
			return nil, &RecordError{Msg: errNumber.Error()}
		}
		big.NewFloat(d).Int(n)
	}
	if new(big.Int).Abs(n).Cmp(safe) > 0 {
		return nil, &RecordError{Msg: errNumber.Error()}
	}
	return n, nil
}
