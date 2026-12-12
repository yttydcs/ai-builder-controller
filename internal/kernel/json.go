package kernel

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/ai-builder/controller/internal/contract"
)

func problem(status int, code, message string) error {
	return contract.NewProblem(status, contract.ErrorCode(code), message)
}

func invalid(m string) error { return problem(400, "INVALID_ARGUMENT", m) }

func conflict(m string) error { return problem(409, "STATE_CONFLICT", m) }

func missing() error { return problem(404, "NOT_FOUND", "Resource not found") }

func forbidden() error { return problem(403, "FORBIDDEN", "Access denied") }

func bad(m string) error { return problem(422, "INVALID_PROTOCOL", m) }

func stale() error { return problem(409, "CASE_LEASE_STALE", "Execution no longer holds the lease") }

func raw(v any) json.RawMessage {
	b, e := json.Marshal(v)
	if e != nil {
		panic(e)
	}
	return b
}

func digest(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func hash(v any) string {
	b, e := CanonicalJSON(raw(v))
	if e != nil {
		panic(e)
	}
	return digest(b)
}

func token(d *json.Decoder, depth int) (any, error) {
	if depth > 100 {
		return nil, invalid("JSON nesting too deep")
	}
	t, e := d.Token()
	if e != nil || t == nil {
		return nil, invalid("Invalid JSON or null")
	}
	switch t {
	case json.Delim('{'):
		m := map[string]any{}
		for d.More() {
			k, e := d.Token()
			s, ok := k.(string)
			if e != nil || !ok || m[s] != nil || strings.ContainsRune(s, 0) {
				return nil, invalid("Invalid or duplicate object key")
			}
			m[s], e = token(d, depth+1)
			if e != nil {
				return nil, e
			}
		}
		_, e = d.Token()
		return m, e
	case json.Delim('['):
		a := []any{}
		for d.More() {
			v, e := token(d, depth+1)
			if e != nil {
				return nil, e
			}
			a = append(a, v)
		}
		_, e = d.Token()
		return a, e
	}
	if n, ok := t.(float64); ok && math.Abs(n) > 9007199254740991 {
		return nil, invalid("Unsafe JSON number")
	}
	if s, ok := t.(string); ok && strings.ContainsRune(s, 0) {
		return nil, invalid("Invalid NUL")
	}
	return t, nil
}

func parse(b []byte) (any, error) {
	if !utf8.Valid(b) {
		return nil, invalid("Invalid UTF-8")
	}
	// encoding/json replaces lone surrogate escapes. Reject them before decoding.
	for i := 0; i < len(b); i++ {
		if b[i] != '\\' {
			continue
		}
		i++
		if i+5 > len(b) || b[i] != 'u' {
			continue
		}
		n, _ := strconv.ParseUint(string(b[i+1:i+5]), 16, 16)
		if n >= 0xd800 && n <= 0xdfff {
			if n >= 0xdc00 || i+11 > len(b) || string(b[i+5:i+7]) != "\\u" {
				return nil, invalid("Unpaired surrogate")
			}
			p, _ := strconv.ParseUint(string(b[i+7:i+11]), 16, 16)
			if p < 0xdc00 || p > 0xdfff {
				return nil, invalid("Unpaired surrogate")
			}
			i += 10
		}
	}
	d := json.NewDecoder(bytes.NewReader(b))
	v, e := token(d, 0)
	if e != nil {
		return nil, invalid("Invalid JSON, duplicate key, null or unsafe number")
	}
	if _, e = d.Token(); e != io.EOF {
		return nil, invalid("Trailing JSON")
	}
	return v, nil
}

func canonical(b *bytes.Buffer, v any) {
	switch x := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		slices.SortFunc(keys, func(a, c string) int { return slices.Compare(utf16.Encode([]rune(a)), utf16.Encode([]rune(c))) })
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			canonical(b, k)
			b.WriteByte(':')
			canonical(b, x[k])
		}
		b.WriteByte('}')
	case []any:
		b.WriteByte('[')
		for i, item := range x {
			if i > 0 {
				b.WriteByte(',')
			}
			canonical(b, item)
		}
		b.WriteByte(']')
	case string:
		b.WriteByte('"')
		for _, r := range x {
			if r < 32 || r == '"' || r == '\\' {
				q := raw(string(r))
				b.Write(q[1 : len(q)-1])
			} else {
				b.WriteRune(r)
			}
		}
		b.WriteByte('"')
	case float64:
		if x == 0 {
			b.WriteByte('0')
		} else {
			b.Write(raw(x))
		}
	default:
		b.Write(raw(x))
	}
}

func CanonicalJSON(data []byte) ([]byte, error) {
	v, e := parse(data)
	if e != nil {
		return nil, e
	}
	var b bytes.Buffer
	canonical(&b, v)
	return b.Bytes(), nil
}

//go:embed protocol/automation-v1.schema.json
var schemaJSON []byte

type object = map[string]any

var defs = func() object {
	var s object
	if e := json.Unmarshal(schemaJSON, &s); e != nil {
		panic(e)
	}
	return s["$defs"].(object)
}()

func matches(s object, v any) bool {
	if ref, ok := s["$ref"].(string); ok {
		return matches(defs[strings.TrimPrefix(ref, "#/$defs/")].(object), v)
	}
	if c, ok := s["const"]; ok && c != v {
		return false
	}
	if a, ok := s["enum"].([]any); ok && !slices.Contains(a, v) {
		return false
	}
	for _, k := range []string{"oneOf", "allOf"} {
		if a, ok := s[k].([]any); ok {
			n := 0
			for _, r := range a {
				if matches(r.(object), v) {
					n++
				}
			}
			if k == "oneOf" && n != 1 || k == "allOf" && n != len(a) {
				return false
			}
		}
	}
	within := func(n float64, min, max string) bool {
		return (s[min] == nil || n >= s[min].(float64)) && (s[max] == nil || n <= s[max].(float64))
	}
	t := s["type"]
	switch x := v.(type) {
	case object:
		if t != nil && t != "object" || !within(float64(len(x)), "minProperties", "maxProperties") {
			return false
		}
		req, _ := s["required"].([]any)
		for _, k := range req {
			if x[k.(string)] == nil {
				return false
			}
		}
		props, _ := s["properties"].(object)
		for k, y := range x {
			if p, ok := s["propertyNames"].(object); ok && !matches(p, k) {
				return false
			}
			p := props[k]
			if p == nil {
				p = s["additionalProperties"]
			}
			if p == false {
				return false
			}
			if r, ok := p.(object); ok && !matches(r, y) {
				return false
			}
		}
		return true
	case []any:
		if t != "array" || !within(float64(len(x)), "minItems", "maxItems") {
			return false
		}
		seen := map[string]bool{}
		for _, y := range x {
			if !matches(s["items"].(object), y) {
				return false
			}
			if s["uniqueItems"] == true {
				k := hash(y)
				if seen[k] {
					return false
				}
				seen[k] = true
			}
		}
		return true
	case string:
		if t != nil && t != "string" || !within(float64(utf8.RuneCountInString(x)), "minLength", "maxLength") {
			return false
		}
		if p, ok := s["pattern"].(string); ok {
			return regexp.MustCompile(p).MatchString(x)
		}
		return true
	case float64:
		return (t == nil || t == "number" || t == "integer" && math.Trunc(x) == x) && within(x, "minimum", "maximum")
	case bool:
		return t == nil || t == "boolean"
	}
	return false
}

func ValidateSchema(name string, data []byte) error {
	v, e := parse(data)
	if e != nil {
		return e
	}
	r, ok := defs[name].(object)
	if !ok || !matches(r, v) {
		return bad("Does not match automation-v1 " + name)
	}
	return nil
}

func shape(t reflect.Type, v any) error {
	if t.Kind() == reflect.Pointer {
		return shape(t.Elem(), v)
	}
	if t == reflect.TypeOf(json.RawMessage{}) {
		return nil
	}
	switch t {
	case reflect.TypeOf(Protocol{}):
		if !matches(defs["protocol"].(object), v) {
			return bad("Invalid Protocol IR")
		}
	case reflect.TypeOf(AgentProfile{}):
		if !matches(defs["profile"].(object), v) {
			return bad("Invalid Agent Profile")
		}
	case reflect.TypeOf(Override{}):
		if !matches(defs["settings"].(object), v) {
			return bad("Invalid override")
		}
	}
	switch t.Kind() {
	case reflect.Struct:
		if m, ok := v.(object); ok {
			fields := map[string]reflect.Type{}
			for i := 0; i < t.NumField(); i++ {
				f := t.Field(i)
				tag := strings.Split(f.Tag.Get("json"), ",")
				if tag[0] == "" || tag[0] == "-" {
					continue
				}
				fields[tag[0]] = f.Type
				if len(tag) == 1 && m[tag[0]] == nil {
					return invalid("Missing " + tag[0])
				}
			}
			for k, y := range m {
				if fields[k] == nil {
					return invalid("Unknown field " + k)
				}
				if e := shape(fields[k], y); e != nil {
					return e
				}
			}
		}
	case reflect.Slice:
		if a, ok := v.([]any); ok {
			for _, y := range a {
				if e := shape(t.Elem(), y); e != nil {
					return e
				}
			}
		}
	case reflect.Map:
		if m, ok := v.(object); ok {
			for _, y := range m {
				if e := shape(t.Elem(), y); e != nil {
					return e
				}
			}
		}
	}
	return nil
}

func Decode(data []byte, dst any) error {
	v, e := parse(data)
	if e != nil {
		return e
	}
	if e = shape(reflect.TypeOf(dst), v); e != nil {
		return e
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if e = d.Decode(dst); e != nil {
		return invalid(fmt.Sprintf("Invalid input: %v", e))
	}
	return nil
}
