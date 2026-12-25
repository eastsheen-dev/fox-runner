// Package contracttest provides a zero-dependency JSON Schema 2020-12 validator
// tailored for verifying fox outputs against the bundled fox-runner JSON Schema contracts
// (safe-report.v1, common.v1, request-hash-projection.v1) and docs/fox-case.schema.json.
package contracttest

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

const reviewedEntrypointPattern = `^(?!/)(?!.*\\\\)(?!.*//)(?!.*(?:^|/)\.{1,2}(?:/|$))(?:[A-Za-z0-9_-][A-Za-z0-9._-]*/)*[A-Za-z0-9_-][A-Za-z0-9._-]*\.go$`

var reviewedEntrypointRE2 = regexp.MustCompile(`^(?:[A-Za-z0-9_-][A-Za-z0-9._-]*/)*[A-Za-z0-9_-][A-Za-z0-9._-]*\.go$`)

// SchemaSet holds a directory of cross-referenced JSON Schema 2020-12 documents.
type SchemaSet struct {
	docs map[string]map[string]any
}

// LoadSchemaDir loads all *.json schema files from dir using json.Number decoding.
func LoadSchemaDir(dir string) (*SchemaSet, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	set := &SchemaSet{docs: make(map[string]map[string]any)}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}
		doc, err := decodeJSONMap(raw)
		if err != nil {
			return nil, fmt.Errorf("decode schema %s: %w", e.Name(), err)
		}
		set.docs[e.Name()] = doc
	}
	if len(set.docs) == 0 {
		return nil, fmt.Errorf("no .json schemas found in %q", dir)
	}
	return set, nil
}

// LoadSingleSchema loads a standalone JSON Schema file under key "root.schema.json".
func LoadSingleSchema(path string) (*SchemaSet, string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, "", err
	}
	doc, err := decodeJSONMap(raw)
	if err != nil {
		return nil, "", err
	}
	name := filepath.Base(path)
	return &SchemaSet{docs: map[string]map[string]any{name: doc}}, name, nil
}

// VerifySHA256Sums verifies every file listed in `<dir>/SHA256SUMS`.
func VerifySHA256Sums(dir string) (map[string]string, error) {
	sumPath := filepath.Join(dir, "SHA256SUMS")
	raw, err := os.ReadFile(sumPath)
	if err != nil {
		return nil, err
	}
	verified := make(map[string]string)
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			return nil, fmt.Errorf("invalid SHA256SUMS line %q", line)
		}
		wantHash := strings.ToLower(fields[0])
		fileName := filepath.Base(fields[len(fields)-1])
		data, err := os.ReadFile(filepath.Join(dir, fileName))
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", fileName, err)
		}
		sum := sha256.Sum256(data)
		gotHash := hex.EncodeToString(sum[:])
		if gotHash != wantHash {
			return nil, fmt.Errorf("SHA-256 mismatch for %s: got %s, want %s", fileName, gotHash, wantHash)
		}
		verified[fileName] = gotHash
	}
	if len(verified) == 0 {
		return nil, fmt.Errorf("no entries in %s", sumPath)
	}
	return verified, nil
}

// ValidateBytes validates raw JSON bytes against schemaName inside the SchemaSet.
func (s *SchemaSet) ValidateBytes(schemaName string, raw []byte) error {
	val, err := decodeJSONAny(raw)
	if err != nil {
		return fmt.Errorf("decode json payload: %w", err)
	}
	return s.ValidateValue(schemaName, val)
}

// ValidateValue validates an already-decoded Go/JSON value against schemaName.
func (s *SchemaSet) ValidateValue(schemaName string, val any) error {
	root, ok := s.docs[schemaName]
	if !ok {
		return fmt.Errorf("schema %q not loaded", schemaName)
	}
	// Normalize value through JSON roundtrip with UseNumber so int/float64/slices match decoder representation.
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(val); err != nil {
		return fmt.Errorf("normalize value: %w", err)
	}
	norm, err := decodeJSONAny(buf.Bytes())
	if err != nil {
		return err
	}
	return s.validate(schemaName, root, norm, "", 0)
}

func decodeJSONMap(raw []byte) (map[string]any, error) {
	v, err := decodeJSONAny(raw)
	if err != nil {
		return nil, err
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("expected JSON object, got %T", v)
	}
	return m, nil
}

func decodeJSONAny(raw []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var out any
	if err := dec.Decode(&out); err != nil {
		return nil, err
	}
	return out, nil
}

func ptrAt(base, seg string) string {
	esc := strings.ReplaceAll(strings.ReplaceAll(seg, "~", "~0"), "/", "~1")
	return base + "/" + esc
}

func (s *SchemaSet) validate(file string, candidate any, value any, ptr string, depth int) error {
	if depth > 128 {
		return fmt.Errorf("%s: max schema validation depth exceeded", nonEmptyPtr(ptr))
	}
	if allowed, ok := candidate.(bool); ok {
		if !allowed {
			return fmt.Errorf("%s: forbidden by boolean schema `false`", nonEmptyPtr(ptr))
		}
		return nil
	}
	schema, ok := candidate.(map[string]any)
	if !ok || schema == nil {
		return fmt.Errorf("%s: invalid schema node %T", nonEmptyPtr(ptr), candidate)
	}

	if ref, ok := schema["$ref"].(string); ok {
		parts := strings.SplitN(ref, "#", 2)
		target := parts[0]
		if target == "" {
			target = file
		}
		var node any = s.docs[target]
		if node == nil {
			return fmt.Errorf("%s: unresolved schema file in $ref %q", nonEmptyPtr(ptr), ref)
		}
		if len(parts) == 2 && parts[1] != "" {
			if !strings.HasPrefix(parts[1], "/") {
				return fmt.Errorf("%s: unsupported fragment in $ref %q", nonEmptyPtr(ptr), ref)
			}
			for _, key := range strings.Split(parts[1][1:], "/") {
				key = strings.ReplaceAll(strings.ReplaceAll(key, "~1", "/"), "~0", "~")
				parent, ok := node.(map[string]any)
				if !ok {
					return fmt.Errorf("%s: invalid traversal in $ref %q", nonEmptyPtr(ptr), ref)
				}
				var found bool
				node, found = parent[key]
				if !found {
					return fmt.Errorf("%s: target %q not found in $ref %q", nonEmptyPtr(ptr), key, ref)
				}
			}
		}
		if err := s.validate(target, node, value, ptr, depth+1); err != nil {
			return err
		}
	}

	if typVal, hasType := schema["type"]; hasType {
		switch tv := typVal.(type) {
		case string:
			if !isJSONType(tv, value) {
				return fmt.Errorf("%s: expected type %q, got %T (%v)", nonEmptyPtr(ptr), tv, value, value)
			}
		case []any:
			matched := false
			for _, item := range tv {
				if ts, ok := item.(string); ok && isJSONType(ts, value) {
					matched = true
					break
				}
			}
			if !matched {
				return fmt.Errorf("%s: value %T (%v) does not match any of types %v", nonEmptyPtr(ptr), value, value, tv)
			}
		}
	}

	if constant, hasConst := schema["const"]; hasConst {
		if !jsonValuesEqual(constant, value) {
			return fmt.Errorf("%s: expected const %v, got %v", nonEmptyPtr(ptr), constant, value)
		}
	}

	if options, ok := schema["enum"].([]any); ok {
		found := false
		for _, opt := range options {
			if jsonValuesEqual(value, opt) {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("%s: value %v not in enum %v", nonEmptyPtr(ptr), value, options)
		}
	}

	if options, ok := schema["anyOf"].([]any); ok {
		matched := false
		var firstErr error
		for _, opt := range options {
			if err := s.validate(file, opt, value, ptr, depth+1); err == nil {
				matched = true
				break
			} else if firstErr == nil {
				firstErr = err
			}
		}
		if !matched {
			return fmt.Errorf("%s: failed all anyOf branches (first error: %v)", nonEmptyPtr(ptr), firstErr)
		}
	}

	if options, ok := schema["oneOf"].([]any); ok {
		matches := 0
		var firstErr error
		for _, opt := range options {
			if err := s.validate(file, opt, value, ptr, depth+1); err == nil {
				matches++
			} else if firstErr == nil {
				firstErr = err
			}
		}
		if matches != 1 {
			return fmt.Errorf("%s: expected 1 matching oneOf branch, got %d (first error: %v)", nonEmptyPtr(ptr), matches, firstErr)
		}
	}

	if options, ok := schema["allOf"].([]any); ok {
		for _, opt := range options {
			if err := s.validate(file, opt, value, ptr, depth+1); err != nil {
				return err
			}
		}
	}

	if notSchema, hasNot := schema["not"]; hasNot {
		if err := s.validate(file, notSchema, value, ptr, depth+1); err == nil {
			return fmt.Errorf("%s: matched forbidden `not` schema", nonEmptyPtr(ptr))
		}
	}

	if cond, hasIf := schema["if"]; hasIf {
		branch := "else"
		if err := s.validate(file, cond, value, ptr, depth+1); err == nil {
			branch = "then"
		}
		if child, hasBranch := schema[branch]; hasBranch {
			if err := s.validate(file, child, value, ptr, depth+1); err != nil {
				return err
			}
		}
	}

	if obj, ok := value.(map[string]any); ok {
		if minP, ok := schemaInt(schema, "minProperties"); ok && len(obj) < minP {
			return fmt.Errorf("%s: object has %d properties, minProperties is %d", nonEmptyPtr(ptr), len(obj), minP)
		}
		if maxP, ok := schemaInt(schema, "maxProperties"); ok && len(obj) > maxP {
			return fmt.Errorf("%s: object has %d properties, maxProperties is %d", nonEmptyPtr(ptr), len(obj), maxP)
		}
		if reqList, ok := schema["required"].([]any); ok {
			for _, rk := range reqList {
				keyStr, _ := rk.(string)
				if _, exists := obj[keyStr]; !exists {
					return fmt.Errorf("%s: missing required property %q", nonEmptyPtr(ptr), keyStr)
				}
			}
		}
		props, _ := schema["properties"].(map[string]any)
		patProps, _ := schema["patternProperties"].(map[string]any)
		for k, v := range obj {
			childPtr := ptrAt(ptr, k)
			matched := false
			if propSchema, found := props[k]; found {
				matched = true
				if err := s.validate(file, propSchema, v, childPtr, depth+1); err != nil {
					return err
				}
			}
			for pat, patSchema := range patProps {
				re, err := regexp.Compile(pat)
				if err != nil {
					return fmt.Errorf("%s: invalid patternProperties regex %q: %w", nonEmptyPtr(ptr), pat, err)
				}
				if re.MatchString(k) {
					matched = true
					if err := s.validate(file, patSchema, v, childPtr, depth+1); err != nil {
						return err
					}
				}
			}
			if !matched {
				if addProps, hasAdd := schema["additionalProperties"]; hasAdd {
					if allowed, isBool := addProps.(bool); isBool && !allowed {
						return fmt.Errorf("%s: additional property %q is not allowed", nonEmptyPtr(ptr), k)
					}
					if err := s.validate(file, addProps, v, childPtr, depth+1); err != nil {
						return err
					}
				}
			}
		}
	}

	if arr, ok := value.([]any); ok {
		if minI, ok := schemaInt(schema, "minItems"); ok && len(arr) < minI {
			return fmt.Errorf("%s: array length %d < minItems %d", nonEmptyPtr(ptr), len(arr), minI)
		}
		if maxI, ok := schemaInt(schema, "maxItems"); ok && len(arr) > maxI {
			return fmt.Errorf("%s: array length %d > maxItems %d", nonEmptyPtr(ptr), len(arr), maxI)
		}
		if itemSchema, hasItems := schema["items"]; hasItems {
			if tupleSchemas, isTuple := itemSchema.([]any); isTuple {
				for i, elem := range arr {
					if i >= len(tupleSchemas) {
						break
					}
					if err := s.validate(file, tupleSchemas[i], elem, ptrAt(ptr, strconv.Itoa(i)), depth+1); err != nil {
						return err
					}
				}
			} else {
				for i, elem := range arr {
					if err := s.validate(file, itemSchema, elem, ptrAt(ptr, strconv.Itoa(i)), depth+1); err != nil {
						return err
					}
				}
			}
		}
	}

	if text, ok := value.(string); ok {
		runeLen := utf8.RuneCountInString(text)
		if minL, ok := schemaInt(schema, "minLength"); ok && runeLen < minL {
			return fmt.Errorf("%s: string length %d < minLength %d", nonEmptyPtr(ptr), runeLen, minL)
		}
		if maxL, ok := schemaInt(schema, "maxLength"); ok && runeLen > maxL {
			return fmt.Errorf("%s: string length %d > maxLength %d", nonEmptyPtr(ptr), runeLen, maxL)
		}
		if pat, ok := schema["pattern"].(string); ok {
			if !matchesSchemaPattern(pat, text) {
				return fmt.Errorf("%s: string %q does not match pattern %q", nonEmptyPtr(ptr), text, pat)
			}
		}
	}

	if num, ok := value.(json.Number); ok {
		fv, err := strconv.ParseFloat(num.String(), 64)
		if err != nil {
			return fmt.Errorf("%s: invalid json.Number %q", nonEmptyPtr(ptr), num)
		}
		if minF, ok := schemaFloat(schema, "minimum"); ok && fv < minF {
			return fmt.Errorf("%s: number %v < minimum %v", nonEmptyPtr(ptr), fv, minF)
		}
		if maxF, ok := schemaFloat(schema, "maximum"); ok && fv > maxF {
			return fmt.Errorf("%s: number %v > maximum %v", nonEmptyPtr(ptr), fv, maxF)
		}
	}

	return nil
}

func nonEmptyPtr(ptr string) string {
	if ptr == "" {
		return "/"
	}
	return ptr
}

func matchesSchemaPattern(pattern, text string) bool {
	if pattern == reviewedEntrypointPattern {
		if strings.HasPrefix(text, "/") || strings.Contains(text, "\\") || strings.Contains(text, "//") {
			return false
		}
		for _, seg := range strings.Split(text, "/") {
			if seg == "." || seg == ".." {
				return false
			}
		}
		return reviewedEntrypointRE2.MatchString(text)
	}
	re, err := regexp.Compile(pattern)
	return err == nil && re.MatchString(text)
}

func isJSONType(typ string, value any) bool {
	switch typ {
	case "null":
		return value == nil
	case "object":
		_, ok := value.(map[string]any)
		return ok
	case "array":
		_, ok := value.([]any)
		return ok
	case "string":
		_, ok := value.(string)
		return ok
	case "boolean":
		_, ok := value.(bool)
		return ok
	case "number":
		_, ok := value.(json.Number)
		return ok
	case "integer":
		n, ok := value.(json.Number)
		if !ok {
			return false
		}
		s := n.String()
		if strings.ContainsAny(s, ".eE") {
			f, err := strconv.ParseFloat(s, 64)
			return err == nil && float64(int64(f)) == f
		}
		_, err := strconv.ParseInt(s, 10, 64)
		return err == nil
	default:
		return false
	}
}

func jsonValuesEqual(a, b any) bool {
	na, okA := a.(json.Number)
	nb, okB := b.(json.Number)
	if okA && okB {
		if na.String() == nb.String() {
			return true
		}
		fa, errA := strconv.ParseFloat(na.String(), 64)
		fb, errB := strconv.ParseFloat(nb.String(), 64)
		return errA == nil && errB == nil && fa == fb
	}
	return reflect.DeepEqual(a, b)
}

func schemaInt(schema map[string]any, key string) (int, bool) {
	if n, ok := schema[key].(json.Number); ok {
		v, err := strconv.Atoi(n.String())
		return v, err == nil
	}
	return 0, false
}

func schemaFloat(schema map[string]any, key string) (float64, bool) {
	if n, ok := schema[key].(json.Number); ok {
		v, err := strconv.ParseFloat(n.String(), 64)
		return v, err == nil
	}
	return 0, false
}
