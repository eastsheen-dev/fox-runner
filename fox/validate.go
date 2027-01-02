package fox

import (
	"encoding/json"
	"fmt"
	"math/big"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type assertKind string

const (
	assertEqual          assertKind = "equal"
	assertNotEqual       assertKind = "not_equal"
	assertGreaterThan    assertKind = "greater_than"
	assertGreaterOrEqual assertKind = "greater_or_equal"
	assertLessThan       assertKind = "less_than"
	assertLessOrEqual    assertKind = "less_or_equal"
	assertTypeMatch      assertKind = "type_match"
	assertLenEqual       assertKind = "length_equal"
	assertLenGreater     assertKind = "length_greater_than"
	assertLenGreaterOrEq assertKind = "length_greater_or_equal"
	assertLenLess        assertKind = "length_less_than"
	assertLenLessOrEq    assertKind = "length_less_or_equal"
	assertContains       assertKind = "contains"
	assertNotContains    assertKind = "not_contains"
	assertStartsWith     assertKind = "startswith"
	assertEndsWith       assertKind = "endswith"
	assertRegexMatch     assertKind = "regex_match"
	assertExists         assertKind = "exists"
	assertNotExists      assertKind = "not_exists"
	assertEmpty          assertKind = "empty"
	assertNotEmpty       assertKind = "not_empty"
	assertAIScore        assertKind = "ai_score"
	assertSchemaDrift    assertKind = "schema_drift"
)

type validatorRule struct {
	kind        assertKind
	check       string
	expected    any
	description string
}

// CustomAssertFunc inspects an HTTPResponse and returns one or more structured
// AssertionRecords (each logged and included in JSON/HTML/JUnit/safe-report/v1).
type CustomAssertFunc func(resp *HTTPResponse) []AssertionRecord

// ValidateBuilder chains response assertions onto a RequestStep.
type ValidateBuilder struct {
	s *stepSpec
}

func (v *ValidateBuilder) Name() string    { return v.s.name }
func (v *ValidateBuilder) Type() StepType  { return StepTypeRequest }
func (v *ValidateBuilder) spec() *stepSpec { return v.s }

func firstMsg(msg []string) string {
	if len(msg) > 0 {
		return msg[0]
	}
	return ""
}

// AssertEqual asserts that check equals expected (numeric types are compared by
// exact numeric value; strings/booleans/objects/arrays are compared structurally).
func (v *ValidateBuilder) AssertEqual(check string, expected any, msg ...string) *ValidateBuilder {
	v.s.validators = append(v.s.validators, validatorRule{kind: assertEqual, check: check, expected: expected, description: firstMsg(msg)})
	return v
}

// AssertNotEqual asserts that check does not equal expected.
func (v *ValidateBuilder) AssertNotEqual(check string, expected any, msg ...string) *ValidateBuilder {
	v.s.validators = append(v.s.validators, validatorRule{kind: assertNotEqual, check: check, expected: expected, description: firstMsg(msg)})
	return v
}

// AssertGreaterThan asserts actual > expected (strict numeric mode: both values must be JSON numbers).
func (v *ValidateBuilder) AssertGreaterThan(check string, expected any, msg ...string) *ValidateBuilder {
	v.s.validators = append(v.s.validators, validatorRule{kind: assertGreaterThan, check: check, expected: expected, description: firstMsg(msg)})
	return v
}

// AssertGreaterOrEqual asserts actual >= expected (strict numeric mode: both values must be JSON numbers).
func (v *ValidateBuilder) AssertGreaterOrEqual(check string, expected any, msg ...string) *ValidateBuilder {
	v.s.validators = append(v.s.validators, validatorRule{kind: assertGreaterOrEqual, check: check, expected: expected, description: firstMsg(msg)})
	return v
}

// AssertLessThan asserts actual < expected (strict numeric mode: both values must be JSON numbers).
func (v *ValidateBuilder) AssertLessThan(check string, expected any, msg ...string) *ValidateBuilder {
	v.s.validators = append(v.s.validators, validatorRule{kind: assertLessThan, check: check, expected: expected, description: firstMsg(msg)})
	return v
}

// AssertLessOrEqual asserts actual <= expected (strict numeric mode: both values must be JSON numbers).
func (v *ValidateBuilder) AssertLessOrEqual(check string, expected any, msg ...string) *ValidateBuilder {
	v.s.validators = append(v.s.validators, validatorRule{kind: assertLessOrEqual, check: check, expected: expected, description: firstMsg(msg)})
	return v
}

// AssertResponseTimeLTE asserts the step's total HTTP round-trip latency is <= maxDuration.
func (v *ValidateBuilder) AssertResponseTimeLTE(maxDuration time.Duration, msg ...string) *ValidateBuilder {
	return v.AssertLessOrEqual("response_time_ms", maxDuration.Milliseconds(), msg...)
}

// AssertTypeMatch asserts the JSON/Go type of check.
// Accepted type names: "string", "number" ("int"/"float"), "boolean" ("bool"),
// "object" ("map"), "array" ("slice"), "null" ("nil").
func (v *ValidateBuilder) AssertTypeMatch(check string, expectedType string, msg ...string) *ValidateBuilder {
	v.s.validators = append(v.s.validators, validatorRule{kind: assertTypeMatch, check: check, expected: expectedType, description: firstMsg(msg)})
	return v
}

// AssertLengthEqual asserts len(actual) == expectedLen for string/array/object.
func (v *ValidateBuilder) AssertLengthEqual(check string, expectedLen int, msg ...string) *ValidateBuilder {
	v.s.validators = append(v.s.validators, validatorRule{kind: assertLenEqual, check: check, expected: expectedLen, description: firstMsg(msg)})
	return v
}

// AssertLengthGreaterThan asserts len(actual) > minLen for string/array/object.
func (v *ValidateBuilder) AssertLengthGreaterThan(check string, minLen int, msg ...string) *ValidateBuilder {
	v.s.validators = append(v.s.validators, validatorRule{kind: assertLenGreater, check: check, expected: minLen, description: firstMsg(msg)})
	return v
}

// AssertLengthGreaterOrEqual asserts len(actual) >= minLen for string/array/object.
func (v *ValidateBuilder) AssertLengthGreaterOrEqual(check string, minLen int, msg ...string) *ValidateBuilder {
	v.s.validators = append(v.s.validators, validatorRule{kind: assertLenGreaterOrEq, check: check, expected: minLen, description: firstMsg(msg)})
	return v
}

// AssertLengthLessThan asserts len(actual) < maxLen for string/array/object.
func (v *ValidateBuilder) AssertLengthLessThan(check string, maxLen int, msg ...string) *ValidateBuilder {
	v.s.validators = append(v.s.validators, validatorRule{kind: assertLenLess, check: check, expected: maxLen, description: firstMsg(msg)})
	return v
}

// AssertLengthLessOrEqual asserts len(actual) <= maxLen for string/array/object.
func (v *ValidateBuilder) AssertLengthLessOrEqual(check string, maxLen int, msg ...string) *ValidateBuilder {
	v.s.validators = append(v.s.validators, validatorRule{kind: assertLenLessOrEq, check: check, expected: maxLen, description: firstMsg(msg)})
	return v
}

// AssertContains asserts substring containment for strings, member equality for arrays, or key presence for objects.
func (v *ValidateBuilder) AssertContains(check string, expected any, msg ...string) *ValidateBuilder {
	v.s.validators = append(v.s.validators, validatorRule{kind: assertContains, check: check, expected: expected, description: firstMsg(msg)})
	return v
}

// AssertNotContains asserts that a string/array/object does not contain expected.
func (v *ValidateBuilder) AssertNotContains(check string, expected any, msg ...string) *ValidateBuilder {
	v.s.validators = append(v.s.validators, validatorRule{kind: assertNotContains, check: check, expected: expected, description: firstMsg(msg)})
	return v
}

// AssertStartsWith asserts that a string value begins with prefix.
func (v *ValidateBuilder) AssertStartsWith(check string, prefix string, msg ...string) *ValidateBuilder {
	v.s.validators = append(v.s.validators, validatorRule{kind: assertStartsWith, check: check, expected: prefix, description: firstMsg(msg)})
	return v
}

// AssertEndsWith asserts that a string value ends with suffix.
func (v *ValidateBuilder) AssertEndsWith(check string, suffix string, msg ...string) *ValidateBuilder {
	v.s.validators = append(v.s.validators, validatorRule{kind: assertEndsWith, check: check, expected: suffix, description: firstMsg(msg)})
	return v
}

// AssertRegexMatch asserts that a string value matches the given Go regular expression.
func (v *ValidateBuilder) AssertRegexMatch(check string, pattern string, msg ...string) *ValidateBuilder {
	v.s.validators = append(v.s.validators, validatorRule{kind: assertRegexMatch, check: check, expected: pattern, description: firstMsg(msg)})
	return v
}

// AssertExists asserts that check exists in the response.
func (v *ValidateBuilder) AssertExists(check string, msg ...string) *ValidateBuilder {
	v.s.validators = append(v.s.validators, validatorRule{kind: assertExists, check: check, description: firstMsg(msg)})
	return v
}

// AssertNotExists asserts that check does NOT exist in the response.
func (v *ValidateBuilder) AssertNotExists(check string, msg ...string) *ValidateBuilder {
	v.s.validators = append(v.s.validators, validatorRule{kind: assertNotExists, check: check, description: firstMsg(msg)})
	return v
}

// AssertEmpty asserts that check exists and has an empty value ("", null, [], or {}).
func (v *ValidateBuilder) AssertEmpty(check string, msg ...string) *ValidateBuilder {
	v.s.validators = append(v.s.validators, validatorRule{kind: assertEmpty, check: check, description: firstMsg(msg)})
	return v
}

// AssertNotEmpty asserts that check exists and has a non-empty value.
func (v *ValidateBuilder) AssertNotEmpty(check string, msg ...string) *ValidateBuilder {
	v.s.validators = append(v.s.validators, validatorRule{kind: assertNotEmpty, check: check, description: firstMsg(msg)})
	return v
}

// AssertAIScore asserts that the AI Judge HTTP response passes deterministic 4-layer
// evaluation: `!precondition_blocked`, zero triggered hard Veto rules, sub-metric
// minimum gates satisfied (e.g. M2 >= 30 when the native M1..M4 rubric is used), and total integer
// score >= minScore (accepts an int such as `85` or a variable expression such as `"$scoreThreshold"`).
func (v *ValidateBuilder) AssertAIScore(minScore any, msg ...string) *ValidateBuilder {
	desc := firstMsg(msg)
	if desc == "" {
		desc = "AI judge score passes threshold"
	}
	v.s.validators = append(v.s.validators, validatorRule{
		kind:        assertAIScore,
		check:       "ai_score",
		expected:    minScore,
		description: desc,
	})
	return v
}

// AssertSchemaDrift asserts that the JSON value selected by check ("$" / "body"
// for the whole response, or a JSONPath subtree such as "$.data") conforms to
// the structural baseline stored in baselineFile. Missing required fields,
// type changes, or container changes fail the assertion; added fields emit a
// non-blocking [schema-drift] warning on StepReport.Warnings. When
// Runner.WithUpdateSchemas(true) / --update-schemas is active, the baseline
// file is generated or merged from the observed response instead.
func (v *ValidateBuilder) AssertSchemaDrift(check string, baselineFile string, msg ...string) *ValidateBuilder {
	desc := firstMsg(msg)
	if desc == "" {
		desc = "response schema matches baseline"
	}
	v.s.validators = append(v.s.validators, validatorRule{
		kind:        assertSchemaDrift,
		check:       check,
		expected:    schemaDriftSpec{filePath: baselineFile},
		description: desc,
	})
	return v
}

// AssertSchemaDriftStrict behaves like AssertSchemaDrift except that unexpected
// new fields not present in baselineFile also fail the assertion.
func (v *ValidateBuilder) AssertSchemaDriftStrict(check string, baselineFile string, msg ...string) *ValidateBuilder {
	desc := firstMsg(msg)
	if desc == "" {
		desc = "response schema strictly matches baseline"
	}
	v.s.validators = append(v.s.validators, validatorRule{
		kind:        assertSchemaDrift,
		check:       check,
		expected:    schemaDriftSpec{filePath: baselineFile, strict: true},
		description: desc,
	})
	return v
}

// AssertSchemaDriftInline asserts that the JSON value selected by check conforms
// to an in-memory *ResponseSchema baseline without touching the filesystem.
// An invalid or cyclic inline baseline records a step ErrConfig before any HTTP request executes.
func (v *ValidateBuilder) AssertSchemaDriftInline(check string, baseline *ResponseSchema, strict bool, msg ...string) *ValidateBuilder {
	desc := firstMsg(msg)
	if desc == "" {
		desc = "response schema matches inline baseline"
	}
	spec := schemaDriftSpec{strict: strict}
	if baseline == nil {
		spec.initErr = fmt.Errorf("inline response schema is nil")
	} else if norm, err := baseline.CloneNormalized(); err != nil {
		spec.initErr = fmt.Errorf("invalid inline response schema: %w", err)
	} else {
		spec.inline = norm
	}
	if spec.initErr != nil && v.s.configErr == nil {
		v.s.configErr = spec.initErr
	}
	v.s.validators = append(v.s.validators, validatorRule{
		kind:        assertSchemaDrift,
		check:       check,
		expected:    spec,
		description: desc,
	})
	return v
}

// AssertCustom registers a custom Go assertion callback that evaluates complex
// cross-field or collection comparisons and returns structured AssertionRecords.
func (v *ValidateBuilder) AssertCustom(fn CustomAssertFunc) *ValidateBuilder {
	if fn != nil {
		v.s.customAsserts = append(v.s.customAsserts, fn)
	}
	return v
}

// TeardownHook registers a post-step hook.
func (v *ValidateBuilder) TeardownHook(fn HookFunc) *ValidateBuilder {
	if fn != nil {
		v.s.teardownHooks = append(v.s.teardownHooks, fn)
	}
	return v
}

// WithParameters drives this step across multiple parameter rows.
func (v *ValidateBuilder) WithParameters(params any) *ValidateBuilder {
	v.s.rawParameters = params
	v.s.hasParameters = true
	return v
}

// When attaches an `if` condition (`If Controller`) to this step.
func (v *ValidateBuilder) When(cond WhenCondition) *ValidateBuilder {
	v.s.when = cond
	return v
}

// OmitWhenSkipped silently omits this step from CaseReport.Steps and HTML/JSON reports
// when its `When(...)` condition evaluates to false.
func (v *ValidateBuilder) OmitWhenSkipped() *ValidateBuilder {
	v.s.omitOnSkip = true
	return v
}

// SinkTo attaches one or more FileSinks (`Flexible File Writer`) executed after this step.
func (v *ValidateBuilder) SinkTo(sinks ...FileSink) *ValidateBuilder {
	for _, sk := range sinks {
		if sk != nil {
			v.s.sinks = append(v.s.sinks, sk)
		}
	}
	return v
}

// ContinueOnError continues executing remaining parameter rows (and subsequent
// steps in the case) even if an assertion fails.
func (v *ValidateBuilder) ContinueOnError() *ValidateBuilder {
	v.s.continueOnError = true
	return v
}

// AlwaysRun keeps this step eligible after an earlier failure. Its When
// condition, environment gates and context cancellation still apply.
func (v *ValidateBuilder) AlwaysRun() *ValidateBuilder {
	v.s.alwaysRun = true
	return v
}

func evaluateAssertion(rule validatorRule, resp *HTTPResponse, scope *varScope) AssertionRecord {
	rec := AssertionRecord{
		Description: rule.description,
		Field:       rule.check,
		Kind:        string(rule.kind),
		Expected:    rule.expected,
	}
	expected := rule.expected
	if rule.kind != assertTypeMatch && rule.kind != assertExists && rule.kind != assertNotExists && rule.kind != assertEmpty && rule.kind != assertNotEmpty {
		if ev, err := scope.evalValue(rule.expected); err == nil {
			expected = ev
			rec.Expected = ev
		} else {
			rec.Passed = false
			rec.Message = fmt.Sprintf("resolve expected value: %v", err)
			return rec
		}
	}
	if rule.kind == assertAIScore {
		threshold, ok := parseAIScoreThreshold(expected)
		if !ok {
			rec.Passed = false
			rec.Message = fmt.Sprintf("ai_score expected threshold must be an integer in 0..100, got %v", expected)
			return rec
		}
		ev, err := resp.parsedAIJudge()
		if err != nil {
			rec.Passed = false
			rec.Message = err.Error()
			return rec
		}
		rec.Actual = ev.TotalScore
		decision := ev.decisionForThreshold(threshold, true)
		breakdown := ev.formatMetricsBreakdown()
		scoreLabel := fmt.Sprintf("%d", ev.TotalScore)
		if breakdown != "" {
			scoreLabel = fmt.Sprintf("%d (%s)", ev.TotalScore, breakdown)
		}
		switch {
		case ev.PreconditionBlocked:
			rec.Passed = false
			rec.Message = fmt.Sprintf("precondition blocked (0 pts): %s", ev.Reason)
		case len(ev.VetoTriggered) > 0:
			rec.Passed = false
			rec.Message = fmt.Sprintf("hard veto [%s] triggered (capped score=%s, threshold=%d): %s", strings.Join(ev.VetoTriggered, "|"), scoreLabel, threshold, ev.Reason)
		case ev.RouteUnreasonable:
			rec.Passed = false
			rec.Message = fmt.Sprintf("route mismatch flagged for human review (score=%s): %s", scoreLabel, ev.Reason)
		case ev.TotalScore < threshold:
			rec.Passed = false
			rec.Message = fmt.Sprintf("AI score %s < threshold %d (decision=%s): %s", scoreLabel, threshold, decision, ev.Reason)
		case !ev.MinPassOK:
			rec.Passed = false
			rec.Message = fmt.Sprintf("AI score %s >= %d but core key-points sub-metric M2=%d < 30 (decision=%s): %s", scoreLabel, threshold, ev.ClampedMetrics["M2"], decision, ev.Reason)
		default:
			rec.Passed = true
			rec.Message = fmt.Sprintf("AI score %s >= %d (decision=%s): %s", scoreLabel, threshold, decision, ev.Reason)
		}
		return rec
	}
	actual, found, err := selectResponseCheck(rule.check, resp)
	if err != nil {
		rec.Passed = false
		rec.Message = err.Error()
		return rec
	}
	rec.Actual = actual
	if rule.kind == assertExists {
		rec.Passed = found
		if !found {
			rec.Message = fmt.Sprintf("selector %q not found", rule.check)
		}
		return rec
	}
	if rule.kind == assertNotExists {
		rec.Passed = !found
		if found {
			rec.Message = fmt.Sprintf("expected selector %q not to exist, got %v", rule.check, actual)
		}
		return rec
	}
	if !found {
		rec.Passed = false
		rec.Message = fmt.Sprintf("selector %q not found", rule.check)
		return rec
	}
	switch rule.kind {
	case assertEmpty:
		rec.Passed = isEmptyValue(actual)
		if !rec.Passed {
			rec.Message = fmt.Sprintf("expected empty value, got %v", actual)
		}
	case assertNotEmpty:
		rec.Passed = !isEmptyValue(actual)
		if !rec.Passed {
			rec.Message = fmt.Sprintf("expected non-empty value, got %v", actual)
		}
	case assertEqual:
		rec.Passed = valuesEqual(actual, expected)
		if !rec.Passed {
			rec.Message = fmt.Sprintf("expected %s, got %s", formatTypedValue(expected), formatTypedValue(actual))
		}
	case assertNotEqual:
		rec.Passed = !valuesEqual(actual, expected)
		if !rec.Passed {
			rec.Message = fmt.Sprintf("expected value != %s, got %s", formatTypedValue(expected), formatTypedValue(actual))
		}
	case assertGreaterThan, assertGreaterOrEqual, assertLessThan, assertLessOrEqual:
		ra, okA := toBigRat(actual)
		if !okA {
			rec.Passed = false
			rec.Message = fmt.Sprintf("%s requires numeric actual value, got %s (%v)", rule.kind, valueTypeName(actual), actual)
			return rec
		}
		rb, okB := toBigRat(expected)
		if !okB {
			rec.Passed = false
			rec.Message = fmt.Sprintf("%s requires numeric expected value, got %s (%v)", rule.kind, valueTypeName(expected), expected)
			return rec
		}
		cmp := ra.Cmp(rb)
		switch rule.kind {
		case assertGreaterThan:
			rec.Passed = cmp > 0
		case assertGreaterOrEqual:
			rec.Passed = cmp >= 0
		case assertLessThan:
			rec.Passed = cmp < 0
		case assertLessOrEqual:
			rec.Passed = cmp <= 0
		}
		if !rec.Passed {
			rec.Message = fmt.Sprintf("numeric assertion %v %s %v failed", actual, rule.kind, expected)
		}
	case assertTypeMatch:
		want := normalizeTypeName(fmt.Sprint(expected))
		got := valueTypeName(actual)
		rec.Passed = want != "" && got == want
		if !rec.Passed {
			rec.Message = fmt.Sprintf("expected type %q, got %q", want, got)
		}
	case assertLenEqual, assertLenGreater, assertLenGreaterOrEq, assertLenLess, assertLenLessOrEq:
		n, ok := valueLength(actual)
		if !ok {
			rec.Passed = false
			rec.Message = fmt.Sprintf("value of type %q has no length", valueTypeName(actual))
			return rec
		}
		wantLen, ok := toInt(expected)
		if !ok {
			rec.Passed = false
			rec.Message = fmt.Errorf("expected length %v is not an integer", expected).Error()
			return rec
		}
		switch rule.kind {
		case assertLenEqual:
			rec.Passed = n == wantLen
		case assertLenGreater:
			rec.Passed = n > wantLen
		case assertLenGreaterOrEq:
			rec.Passed = n >= wantLen
		case assertLenLess:
			rec.Passed = n < wantLen
		case assertLenLessOrEq:
			rec.Passed = n <= wantLen
		}
		if !rec.Passed {
			rec.Message = fmt.Sprintf("length %d failed %s %d", n, rule.kind, wantLen)
		}
	case assertContains:
		matched, supported := valueContains(actual, expected)
		if !supported {
			rec.Passed = false
			rec.Message = fmt.Sprintf("contains is not supported between actual %s and expected %s", valueTypeName(actual), valueTypeName(expected))
			return rec
		}
		rec.Passed = matched
		if !rec.Passed {
			rec.Message = fmt.Sprintf("%v does not contain %v", actual, expected)
		}
	case assertNotContains:
		matched, supported := valueContains(actual, expected)
		if !supported {
			rec.Passed = false
			rec.Message = fmt.Sprintf("not_contains is not supported between actual %s and expected %s", valueTypeName(actual), valueTypeName(expected))
			return rec
		}
		rec.Passed = !matched
		if !rec.Passed {
			rec.Message = fmt.Sprintf("expected %v not to contain %v", actual, expected)
		}
	case assertStartsWith:
		str, ok := actual.(string)
		if !ok {
			rec.Passed = false
			rec.Message = fmt.Sprintf("startswith requires string actual value, got %q", valueTypeName(actual))
			return rec
		}
		prefix, ok := expected.(string)
		if !ok {
			rec.Passed = false
			rec.Message = fmt.Sprintf("startswith requires string prefix, got %q", valueTypeName(expected))
			return rec
		}
		rec.Passed = strings.HasPrefix(str, prefix)
		if !rec.Passed {
			rec.Message = fmt.Sprintf("%q does not start with %q", str, prefix)
		}
	case assertEndsWith:
		str, ok := actual.(string)
		if !ok {
			rec.Passed = false
			rec.Message = fmt.Sprintf("endswith requires string actual value, got %q", valueTypeName(actual))
			return rec
		}
		suffix, ok := expected.(string)
		if !ok {
			rec.Passed = false
			rec.Message = fmt.Sprintf("endswith requires string suffix, got %q", valueTypeName(expected))
			return rec
		}
		rec.Passed = strings.HasSuffix(str, suffix)
		if !rec.Passed {
			rec.Message = fmt.Sprintf("%q does not end with %q", str, suffix)
		}
	case assertRegexMatch:
		str, ok := actual.(string)
		if !ok {
			rec.Passed = false
			rec.Message = fmt.Sprintf("regex_match requires string, got %q", valueTypeName(actual))
			return rec
		}
		re, err := regexp.Compile(fmt.Sprint(expected))
		if err != nil {
			rec.Passed = false
			rec.Message = fmt.Sprintf("invalid regex %q: %v", expected, err)
			return rec
		}
		rec.Passed = re.MatchString(str)
		if !rec.Passed {
			rec.Message = fmt.Sprintf("%q does not match /%s/", str, expected)
		}
	}
	return rec
}

func formatTypedValue(v any) string {
	tName := valueTypeName(v)
	if tName == "" {
		tName = fmt.Sprintf("%T", v)
	}
	switch val := v.(type) {
	case nil:
		return "nil(null)"
	case string:
		return fmt.Sprintf("%q(%s)", val, tName)
	default:
		return fmt.Sprintf("%s(%s)", formatScalar(v), tName)
	}
}

func isEmptyValue(v any) bool {
	if v == nil {
		return true
	}
	if s, ok := v.(string); ok {
		return s == ""
	}
	n, ok := valueLength(v)
	return ok && n == 0
}

func normalizeTypeName(t string) string {
	switch strings.ToLower(strings.TrimSpace(t)) {
	case "string", "str":
		return "string"
	case "number", "int", "int64", "float", "float64":
		return "number"
	case "boolean", "bool":
		return "boolean"
	case "object", "map", "dict":
		return "object"
	case "array", "slice", "list":
		return "array"
	case "null", "nil":
		return "null"
	default:
		return ""
	}
}

func valueTypeName(v any) string {
	switch v.(type) {
	case nil:
		return "null"
	case string:
		return "string"
	case bool:
		return "boolean"
	case json.Number, int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64, float32, float64:
		return "number"
	case map[string]any:
		return "object"
	case []any:
		return "array"
	default:
		rv := reflect.ValueOf(v)
		switch rv.Kind() {
		case reflect.Map, reflect.Struct:
			return "object"
		case reflect.Slice, reflect.Array:
			return "array"
		default:
			return ""
		}
	}
}

func valueLength(v any) (int, bool) {
	switch val := v.(type) {
	case string:
		return len(val), true
	case []any:
		return len(val), true
	case map[string]any:
		return len(val), true
	default:
		rv := reflect.ValueOf(v)
		if rv.IsValid() && (rv.Kind() == reflect.Slice || rv.Kind() == reflect.Array || rv.Kind() == reflect.Map || rv.Kind() == reflect.String) {
			return rv.Len(), true
		}
		return 0, false
	}
}

func parseAIScoreThreshold(v any) (int, bool) {
	if th, ok := toInt(v); ok {
		return th, th >= 0 && th <= 100
	}
	switch n := v.(type) {
	case int8:
		th := int(n)
		return th, th >= 0 && th <= 100
	case int16:
		th := int(n)
		return th, th >= 0 && th <= 100
	case int32:
		th := int(n)
		return th, th >= 0 && th <= 100
	case uint:
		if n > 100 {
			return 0, false
		}
		return int(n), true
	case uint8:
		if n > 100 {
			return 0, false
		}
		return int(n), true
	case uint16:
		if n > 100 {
			return 0, false
		}
		return int(n), true
	case uint32:
		if n > 100 {
			return 0, false
		}
		return int(n), true
	case uint64:
		if n > 100 {
			return 0, false
		}
		return int(n), true
	case float32:
		th := int(n)
		return th, float32(th) == n && th >= 0 && th <= 100
	case string:
		s := strings.TrimSpace(n)
		if s == "" {
			return 0, false
		}
		i, err := strconv.Atoi(s)
		if err != nil {
			return 0, false
		}
		return i, i >= 0 && i <= 100
	default:
		return 0, false
	}
}

func toInt(v any) (int, bool) {
	switch n := v.(type) {
	case int:
		return n, true
	case int64:
		return int(n), true
	case float64:
		return int(n), float64(int(n)) == n
	case json.Number:
		i, err := n.Int64()
		return int(i), err == nil
	default:
		return 0, false
	}
}

func toBigRat(v any) (*big.Rat, bool) {
	switch n := v.(type) {
	case json.Number:
		r, ok := new(big.Rat).SetString(n.String())
		return r, ok
	case int:
		return big.NewRat(int64(n), 1), true
	case int8:
		return big.NewRat(int64(n), 1), true
	case int16:
		return big.NewRat(int64(n), 1), true
	case int32:
		return big.NewRat(int64(n), 1), true
	case int64:
		return big.NewRat(n, 1), true
	case uint:
		return new(big.Rat).SetInt(new(big.Int).SetUint64(uint64(n))), true
	case uint8:
		return big.NewRat(int64(n), 1), true
	case uint16:
		return big.NewRat(int64(n), 1), true
	case uint32:
		return big.NewRat(int64(n), 1), true
	case uint64:
		return new(big.Rat).SetInt(new(big.Int).SetUint64(n)), true
	case float32:
		r, ok := new(big.Rat).SetString(fmt.Sprintf("%g", n))
		return r, ok
	case float64:
		r, ok := new(big.Rat).SetString(fmt.Sprintf("%g", n))
		return r, ok
	default:
		return nil, false
	}
}

func valuesEqual(a, b any) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	if ra, okA := toBigRat(a); okA {
		if rb, okB := toBigRat(b); okB {
			return ra.Cmp(rb) == 0
		}
		return false
	}
	switch av := a.(type) {
	case string:
		bv, ok := b.(string)
		return ok && av == bv
	case bool:
		bv, ok := b.(bool)
		return ok && av == bv
	case []any:
		bv, ok := b.([]any)
		if !ok || len(av) != len(bv) {
			return false
		}
		for i := range av {
			if !valuesEqual(av[i], bv[i]) {
				return false
			}
		}
		return true
	case map[string]any:
		bv, ok := b.(map[string]any)
		if !ok || len(av) != len(bv) {
			return false
		}
		for k, v := range av {
			other, exists := bv[k]
			if !exists || !valuesEqual(v, other) {
				return false
			}
		}
		return true
	default:
		return reflect.DeepEqual(a, b)
	}
}

func valueContains(actual, expected any) (bool, bool) {
	switch av := actual.(type) {
	case string:
		want, ok := expected.(string)
		if !ok {
			return false, false
		}
		return strings.Contains(av, want), true
	case []any:
		for _, item := range av {
			if valuesEqual(item, expected) {
				return true, true
			}
		}
		return false, true
	case map[string]any:
		wantKey, ok := expected.(string)
		if !ok {
			return false, false
		}
		_, exists := av[wantKey]
		return exists, true
	default:
		return false, false
	}
}
