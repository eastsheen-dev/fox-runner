package fox

import (
	"errors"
	"fmt"
	"runtime/debug"
	"strings"

	"github.com/eastsheen-dev/fox-runner/fox/internal/catalogbridge"
)

// WhenCondition evaluates whether a step should execute (`if` controller, modeled after
// JMeter's `If Controller`). When matched == false, the step is recorded as `skipped`
// with reason and zero HTTP requests are sent.
type WhenCondition func(scope *varScope) (matched bool, reason string, err error)

func evaluateWhenConditionSafe(stepName string, cond WhenCondition, scope *varScope, red *Redactor) (matched bool, reason string, err error) {
	if cond == nil {
		return true, "", nil
	}
	if scope != nil {
		prevRed := scope.whenRed
		scope.whenRed = red
		defer func() { scope.whenRed = prevRed }()
	}
	defer func() {
		if p := recover(); p != nil {
			matched = false
			reason = ""
			err = newFoxErrf(ErrInternal, stepName, "step %q when condition panic: %v\n%s", stepName, p, truncateStackBytes(debug.Stack(), 2048))
		}
	}()
	m, r, cErr := cond(scope)
	if cErr != nil {
		return false, r, wrapFoxErr(KindOf(cErr), stepName, fmt.Errorf("step %q when condition: %w", stepName, cErr))
	}
	return m, r, nil
}

var errWhenDeferredPreflight = fmt.Errorf("when predicate deferred until runtime")

func exprHasSensitiveKeyHint(red *Redactor, raw any) bool {
	if red == nil {
		return false
	}
	rawStr, ok := raw.(string)
	if !ok || !strings.Contains(rawStr, "$") {
		return false
	}
	trimmed := strings.TrimSpace(rawStr)
	if (strings.HasPrefix(trimmed, "$.") || strings.HasPrefix(trimmed, "$[")) && !strings.HasPrefix(trimmed, "$$") {
		if leaf := assertionFieldKey(trimmed); leaf != "" && red.IsSensitiveKey(leaf) {
			return true
		}
	}
	for _, ref := range extractBareVarRefs(rawStr) {
		if red.IsSensitiveKey(ref) {
			return true
		}
	}
	for _, tok := range scanExprTokens(rawStr) {
		if tok.isLiteral {
			continue
		}
		inner := strings.TrimSpace(tok.inner)
		if arg, ok := parseFuncCall(inner, "ENV"); ok {
			if red.IsSensitiveKey(strings.Trim(strings.TrimSpace(arg), `"'`)) {
				return true
			}
			continue
		}
		if arg, ok := parseFuncCall(inner, "PLATFORM"); ok {
			if red.IsSensitiveKey(strings.Trim(strings.TrimSpace(arg), `"'`)) {
				return true
			}
			continue
		}
		if arg, ok := parseFuncCall(inner, "JSON"); ok {
			parts := splitFuncArgs(arg)
			if len(parts) > 0 {
				p := strings.Trim(strings.TrimSpace(parts[len(parts)-1]), `"'`)
				if red.IsSensitiveKey(assertionFieldKey(p)) {
					return true
				}
			}
			continue
		}
		if arg, ok := parseFuncCall(inner, "DATA"); ok {
			parts := splitFuncArgs(arg)
			if len(parts) > 0 {
				p := strings.Trim(strings.TrimSpace(parts[len(parts)-1]), `"'`)
				if red.IsSensitiveKey(assertionFieldKey(p)) {
					return true
				}
			}
			continue
		}
		if strings.HasPrefix(inner, "$.") || strings.HasPrefix(inner, "$[") {
			if red.IsSensitiveKey(assertionFieldKey(inner)) {
				return true
			}
			continue
		}
		if red.IsSensitiveKey(inner) {
			return true
		}
	}
	return false
}

func formatWhenReasonVal(scope *varScope, label string, rawTarget any, val any) string {
	s := formatScalar(val)
	if scope == nil || scope.whenRed == nil || scope.whenRed.IsOff() {
		return s
	}
	red := scope.whenRed
	keyName := strings.TrimPrefix(label, "$")
	if red.IsSensitiveKey(keyName) || exprHasSensitiveKeyHint(red, label) || exprHasSensitiveKeyHint(red, rawTarget) || red.isExactCredential(s) {
		return red.MaskValue(s)
	}
	return red.redactKeyValLabels(red.scrubURLsInText(s))
}

func resolveWhenOperand(scope *varScope, varOrExpr string) (val any, exists bool, label string, err error) {
	trimmed := strings.TrimSpace(varOrExpr)
	if trimmed == "" {
		return nil, false, "", newFoxErrf(ErrConfig, "", "When variable name must not be empty")
	}
	if scope == nil {
		return nil, false, trimmed, nil
	}
	if strings.HasPrefix(trimmed, "$") {
		varName := strings.TrimPrefix(trimmed, "$")
		if strings.HasPrefix(varName, "{") && strings.HasSuffix(varName, "}") {
			varName = strings.TrimSpace(varName[1 : len(varName)-1])
		}
		if authorIdentOnly(varName) {
			if scope.isPreflightVarIndeterminate(varName) {
				return nil, false, "$" + varName, errWhenDeferredPreflight
			}
			v, ok := scope.lookupVar(varName)
			return v, ok, "$" + varName, nil
		}
		v, evalErr := scope.evalValue(trimmed)
		if evalErr != nil {
			return nil, false, trimmed, evalErr
		}
		return v, true, trimmed, nil
	}
	if scope.isPreflightVarIndeterminate(trimmed) {
		return nil, false, "$" + trimmed, errWhenDeferredPreflight
	}
	v, ok := scope.lookupVar(trimmed)
	return v, ok, "$" + trimmed, nil
}

func resolveWhenTarget(scope *varScope, expected any) (any, error) {
	if scope == nil || expected == nil {
		return expected, nil
	}
	if s, ok := expected.(string); ok && strings.Contains(s, "$") {
		return scope.evalValue(s)
	}
	return expected, nil
}

func authorIdentOnly(s string) bool {
	if s == "" {
		return false
	}
	for i, r := range s {
		ok := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || r == '_' || (i > 0 && ((r >= '0' && r <= '9') || r == '.' || r == '-'))
		if !ok {
			return false
		}
	}
	return true
}

// VarEquals matches when varOrExpr (e.g. "actionType" or "$actionType") equals expected.
func VarEquals(varOrExpr string, expected any) WhenCondition {
	return func(scope *varScope) (bool, string, error) {
		actual, exists, label, err := resolveWhenOperand(scope, varOrExpr)
		if err != nil {
			return false, "", err
		}
		want, tErr := resolveWhenTarget(scope, expected)
		if tErr != nil {
			return false, "", tErr
		}
		wantFmt := formatWhenReasonVal(scope, label, expected, want)
		if !exists {
			if want == nil {
				return true, fmt.Sprintf("%s is unset (== nil)", label), nil
			}
			return false, fmt.Sprintf("when %s == %s: %s is unset", label, wantFmt, label), nil
		}
		if valuesEqual(actual, want) {
			return true, fmt.Sprintf("%s == %s", label, wantFmt), nil
		}
		return false, fmt.Sprintf("when %s == %s (actual=%s)", label, wantFmt, formatWhenReasonVal(scope, label, expected, actual)), nil
	}
}

// VarNotEquals matches when varOrExpr does not equal expected (or is unset while expected is non-nil).
func VarNotEquals(varOrExpr string, expected any) WhenCondition {
	return func(scope *varScope) (bool, string, error) {
		actual, exists, label, err := resolveWhenOperand(scope, varOrExpr)
		if err != nil {
			return false, "", err
		}
		want, tErr := resolveWhenTarget(scope, expected)
		if tErr != nil {
			return false, "", tErr
		}
		wantFmt := formatWhenReasonVal(scope, label, expected, want)
		if !exists {
			if want == nil {
				return false, fmt.Sprintf("when %s != nil: %s is unset", label, label), nil
			}
			return true, fmt.Sprintf("%s is unset (!= %s)", label, wantFmt), nil
		}
		if !valuesEqual(actual, want) {
			return true, fmt.Sprintf("%s != %s", label, wantFmt), nil
		}
		return false, fmt.Sprintf("when %s != %s (actual=%s)", label, wantFmt, formatWhenReasonVal(scope, label, expected, actual)), nil
	}
}

// VarIn matches when varOrExpr equals any value in candidates.
func VarIn(varOrExpr string, candidates ...any) WhenCondition {
	cands := append([]any(nil), candidates...)
	return func(scope *varScope) (bool, string, error) {
		actual, exists, label, err := resolveWhenOperand(scope, varOrExpr)
		if err != nil {
			return false, "", err
		}
		resolved := make([]any, len(cands))
		resolvedFmt := make([]string, len(cands))
		for i, c := range cands {
			v, tErr := resolveWhenTarget(scope, c)
			if tErr != nil {
				return false, "", tErr
			}
			resolved[i] = v
			resolvedFmt[i] = formatWhenReasonVal(scope, label, c, v)
		}
		candsLabel := "[" + strings.Join(resolvedFmt, " ") + "]"
		if !exists {
			return false, fmt.Sprintf("when %s in %s: %s is unset", label, candsLabel, label), nil
		}
		for _, c := range resolved {
			if valuesEqual(actual, c) {
				return true, fmt.Sprintf("%s in %s", label, candsLabel), nil
			}
		}
		return false, fmt.Sprintf("when %s in %s (actual=%s)", label, candsLabel, formatWhenReasonVal(scope, label, nil, actual)), nil
	}
}

// VarNotEmpty matches when varOrExpr exists and is non-empty.
func VarNotEmpty(varOrExpr string) WhenCondition {
	return func(scope *varScope) (bool, string, error) {
		actual, exists, label, err := resolveWhenOperand(scope, varOrExpr)
		if err != nil {
			return false, "", err
		}
		if !exists || isEmptyValue(actual) {
			return false, fmt.Sprintf("when %s not empty (actual empty)", label), nil
		}
		return true, fmt.Sprintf("%s not empty", label), nil
	}
}

// VarEmpty matches when varOrExpr is unset, nil, or empty.
func VarEmpty(varOrExpr string) WhenCondition {
	return func(scope *varScope) (bool, string, error) {
		actual, exists, label, err := resolveWhenOperand(scope, varOrExpr)
		if err != nil {
			return false, "", err
		}
		if !exists || isEmptyValue(actual) {
			return true, fmt.Sprintf("%s is empty", label), nil
		}
		return false, fmt.Sprintf("when %s empty (actual=%s)", label, formatWhenReasonVal(scope, label, nil, actual)), nil
	}
}

// And matches when all provided WhenConditions match (`&&`).
func And(conds ...WhenCondition) WhenCondition {
	list := append([]WhenCondition(nil), conds...)
	return func(scope *varScope) (bool, string, error) {
		if len(list) == 0 {
			return false, "", newFoxErrf(ErrConfig, "", "fox.And requires at least one condition")
		}
		var reasons []string
		sawDeferred := false
		for _, c := range list {
			if c == nil {
				return false, "", newFoxErrf(ErrConfig, "", "nil condition in fox.And")
			}
			ok, r, err := c(scope)
			if err != nil {
				if errors.Is(err, errWhenDeferredPreflight) {
					sawDeferred = true
					continue
				}
				return false, "", err
			}
			if !ok {
				return false, r, nil
			}
			if r != "" {
				reasons = append(reasons, r)
			}
		}
		if sawDeferred {
			return false, "", errWhenDeferredPreflight
		}
		return true, strings.Join(reasons, " && "), nil
	}
}

// Or matches when at least one provided WhenCondition matches (`||`).
func Or(conds ...WhenCondition) WhenCondition {
	list := append([]WhenCondition(nil), conds...)
	return func(scope *varScope) (bool, string, error) {
		if len(list) == 0 {
			return false, "", newFoxErrf(ErrConfig, "", "fox.Or requires at least one condition")
		}
		var failReasons []string
		sawDeferred := false
		for _, c := range list {
			if c == nil {
				return false, "", newFoxErrf(ErrConfig, "", "nil condition in fox.Or")
			}
			ok, r, err := c(scope)
			if err != nil {
				if errors.Is(err, errWhenDeferredPreflight) {
					sawDeferred = true
					continue
				}
				return false, "", err
			}
			if ok {
				return true, r, nil
			}
			if r != "" {
				failReasons = append(failReasons, r)
			}
		}
		if sawDeferred {
			return false, "", errWhenDeferredPreflight
		}
		return false, strings.Join(failReasons, " || "), nil
	}
}

// Not inverts cond (`!`).
func Not(cond WhenCondition) WhenCondition {
	return func(scope *varScope) (bool, string, error) {
		if cond == nil {
			return false, "", newFoxErrf(ErrConfig, "", "nil condition in fox.Not")
		}
		ok, r, err := cond(scope)
		if err != nil {
			return false, "", err
		}
		if !ok {
			return true, "not (" + r + ")", nil
		}
		return false, "when not (" + r + ")", nil
	}
}

// WhenFunc wraps a custom Go predicate reading resolved variables via DynamicContext.
func WhenFunc(fn func(ctx *DynamicContext) (bool, error)) WhenCondition {
	return func(scope *varScope) (bool, string, error) {
		if fn == nil {
			return false, "", newFoxErrf(ErrConfig, "", "nil WhenFunc")
		}
		if scope != nil && scope.inPreflight {
			return false, "", errWhenDeferredPreflight
		}
		ok, err := fn(&DynamicContext{scope: scope})
		if err != nil {
			return false, "", err
		}
		if !ok {
			return false, "when custom predicate returned false", nil
		}
		return true, "custom predicate matched", nil
	}
}

func buildDeclarativeWhenCondition(stepLabel string, ws *catalogbridge.WhenSpec) (WhenCondition, error) {
	if ws == nil {
		return nil, newFoxErrf(ErrConfig, stepLabel, "step %q: empty `when` block", stepLabel)
	}
	ops := 0
	if ws.Eq != nil {
		ops++
	}
	if ws.Ne != nil {
		ops++
	}
	if ws.In != nil {
		ops++
	}
	if strings.TrimSpace(ws.NotEmpty) != "" {
		ops++
	}
	if strings.TrimSpace(ws.Empty) != "" {
		ops++
	}
	if ws.And != nil {
		ops++
	}
	if ws.Or != nil {
		ops++
	}
	if ws.Not != nil {
		ops++
	}
	if ops != 1 {
		return nil, newFoxErrf(ErrConfig, stepLabel, "step %q `when` must specify exactly one operator (`eq`, `ne`, `in`, `not_empty`, `empty`, `and`, `or`, or `not`)", stepLabel)
	}

	switch {
	case ws.Eq != nil:
		if len(ws.Eq) != 2 {
			return nil, newFoxErrf(ErrConfig, stepLabel, "step %q `when.eq` requires [varOrExpr, expected]", stepLabel)
		}
		lhs, ok := ws.Eq[0].(string)
		if !ok || strings.TrimSpace(lhs) == "" {
			return nil, newFoxErrf(ErrConfig, stepLabel, "step %q `when.eq[0]` must be a variable name or $var string", stepLabel)
		}
		return VarEquals(lhs, ws.Eq[1]), nil

	case ws.Ne != nil:
		if len(ws.Ne) != 2 {
			return nil, newFoxErrf(ErrConfig, stepLabel, "step %q `when.ne` requires [varOrExpr, expected]", stepLabel)
		}
		lhs, ok := ws.Ne[0].(string)
		if !ok || strings.TrimSpace(lhs) == "" {
			return nil, newFoxErrf(ErrConfig, stepLabel, "step %q `when.ne[0]` must be a variable name or $var string", stepLabel)
		}
		return VarNotEquals(lhs, ws.Ne[1]), nil

	case ws.In != nil:
		if len(ws.In) < 2 {
			return nil, newFoxErrf(ErrConfig, stepLabel, "step %q `when.in` requires [varOrExpr, [candidates...]]", stepLabel)
		}
		lhs, ok := ws.In[0].(string)
		if !ok || strings.TrimSpace(lhs) == "" {
			return nil, newFoxErrf(ErrConfig, stepLabel, "step %q `when.in[0]` must be a variable name or $var string", stepLabel)
		}
		var cands []any
		if len(ws.In) == 2 {
			if slice, isSlice := ws.In[1].([]any); isSlice {
				cands = slice
			} else {
				cands = []any{ws.In[1]}
			}
		} else {
			cands = ws.In[1:]
		}
		if len(cands) == 0 {
			return nil, newFoxErrf(ErrConfig, stepLabel, "step %q `when.in` candidate list must not be empty", stepLabel)
		}
		return VarIn(lhs, cands...), nil

	case strings.TrimSpace(ws.NotEmpty) != "":
		return VarNotEmpty(ws.NotEmpty), nil

	case strings.TrimSpace(ws.Empty) != "":
		return VarEmpty(ws.Empty), nil

	case ws.And != nil:
		if len(ws.And) == 0 {
			return nil, newFoxErrf(ErrConfig, stepLabel, "step %q `when.and` must contain at least one condition", stepLabel)
		}
		subs := make([]WhenCondition, len(ws.And))
		for i := range ws.And {
			c, err := buildDeclarativeWhenCondition(stepLabel, &ws.And[i])
			if err != nil {
				return nil, err
			}
			subs[i] = c
		}
		return And(subs...), nil

	case ws.Or != nil:
		if len(ws.Or) == 0 {
			return nil, newFoxErrf(ErrConfig, stepLabel, "step %q `when.or` must contain at least one condition", stepLabel)
		}
		subs := make([]WhenCondition, len(ws.Or))
		for i := range ws.Or {
			c, err := buildDeclarativeWhenCondition(stepLabel, &ws.Or[i])
			if err != nil {
				return nil, err
			}
			subs[i] = c
		}
		return Or(subs...), nil

	case ws.Not != nil:
		c, err := buildDeclarativeWhenCondition(stepLabel, ws.Not)
		if err != nil {
			return nil, err
		}
		return Not(c), nil
	}
	return nil, newFoxErrf(ErrConfig, stepLabel, "step %q: invalid `when` condition", stepLabel)
}
