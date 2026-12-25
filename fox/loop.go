package fox

import (
	"context"
	"fmt"
	"math"
	"runtime/debug"
	"strconv"
	"strings"
	"time"
)

const (
	maxDurationMillis      = math.MaxInt64 / int64(time.Millisecond)
	defaultLoopInterval    = 1 * time.Second
	defaultMaxLoopInterval = 30 * time.Second
	maxAllowedLoopAttempts = 1000
)

// LoopCondition evaluates an HTTPResponse at the end of a loop iteration.
// Returning matched=true triggers BreakWhen (exit loop normally and proceed to
// Extract/Validate) or FailWhen (abort loop immediately with ErrAssertion).
// The returned detail string is included in diagnostic logs and timeout errors.
type LoopCondition func(resp *HTTPResponse) (matched bool, detail string, err error)

// LoopPolicy configures a deterministic `for`-loop over a standard HTTP RequestStep.
//
// Unlike Config.WithRetries (which retries transport/network failures), Loop repeats
// normal HTTP requests until BreakWhen matches (early break), FailWhen matches
// (immediate assertion failure), or MaxAttempts / TotalTimeout is exhausted (ErrTimeout).
type LoopPolicy struct {
	// MaxAttempts is the maximum number of HTTP requests issued by the loop (required, 1..1000).
	MaxAttempts int

	// TotalTimeout caps total wall-clock time across all loop iterations and waits (optional).
	TotalTimeout time.Duration

	// Interval is the fallback delay between iterations when IntervalPath is unset or absent.
	// Defaults to 1s when 0; set a negative value (e.g. -1) for zero delay between iterations.
	Interval time.Duration

	// IntervalPath is an optional JSONPath (e.g. "$.data.next_chk_interval_secs") reading
	// dynamic wait seconds from the previous iteration's JSON response.
	IntervalPath string

	// InitialDelay waits a fixed duration before iteration 1 when > 0.
	InitialDelay time.Duration

	// InitialDelayVar is an optional variable name or "$var" expression (e.g. "$submitWaitSecs")
	// resolved from the active scope as wait seconds before iteration 1 when > 0.
	InitialDelayVar string

	// MaxInterval clamps dynamic waits read from IntervalPath or InitialDelayVar (defaults to 30s).
	MaxInterval time.Duration

	// BreakWhen exits the loop normally when matched, passing that iteration's response
	// to Extract() and Validate() (required).
	BreakWhen LoopCondition

	// FailWhen aborts the loop immediately with ErrAssertion when matched (optional).
	FailWhen LoopCondition
}

// Loop attaches a `for`-loop execution policy to this HTTP RequestStep.
func (r *RequestStep) Loop(policy LoopPolicy) *RequestStep {
	if r.s.configErr != nil {
		return r
	}
	if err := validateLoopPolicy(r.s.name, &policy); err != nil {
		r.s.configErr = err
		return r
	}
	cp := policy
	r.s.loop = &cp
	return r
}

func validateLoopPolicy(stepName string, p *LoopPolicy) error {
	if p == nil {
		return newFoxErrf(ErrConfig, stepName, "step %q: nil LoopPolicy", stepName)
	}
	if p.MaxAttempts <= 0 || p.MaxAttempts > maxAllowedLoopAttempts {
		return newFoxErrf(ErrConfig, stepName, "step %q: LoopPolicy.MaxAttempts must be between 1 and %d (got %d)", stepName, maxAllowedLoopAttempts, p.MaxAttempts)
	}
	if p.TotalTimeout < 0 {
		return newFoxErrf(ErrConfig, stepName, "step %q: LoopPolicy.TotalTimeout must be >= 0 (got %s)", stepName, p.TotalTimeout)
	}
	if p.InitialDelay < 0 {
		return newFoxErrf(ErrConfig, stepName, "step %q: LoopPolicy.InitialDelay must be >= 0 (got %s)", stepName, p.InitialDelay)
	}
	if p.InitialDelay > 0 && strings.TrimSpace(p.InitialDelayVar) != "" {
		return newFoxErrf(ErrConfig, stepName, "step %q: LoopPolicy.InitialDelay and InitialDelayVar are mutually exclusive", stepName)
	}
	if p.MaxInterval < 0 {
		return newFoxErrf(ErrConfig, stepName, "step %q: LoopPolicy.MaxInterval must be >= 0 (got %s)", stepName, p.MaxInterval)
	}
	if p.BreakWhen == nil {
		return newFoxErrf(ErrConfig, stepName, "step %q: LoopPolicy.BreakWhen is required", stepName)
	}
	return nil
}

func (p *LoopPolicy) effectiveMaxInterval() time.Duration {
	if p != nil && p.MaxInterval > 0 {
		return p.MaxInterval
	}
	return defaultMaxLoopInterval
}

func (p *LoopPolicy) clampDynamicInterval(d time.Duration) time.Duration {
	if d <= 0 {
		return 0
	}
	capDur := p.effectiveMaxInterval()
	if capDur > 0 && d > capDur {
		return capDur
	}
	return d
}

func (p *LoopPolicy) resolveInitialWait(scope *varScope) time.Duration {
	if p == nil {
		return 0
	}
	if p.InitialDelay > 0 {
		return p.InitialDelay
	}
	ref := strings.TrimSpace(p.InitialDelayVar)
	if ref == "" || scope == nil {
		return 0
	}
	var raw any
	var ok bool
	if strings.HasPrefix(ref, "$") {
		val, err := scope.evalValue(ref)
		if err == nil {
			raw, ok = val, true
		}
	} else {
		raw, ok = scope.lookupVar(ref)
	}
	if !ok || raw == nil {
		return 0
	}
	secs, ok := parsePositiveSeconds(raw)
	if !ok {
		return 0
	}
	return p.clampDynamicInterval(secs)
}

func (p *LoopPolicy) resolveNextWait(resp *HTTPResponse) time.Duration {
	if p == nil {
		return 0
	}
	if path := strings.TrimSpace(p.IntervalPath); path != "" && resp != nil {
		if actual, exists, err := selectResponseCheck(path, resp); err == nil && exists && actual != nil {
			if secs, ok := parsePositiveSeconds(actual); ok {
				return p.clampDynamicInterval(secs)
			}
		}
	}
	if p.Interval < 0 {
		return 0
	}
	if p.Interval == 0 {
		return defaultLoopInterval
	}
	return p.Interval
}

func parsePositiveSeconds(v any) (time.Duration, bool) {
	var f float64
	switch val := v.(type) {
	case int:
		f = float64(val)
	case int64:
		f = float64(val)
	case int32:
		f = float64(val)
	case float64:
		f = val
	case float32:
		f = float64(val)
	default:
		s := strings.TrimSpace(fmt.Sprint(v))
		parsed, err := strconv.ParseFloat(s, 64)
		if err != nil {
			return 0, false
		}
		f = parsed
	}
	if math.IsNaN(f) || math.IsInf(f, 0) || f <= 0 {
		return 0, false
	}
	if f > 3600 {
		f = 3600
	}
	return time.Duration(f * float64(time.Second)), true
}

func invokeLoopConditionSafe(stepName, phase string, fn LoopCondition, resp *HTTPResponse) (matched bool, detail string, err error) {
	defer func() {
		if p := recover(); p != nil {
			matched = false
			detail = ""
			err = newFoxErrf(ErrInternal, stepName, "step %q loop %s condition panic: %v\n%s", stepName, phase, p, truncateStackBytes(debug.Stack(), 2048))
		}
	}()
	m, d, cErr := fn(resp)
	if cErr != nil {
		return false, d, wrapFoxErr(KindOf(cErr), stepName, fmt.Errorf("step %q loop %s condition: %w", stepName, phase, cErr))
	}
	return m, d, nil
}

func sleepWithLoopContext(loopCtx, parentCtx context.Context, d time.Duration, stepName string) error {
	if d <= 0 {
		return classifyLoopContextErr(loopCtx, parentCtx, stepName)
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return classifyLoopContextErr(loopCtx, parentCtx, stepName)
	case <-loopCtx.Done():
		return classifyLoopContextErr(loopCtx, parentCtx, stepName)
	}
}

func classifyLoopContextErr(loopCtx, parentCtx context.Context, stepName string) error {
	if parentCtx != nil && parentCtx.Err() != nil {
		return classifyContextErr(parentCtx)
	}
	if loopCtx != nil && loopCtx.Err() != nil {
		return newFoxErrf(ErrTimeout, stepName, "step %q loop total timeout exceeded: %w", stepName, loopCtx.Err())
	}
	return nil
}

func resolveLoopExpected(resp *HTTPResponse, raw any) (any, error) {
	if resp == nil || resp.scope == nil || raw == nil {
		return raw, nil
	}
	return resp.scope.evalValue(raw)
}

// JSONEquals returns a LoopCondition that matches when selector (e.g. "$.data.task_status_tag"
// or "status_code") equals expected using fox's numeric/scalar-aware comparison.
// If expected contains variable expressions (e.g. "$expectedTag"), they are resolved against
// the active step variable scope on each iteration.
func JSONEquals(selector string, expected any) LoopCondition {
	sel := strings.TrimSpace(selector)
	return func(resp *HTTPResponse) (bool, string, error) {
		want, evalErr := resolveLoopExpected(resp, expected)
		if evalErr != nil {
			return false, "", evalErr
		}
		actual, exists, err := selectResponseCheck(sel, resp)
		if err != nil {
			return false, fmt.Sprintf("%s error: %v", sel, err), nil
		}
		if !exists {
			return false, fmt.Sprintf("%s not found (want %v)", sel, want), nil
		}
		if valuesEqual(actual, want) {
			return true, fmt.Sprintf("%s=%v", sel, actual), nil
		}
		return false, fmt.Sprintf("%s=%v (want %v)", sel, actual, want), nil
	}
}

// JSONIn returns a LoopCondition that matches when selector equals any value in candidates.
// Variable expressions in candidates (e.g. "$doneCode") are resolved against the active step scope.
func JSONIn(selector string, candidates ...any) LoopCondition {
	sel := strings.TrimSpace(selector)
	cands := append([]any(nil), candidates...)
	return func(resp *HTTPResponse) (bool, string, error) {
		resolved := make([]any, len(cands))
		for i, c := range cands {
			v, evalErr := resolveLoopExpected(resp, c)
			if evalErr != nil {
				return false, "", evalErr
			}
			resolved[i] = v
		}
		actual, exists, err := selectResponseCheck(sel, resp)
		if err != nil {
			return false, fmt.Sprintf("%s error: %v", sel, err), nil
		}
		if !exists {
			return false, fmt.Sprintf("%s not found (want in %v)", sel, resolved), nil
		}
		for _, c := range resolved {
			if valuesEqual(actual, c) {
				return true, fmt.Sprintf("%s=%v", sel, actual), nil
			}
		}
		return false, fmt.Sprintf("%s=%v (want in %v)", sel, actual, resolved), nil
	}
}

// JSONNotEmpty returns a LoopCondition that matches when selector exists and is non-empty
// (non-empty string, slice/array with len > 0, object with len > 0, or non-nil scalar).
func JSONNotEmpty(selector string) LoopCondition {
	sel := strings.TrimSpace(selector)
	return func(resp *HTTPResponse) (bool, string, error) {
		actual, exists, err := selectResponseCheck(sel, resp)
		if err != nil {
			return false, fmt.Sprintf("%s error: %v", sel, err), nil
		}
		if !exists || isEmptyValue(actual) {
			return false, fmt.Sprintf("%s is empty", sel), nil
		}
		return true, fmt.Sprintf("%s non-empty", sel), nil
	}
}

// StatusCodeEquals returns a LoopCondition that matches when the HTTP status code equals code.
func StatusCodeEquals(code int) LoopCondition {
	return func(resp *HTTPResponse) (bool, string, error) {
		if resp == nil {
			return false, "nil response", nil
		}
		if resp.StatusCode == code {
			return true, fmt.Sprintf("status_code=%d", resp.StatusCode), nil
		}
		return false, fmt.Sprintf("status_code=%d (want %d)", resp.StatusCode, code), nil
	}
}

func buildDeclarativeLoopPolicy(stepLabel string, ls *declarativeLoopSpec) (LoopPolicy, error) {
	if ls == nil {
		return LoopPolicy{}, newFoxErrf(ErrConfig, stepLabel, "step %q: empty `loop` block", stepLabel)
	}
	if ls.MaxAttempts <= 0 || ls.MaxAttempts > maxAllowedLoopAttempts {
		return LoopPolicy{}, newFoxErrf(ErrConfig, stepLabel, "step %q loop.max_attempts must be between 1 and %d (got %d)", stepLabel, maxAllowedLoopAttempts, ls.MaxAttempts)
	}
	if ls.TotalTimeoutMs != nil && (*ls.TotalTimeoutMs <= 0 || *ls.TotalTimeoutMs > maxDurationMillis) {
		return LoopPolicy{}, newFoxErrf(ErrConfig, stepLabel, "step %q loop.total_timeout_ms must be > 0 and <= %d (got %d)", stepLabel, maxDurationMillis, *ls.TotalTimeoutMs)
	}
	if ls.IntervalMs != nil && (*ls.IntervalMs < 0 || *ls.IntervalMs > maxDurationMillis) {
		return LoopPolicy{}, newFoxErrf(ErrConfig, stepLabel, "step %q loop.interval_ms must be >= 0 and <= %d (got %d)", stepLabel, maxDurationMillis, *ls.IntervalMs)
	}
	if ls.InitialDelayMs != nil && (*ls.InitialDelayMs < 0 || *ls.InitialDelayMs > maxDurationMillis) {
		return LoopPolicy{}, newFoxErrf(ErrConfig, stepLabel, "step %q loop.initial_delay_ms must be >= 0 and <= %d (got %d)", stepLabel, maxDurationMillis, *ls.InitialDelayMs)
	}
	if ls.MaxIntervalMs != nil && (*ls.MaxIntervalMs <= 0 || *ls.MaxIntervalMs > maxDurationMillis) {
		return LoopPolicy{}, newFoxErrf(ErrConfig, stepLabel, "step %q loop.max_interval_ms must be > 0 and <= %d (got %d)", stepLabel, maxDurationMillis, *ls.MaxIntervalMs)
	}

	breakPath := strings.TrimSpace(ls.BreakPath)
	if breakPath == "" {
		return LoopPolicy{}, newFoxErrf(ErrConfig, stepLabel, "step %q loop.break_path is required", stepLabel)
	}
	breakModes := 0
	if ls.BreakEquals.Set {
		breakModes++
	}
	if ls.BreakIn != nil {
		breakModes++
	}
	if ls.BreakNotEmpty {
		breakModes++
	}
	if breakModes != 1 {
		return LoopPolicy{}, newFoxErrf(ErrConfig, stepLabel, "step %q loop must specify exactly one of `break_equals`, `break_in`, or `break_not_empty`", stepLabel)
	}

	if ls.BreakIn != nil && len(ls.BreakIn) == 0 {
		return LoopPolicy{}, newFoxErrf(ErrConfig, stepLabel, "step %q loop.break_in must not be empty", stepLabel)
	}
	var breakCond LoopCondition
	switch {
	case ls.BreakEquals.Set:
		breakCond = JSONEquals(breakPath, ls.BreakEquals.Value)
	case len(ls.BreakIn) > 0:
		breakCond = JSONIn(breakPath, ls.BreakIn...)
	case ls.BreakNotEmpty:
		breakCond = JSONNotEmpty(breakPath)
	}

	failModes := 0
	if ls.FailEquals.Set {
		failModes++
	}
	if ls.FailIn != nil {
		failModes++
	}
	if failModes > 1 {
		return LoopPolicy{}, newFoxErrf(ErrConfig, stepLabel, "step %q loop cannot specify both `fail_equals` and `fail_in`", stepLabel)
	}
	if ls.FailIn != nil && len(ls.FailIn) == 0 {
		return LoopPolicy{}, newFoxErrf(ErrConfig, stepLabel, "step %q loop.fail_in must not be empty", stepLabel)
	}
	var failCond LoopCondition
	failPath := strings.TrimSpace(ls.FailPath)
	if failPath == "" {
		failPath = breakPath
	}
	if ls.FailEquals.Set {
		failCond = JSONEquals(failPath, ls.FailEquals.Value)
	} else if len(ls.FailIn) > 0 {
		failCond = JSONIn(failPath, ls.FailIn...)
	}

	lp := LoopPolicy{
		MaxAttempts:     ls.MaxAttempts,
		IntervalPath:    strings.TrimSpace(ls.IntervalPath),
		InitialDelayVar: strings.TrimSpace(ls.InitialDelayVar),
		BreakWhen:       breakCond,
		FailWhen:        failCond,
	}
	if ls.TotalTimeoutMs != nil {
		lp.TotalTimeout = time.Duration(*ls.TotalTimeoutMs) * time.Millisecond
	}
	if ls.IntervalMs != nil {
		if *ls.IntervalMs == 0 {
			lp.Interval = -1 // explicit 0ms means zero wait
		} else {
			lp.Interval = time.Duration(*ls.IntervalMs) * time.Millisecond
		}
	}
	if ls.InitialDelayMs != nil {
		lp.InitialDelay = time.Duration(*ls.InitialDelayMs) * time.Millisecond
	}
	if ls.MaxIntervalMs != nil {
		lp.MaxInterval = time.Duration(*ls.MaxIntervalMs) * time.Millisecond
	}
	return lp, validateLoopPolicy(stepLabel, &lp)
}
