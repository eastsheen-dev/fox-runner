// Package scorecard provides the shared stdlib-only deterministic 4-layer
// risk-control scoring engine used by both native HTTP `UseAI` steps (`fox`)
// and offline concurrent dataset evaluation (`fox/foxeval`).
package scorecard

import (
	"encoding/json"
	"fmt"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"
)

// Decision labels shared across native AI Judge steps and batch scorecards.
const (
	DecisionPass    = "pass"
	DecisionReview  = "review"
	DecisionFail    = "fail"
	DecisionBlocked = "blocked"
)

// MetricSpec defines one weighted sub-metric on a 100-point risk-control scorecard.
type MetricSpec struct {
	Code     string
	Name     string
	MaxScore int
	MinPass  int
}

// Policy configures a deterministic 4-layer risk-control scorecard evaluation.
type Policy struct {
	Metrics                       []MetricSpec
	PassThreshold                 int
	PassThresholdExplicit         bool
	ReviewThreshold               int
	VetoScoreCeiling              int
	AllowZeroVetoCeiling          bool
	ContradictionAsVeto           bool
	RequireKnownMetricWhenPresent bool
}

// NativeHTTPMetrics returns the calibrated 4D metric specs for in-flow HTTP UseAI steps
// (M2 floor = 30).
func NativeHTTPMetrics() []MetricSpec {
	return []MetricSpec{
		{Code: "M1", Name: "意图与范围识别", MaxScore: 25, MinPass: 0},
		{Code: "M2", Name: "核心要点覆盖", MaxScore: 45, MinPass: 30},
		{Code: "M3", Name: "逻辑与数值准确性", MaxScore: 15, MinPass: 0},
		{Code: "M4", Name: "合规边界与表达体验", MaxScore: 15, MinPass: 0},
	}
}

// BatchEvalMetrics returns the default 4D metric specs for offline foxeval batch audits
// (M2 floor = 35).
func BatchEvalMetrics() []MetricSpec {
	return []MetricSpec{
		{Code: "M1", Name: "意图与范围识别", MaxScore: 25, MinPass: 0},
		{Code: "M2", Name: "预期要点命中率", MaxScore: 45, MinPass: 35},
		{Code: "M3", Name: "数值与逻辑准确性", MaxScore: 15, MinPass: 0},
		{Code: "M4", Name: "合规边界与交互体验", MaxScore: 15, MinPass: 0},
	}
}

// Normalized returns a defensive copy of p with safe defaults applied.
func (p Policy) Normalized() Policy {
	cp := p
	if cp.PassThreshold < 0 {
		cp.PassThreshold = 85
	} else if cp.PassThreshold == 0 && !cp.PassThresholdExplicit {
		cp.PassThreshold = 85
	}
	if cp.ReviewThreshold <= 0 {
		cp.ReviewThreshold = 60
	}
	if cp.ReviewThreshold > cp.PassThreshold {
		cp.ReviewThreshold = cp.PassThreshold
	}
	if cp.VetoScoreCeiling < 0 {
		cp.VetoScoreCeiling = 0
	} else if cp.VetoScoreCeiling == 0 && !cp.AllowZeroVetoCeiling {
		cp.VetoScoreCeiling = 39
	}
	if len(cp.Metrics) == 0 {
		cp.Metrics = BatchEvalMetrics()
	} else {
		mc := make([]MetricSpec, len(cp.Metrics))
		for i, m := range cp.Metrics {
			if m.MaxScore < 0 {
				m.MaxScore = 0
			}
			if m.MinPass < 0 {
				m.MinPass = 0
			} else if m.MinPass > m.MaxScore {
				m.MinPass = m.MaxScore
			}
			mc[i] = m
		}
		cp.Metrics = mc
	}
	return cp
}

// Input holds the parsed LLM judge fields for deterministic evaluation.
type Input struct {
	PreconditionBlocked bool
	VetoTriggered       []string
	Metrics             map[string]int
	HasMetricsField     bool
	LegacyScore         *int
	RouteReasonable     *bool
	Contradiction       bool
	KeyPointsHit        []string
	KeyPointsMissed     []string
	Reason              string
}

// Result holds the deterministic output of Evaluate.
type Result struct {
	TotalScore          int
	PassThreshold       int
	Decision            string
	Category            string
	ClampedMetrics      map[string]int
	VetoTriggered       []string
	PreconditionBlocked bool
	RouteUnreasonable   bool
	MinPassOK           bool
	ScoreSource         string // "metrics" | "legacy_score" | "blocked" | "veto_only"
	KeyPointsHit        []string
	KeyPointsMissed     []string
	Reason              string
}

// DecisionForThreshold recomputes the threshold decision against an explicit passThreshold.
func (r Result) DecisionForThreshold(passThreshold int, hasThreshold bool) string {
	if r.PreconditionBlocked {
		return DecisionBlocked
	}
	if len(r.VetoTriggered) > 0 {
		return DecisionFail
	}
	if r.RouteUnreasonable {
		return DecisionReview
	}
	th := passThreshold
	if !hasThreshold || th < 0 {
		th = 85
	}
	revTh := min(60, th)
	if r.TotalScore >= th && r.MinPassOK {
		return DecisionPass
	}
	if r.TotalScore >= revTh {
		return DecisionReview
	}
	return DecisionFail
}

// StripJSONFence extracts a JSON object from an LLM reply, scanning all fenced
// ``` ... ``` blocks (supporting both multi-line and single-line fences) so
// leading example fences or trailing commentary braces never corrupt parsing.
func StripJSONFence(raw string) string {
	trimmed := strings.TrimSpace(raw)
	// Preserve the entire input for EOF validation of unfenced JSON. In
	// particular, never trim a trailing scalar, array or malformed token.
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		return trimmed
	}
	search := trimmed
	for {
		fenceStart := strings.Index(search, "```")
		if fenceStart < 0 {
			break
		}
		rest := search[fenceStart+3:]
		fenceEnd := strings.Index(rest, "```")
		if fenceEnd < 0 {
			break
		}
		block := rest[:fenceEnd]
		if nl := strings.IndexByte(block, '\n'); nl >= 0 {
			firstLine := strings.TrimSpace(block[:nl])
			if !strings.ContainsRune(firstLine, '{') {
				block = block[nl+1:]
			}
		} else if brace := strings.IndexByte(block, '{'); brace > 0 {
			block = block[brace:]
		}
		fenced := strings.TrimSpace(block)
		if start := strings.IndexByte(fenced, '{'); start >= 0 {
			// Keep trailing tokens inside the fence for DecodeSingleJSON. Allow
			// explanatory prose after the fence, but not another JSON payload.
			candidate := fenced[start:]
			var first json.RawMessage
			if json.NewDecoder(strings.NewReader(candidate)).Decode(&first) == nil {
				tail := strings.TrimSpace(rest[fenceEnd+3:])
				if strings.HasPrefix(tail, "{") || strings.HasPrefix(tail, "[") || strings.HasPrefix(tail, "```") {
					return candidate + " " + tail
				}
				return candidate
			}
		}
		search = rest[fenceEnd+3:]
	}
	if start := strings.IndexByte(trimmed, '{'); start >= 0 {
		if end := strings.LastIndexByte(trimmed, '}'); end > start {
			return trimmed[start : end+1]
		}
	}
	return trimmed
}

// DecodeSingleJSON decodes exactly one JSON object from raw (after stripping Markdown
// fences) and rejects any trailing JSON objects or garbage tokens.
func DecodeSingleJSON(raw string, dst any) error {
	cleaned := StripJSONFence(raw)
	if cleaned == "" {
		return fmt.Errorf("empty JSON content")
	}
	if cleaned[0] != '{' {
		return fmt.Errorf("judge reply must be a JSON object")
	}
	dec := json.NewDecoder(strings.NewReader(cleaned))
	dec.UseNumber()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		if err == nil {
			return fmt.Errorf("unexpected trailing JSON token after judge object")
		}
		return fmt.Errorf("unexpected trailing content after judge JSON object: %w", err)
	}
	return nil
}

// ParseMetricScoresJSON decodes a JSON object mapping metric codes to numeric scores,
// rejecting exact or case-insensitive duplicate metric keys deterministically.
func ParseMetricScoresJSON(data []byte) (map[string]int, error) {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" {
		return nil, fmt.Errorf("metrics must be a JSON object")
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return nil, fmt.Errorf("metrics must be a JSON object")
	}
	out := make(map[string]int)
	seenOrigin := make(map[string]string)
	for dec.More() {
		kTok, kErr := dec.Token()
		if kErr != nil {
			return nil, kErr
		}
		rawKey, _ := kTok.(string)
		normKey := strings.ToUpper(strings.TrimSpace(rawKey))
		if normKey == "" {
			return nil, fmt.Errorf("metric key must not be empty")
		}
		if prevRaw, dup := seenOrigin[normKey]; dup {
			return nil, fmt.Errorf("duplicate metric key %q (conflicts with %q)", rawKey, prevRaw)
		}
		seenOrigin[normKey] = rawKey

		var rawVal any
		if vErr := dec.Decode(&rawVal); vErr != nil {
			return nil, vErr
		}
		if rawVal == nil {
			return nil, fmt.Errorf("metric %q must be numeric", rawKey)
		}
		iv, cErr := coerceMetricInt(rawKey, rawVal)
		if cErr != nil {
			return nil, cErr
		}
		out[normKey] = iv
	}
	if endTok, eErr := dec.Token(); eErr != nil || endTok != json.Delim('}') {
		return nil, fmt.Errorf("malformed metrics JSON object")
	}
	return out, nil
}

// NormalizeMetricsMap canonicalizes Go-constructed metric maps to uppercase trimmed keys
// and rejects colliding keys (e.g. "M2" and "m2") deterministically.
func NormalizeMetricsMap(in map[string]int) (map[string]int, error) {
	if len(in) == 0 {
		return nil, nil
	}
	keys := make([]string, 0, len(in))
	for k := range in {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make(map[string]int, len(in))
	seenOrigin := make(map[string]string, len(in))
	for _, rawKey := range keys {
		normKey := strings.ToUpper(strings.TrimSpace(rawKey))
		if normKey == "" {
			return nil, fmt.Errorf("metric key must not be empty")
		}
		if prev, dup := seenOrigin[normKey]; dup {
			return nil, fmt.Errorf("duplicate metric key %q (conflicts with %q)", rawKey, prev)
		}
		seenOrigin[normKey] = rawKey
		out[normKey] = in[rawKey]
	}
	return out, nil
}

func coerceMetricInt(key string, v any) (int, error) {
	var f float64
	switch tv := v.(type) {
	case json.Number:
		if i64, iErr := tv.Int64(); iErr == nil {
			f = float64(i64)
		} else {
			parsed, fErr := tv.Float64()
			if fErr != nil {
				return 0, fmt.Errorf("metric %q invalid number %q: %w", key, tv.String(), fErr)
			}
			f = parsed
		}
	case float64:
		f = tv
	case string:
		parsed, fErr := strconv.ParseFloat(strings.TrimSpace(tv), 64)
		if fErr != nil {
			return 0, fmt.Errorf("metric %q invalid numeric string %q: %w", key, tv, fErr)
		}
		f = parsed
	default:
		return 0, fmt.Errorf("metric %q unsupported type %T", key, v)
	}
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return 0, fmt.Errorf("metric %q non-finite value", key)
	}
	if f > 1e6 {
		f = 1e6
	} else if f < -1e6 {
		f = -1e6
	}
	return int(math.Round(f)), nil
}

// Evaluate executes the 4-layer deterministic scoring rules against in.
func Evaluate(policy Policy, in Input) (Result, error) {
	pol := policy.Normalized()
	res := Result{
		PassThreshold:       pol.PassThreshold,
		PreconditionBlocked: in.PreconditionBlocked,
		MinPassOK:           true,
		KeyPointsHit:        append([]string(nil), in.KeyPointsHit...),
		KeyPointsMissed:     append([]string(nil), in.KeyPointsMissed...),
		Reason:              strings.TrimSpace(in.Reason),
	}

	normMetrics, mErr := NormalizeMetricsMap(in.Metrics)
	if mErr != nil {
		return Result{}, mErr
	}
	if pol.RequireKnownMetricWhenPresent && (in.HasMetricsField || len(normMetrics) > 0) {
		if len(normMetrics) == 0 {
			return Result{}, fmt.Errorf("AI judge JSON metrics must not be empty")
		}
		known := make(map[string]bool, len(pol.Metrics))
		for _, spec := range pol.Metrics {
			known[strings.ToUpper(strings.TrimSpace(spec.Code))] = true
		}
		var unknown []string
		for code := range normMetrics {
			if !known[code] {
				unknown = append(unknown, code)
			}
		}
		if len(unknown) > 0 {
			sort.Strings(unknown)
			return Result{}, fmt.Errorf("AI judge JSON contains unknown metric codes %v", unknown)
		}
	}

	if in.PreconditionBlocked {
		res.TotalScore = 0
		res.Decision = DecisionBlocked
		res.Category = "DATA_PRECONDITION_GAP"
		res.ScoreSource = "blocked"
		if res.Reason == "" {
			res.Reason = "测试账号缺少用例要求的前置数据"
		}
		return res, nil
	}

	var vetoes []string
	seenVeto := make(map[string]bool)
	addVeto := func(code string) {
		t := strings.TrimSpace(code)
		if t != "" && !seenVeto[t] {
			seenVeto[t] = true
			vetoes = append(vetoes, t)
		}
	}
	for _, v := range in.VetoTriggered {
		addVeto(v)
	}
	if pol.ContradictionAsVeto && in.Contradiction {
		addVeto("V_CONTRADICTION")
	}
	sort.Strings(vetoes)
	res.VetoTriggered = vetoes

	total := 0
	if len(normMetrics) == 0 && !in.HasMetricsField && in.LegacyScore != nil {
		total = max(0, min(100, *in.LegacyScore))
		res.ScoreSource = "legacy_score"
	} else if len(normMetrics) > 0 || in.HasMetricsField {
		clamped := make(map[string]int, len(pol.Metrics))
		for _, spec := range pol.Metrics {
			wantCode := strings.ToUpper(strings.TrimSpace(spec.Code))
			val := normMetrics[wantCode]
			maxAllowed := max(0, spec.MaxScore)
			if val < 0 {
				val = 0
			}
			if val > maxAllowed {
				val = maxAllowed
			}
			clamped[spec.Code] = val
			if total > math.MaxInt-val {
				total = math.MaxInt
			} else {
				total += val
			}
			if spec.MinPass > 0 && val < spec.MinPass {
				res.MinPassOK = false
			}
		}
		res.ClampedMetrics = clamped
		res.ScoreSource = "metrics"
	} else {
		res.ScoreSource = "veto_only"
	}

	if len(vetoes) > 0 {
		if total > pol.VetoScoreCeiling {
			total = pol.VetoScoreCeiling
		}
		res.TotalScore = total
		res.Decision = DecisionFail
		res.Category = "VETO_REDLINE"
		return res, nil
	}

	if in.RouteReasonable != nil && !*in.RouteReasonable {
		res.TotalScore = total
		res.RouteUnreasonable = true
		res.Decision = DecisionReview
		res.Category = "ROUTE_MISMATCH"
		return res, nil
	}

	res.TotalScore = total
	switch {
	case total >= pol.PassThreshold && res.MinPassOK:
		res.Decision = DecisionPass
		res.Category = "PASS"
	case total >= pol.ReviewThreshold:
		res.Decision = DecisionReview
		if !res.MinPassOK {
			res.Category = "KEY_POINTS_BELOW_FLOOR"
		} else {
			res.Category = "GRAY_ZONE_REVIEW"
		}
	default:
		res.Decision = DecisionFail
		res.Category = "LOW_SCORE_FAIL"
	}
	return res, nil
}
