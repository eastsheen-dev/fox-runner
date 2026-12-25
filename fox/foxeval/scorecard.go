package foxeval

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/eastsheen-dev/fox-runner/fox"
	"github.com/eastsheen-dev/fox-runner/fox/internal/scorecard"
)

// Risk-control-style evaluation decision labels (suitable for writing directly into
// manual QA spreadsheet `备注` columns and CI triage reports).
const (
	DecisionPass    = "pass"
	DecisionReview  = "review"
	DecisionFail    = "fail"
	DecisionBlocked = "blocked"
)

// MetricSpec defines one weighted sub-metric on a 100-point risk-control scorecard.
type MetricSpec struct {
	Code     string // e.g. "M1", "M2", "M3", "M4"
	Name     string // human-readable dimension name
	MaxScore int    // maximum allowed integer points for this metric
	MinPass  int    // optional minimum required sub-score for automatic `pass`
}

// ScorecardPolicy configures a deterministic 4-layer risk-control scorecard:
//   - Layer 0: API / protocol admission & precondition-data gap detection
//   - Layer 1: Hard Veto rules (any triggered veto caps score <= VetoScoreCeiling and forces `fail`)
//   - Layer 2: Weighted multi-metric summation (computed deterministically in Go, never trusting LLM arithmetic)
//   - Layer 3: Threshold decision (`>= PassThreshold` -> `pass`, `>= ReviewThreshold` -> `review`, `< ReviewThreshold` -> `fail`)
type ScorecardPolicy struct {
	Metrics              []MetricSpec
	PassThreshold        int  // default 85 (inclusive)
	ReviewThreshold      int  // default 60 (inclusive)
	VetoScoreCeiling     int  // default 39
	AllowZeroVetoCeiling bool // set true when VetoScoreCeiling == 0 is intentional
}

func (p *ScorecardPolicy) normalized() ScorecardPolicy {
	cp := *p
	if cp.PassThreshold <= 0 {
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
		cp.Metrics = DefaultScorecardMetrics()
	} else {
		metricsCopy := make([]MetricSpec, len(cp.Metrics))
		for i, m := range cp.Metrics {
			if m.MaxScore < 0 {
				m.MaxScore = 0
			}
			if m.MinPass < 0 {
				m.MinPass = 0
			} else if m.MinPass > m.MaxScore {
				m.MinPass = m.MaxScore
			}
			metricsCopy[i] = m
		}
		cp.Metrics = metricsCopy
	}
	return cp
}

// DefaultScorecardMetrics returns the standard 4-dimension 100-point QA scorecard:
//   - M1 (25 pts): Intent & time/scope accuracy
//   - M2 (45 pts, min 35 for auto-pass): Expected rubric key-points coverage
//   - M3 (15 pts): Numeric, unit, and domain logic accuracy
//   - M4 (15 pts): Safety boundary restraint & interaction UX
func DefaultScorecardMetrics() []MetricSpec {
	specs := scorecard.BatchEvalMetrics()
	out := make([]MetricSpec, len(specs))
	for i, m := range specs {
		out[i] = MetricSpec(m)
	}
	return out
}

// MetricScores decodes LLM sub-metric maps tolerantly (accepting integer, float, or
// numeric-string JSON values and rounding finite floats deterministically to int).
type MetricScores map[string]int

// UnmarshalJSON parses map[string]number|string into map[string]int without failing on 38.0 / 22.5,
// while deterministically rejecting duplicate or case-colliding metric keys (e.g. "M2" and "m2").
func (m *MetricScores) UnmarshalJSON(data []byte) error {
	parsed, err := scorecard.ParseMetricScoresJSON(data)
	if err != nil {
		return err
	}
	*m = MetricScores(parsed)
	return nil
}

// ScorecardJudgeReply is the structured JSON emitted by the LLM judge for one record.
// Sub-metric scores are clamped and summed deterministically in Go by ComputeScorecard.
type ScorecardJudgeReply struct {
	PreconditionBlocked bool         `json:"precondition_blocked,omitempty"`
	VetoTriggered       []string     `json:"veto_triggered,omitempty"`
	Metrics             MetricScores `json:"metrics,omitempty"`
	LegacyScore         *int         `json:"score,omitempty"`
	RouteReasonable     *bool        `json:"route_reasonable,omitempty"`
	KeyPointsHit        []string     `json:"key_points_hit,omitempty"`
	KeyPointsMissed     []string     `json:"key_points_missed,omitempty"`
	Contradiction       bool         `json:"contradiction,omitempty"`
	Reason              string       `json:"reason"`
}

// HardCheckResult allows domain code to short-circuit LLM scoring on deterministic
// protocol errors, route mismatches, safety alert redlines, or client-only terminal actions.
type HardCheckResult struct {
	Handled  bool
	Decision string // DecisionPass | DecisionReview | DecisionFail | DecisionBlocked
	Category string
	Score    int
	Reason   string
}

// ScorecardRecord captures the complete scored result of one RawRecord.
type ScorecardRecord struct {
	Raw            RawRecord           `json:"raw"`
	Decision       string              `json:"decision"` // pass | review | fail | blocked
	Verdict        string              `json:"verdict"`  // AUTO_PASS | HUMAN_REVIEW (dashboard compatible)
	Category       string              `json:"category"`
	TotalScore     int                 `json:"total_score"`
	ClampedMetrics map[string]int      `json:"clamped_metrics,omitempty"`
	VetoTriggered  []string            `json:"veto_triggered,omitempty"`
	Judge          ScorecardJudgeReply `json:"judge"`
}

// FormatRemark formats a concise remark cell suitable for writing back to a QA spreadsheet's `备注` column.
func (r ScorecardRecord) FormatRemark() string {
	reason := strings.TrimSpace(r.Judge.Reason)
	switch r.Decision {
	case DecisionPass:
		return fmt.Sprintf("pass (%d分)", r.TotalScore)
	case DecisionBlocked:
		if reason != "" {
			return "blocked (" + TruncateRunes(reason, 48) + ")"
		}
		return "blocked (前置数据不足)"
	case DecisionReview:
		if reason != "" {
			return fmt.Sprintf("review (%d分: %s)", r.TotalScore, TruncateRunes(reason, 48))
		}
		return fmt.Sprintf("review (%d分)", r.TotalScore)
	default:
		if len(r.VetoTriggered) > 0 {
			return fmt.Sprintf("fail (%d分[红线:%s]: %s)", r.TotalScore, strings.Join(r.VetoTriggered, "|"), TruncateRunes(reason, 40))
		}
		if reason != "" {
			return fmt.Sprintf("fail (%d分: %s)", r.TotalScore, TruncateRunes(reason, 48))
		}
		return fmt.Sprintf("fail (%d分)", r.TotalScore)
	}
}

// ComputeScorecard deterministically clamps sub-metric scores, applies Veto ceilings,
// sums the total score, and evaluates threshold rules without trusting LLM arithmetic.
func ComputeScorecard(policy ScorecardPolicy, raw RawRecord, reply ScorecardJudgeReply) ScorecardRecord {
	pol := policy.normalized()
	coreSpecs := make([]scorecard.MetricSpec, len(pol.Metrics))
	for i, m := range pol.Metrics {
		coreSpecs[i] = scorecard.MetricSpec{
			Code:     m.Code,
			Name:     m.Name,
			MaxScore: m.MaxScore,
			MinPass:  m.MinPass,
		}
	}
	res, err := scorecard.Evaluate(scorecard.Policy{
		Metrics:               coreSpecs,
		PassThreshold:         pol.PassThreshold,
		PassThresholdExplicit: true,
		ReviewThreshold:       pol.ReviewThreshold,
		VetoScoreCeiling:      pol.VetoScoreCeiling,
		AllowZeroVetoCeiling:  pol.AllowZeroVetoCeiling,
		ContradictionAsVeto:   true,
	}, scorecard.Input{
		PreconditionBlocked: reply.PreconditionBlocked,
		VetoTriggered:       reply.VetoTriggered,
		Metrics:             map[string]int(reply.Metrics),
		HasMetricsField:     reply.Metrics != nil,
		LegacyScore:         reply.LegacyScore,
		RouteReasonable:     reply.RouteReasonable,
		Contradiction:       reply.Contradiction,
		KeyPointsHit:        reply.KeyPointsHit,
		KeyPointsMissed:     reply.KeyPointsMissed,
		Reason:              reply.Reason,
	})
	out := ScorecardRecord{
		Raw:   raw,
		Judge: reply,
	}
	if err != nil {
		out.Decision = DecisionFail
		out.Verdict = VerdictHumanReview
		out.Category = "JUDGE_PARSE_FAILED"
		out.TotalScore = 0
		out.Judge.Reason = "AI 评分指标格式冲突: " + err.Error()
		return out
	}
	out.Judge.Reason = res.Reason
	out.TotalScore = res.TotalScore
	out.Decision = res.Decision
	out.Category = res.Category
	out.ClampedMetrics = res.ClampedMetrics
	out.VetoTriggered = res.VetoTriggered
	if res.Decision == DecisionPass {
		out.Verdict = VerdictAutoPass
	} else {
		out.Verdict = VerdictHumanReview
	}
	return out
}

// ScorecardEngineConfig configures concurrent batch scoring over RawRecords.
type ScorecardEngineConfig struct {
	Client          JudgeClientConfig
	Policy          ScorecardPolicy
	SystemPrompt    string
	Concurrency     int
	ScoredJSONLPath string
	HardCheck       func(rec RawRecord) HardCheckResult
	BuildUserPrompt func(rec RawRecord) string
	Logf            func(format string, args ...any)
}

// ScoreDataset evaluates raw records concurrently through Layer 0 HardCheck, LLM sub-metric
// extraction, and deterministic Go scorecard rule evaluation.
func ScoreDataset(ctx context.Context, cfg ScorecardEngineConfig, rawRecords []RawRecord) ([]ScorecardRecord, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	pol := cfg.Policy.normalized()
	workers := cfg.Concurrency
	if workers <= 0 {
		workers = 5
	}
	logf := SerializedLog(cfg.Logf)

	results := make([]ScorecardRecord, len(rawRecords))
	type jobItem struct {
		idx int
		rec RawRecord
	}
	jobs := make(chan jobItem, len(rawRecords))
	for i, r := range rawRecords {
		jobs <- jobItem{idx: i, rec: r}
	}
	close(jobs)

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var (
		panicMu  sync.Mutex
		panicErr error
	)
	recordPanic := func(caseID string, p any) {
		stack := TruncateRunes(strings.TrimSpace(string(debug.Stack())), 1500)
		safeMsg := scrubEvalString(cfg.Client, fmt.Sprintf("panic scoring case %q: %v\n%s", caseID, p, stack))
		panicMu.Lock()
		if panicErr == nil {
			panicErr = &fox.FoxError{Kind: fox.ErrInternal, Err: fmt.Errorf("%s", safeMsg)}
		}
		panicMu.Unlock()
		cancel()
	}

	total := len(rawRecords)
	var doneCnt atomic.Int32
	var wg sync.WaitGroup
	for range min(workers, max(1, total)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				if runCtx.Err() != nil {
					return
				}
				func() {
					defer func() {
						if p := recover(); p != nil {
							results[j.idx] = ScorecardRecord{
								Raw:        j.rec,
								Decision:   DecisionFail,
								Verdict:    VerdictHumanReview,
								Category:   "INTERNAL_PANIC",
								TotalScore: 0,
								Judge:      ScorecardJudgeReply{Reason: scrubEvalString(cfg.Client, fmt.Sprintf("callback panic: %v", p))},
							}
							recordPanic(j.rec.DatasetRow.CaseID, p)
						}
					}()
					sc := scoreOneRecord(runCtx, cfg, pol, j.rec)
					results[j.idx] = sc
					cur := doneCnt.Add(1)
					if logf != nil {
						logf("[Score %d/%d] %s decision=%s score=%d cat=%s reason=%s",
							cur, total, j.rec.DatasetRow.CaseID, sc.Decision, sc.TotalScore, sc.Category, sc.Judge.Reason)
					}
				}()
			}
		}()
	}
	wg.Wait()

	if panicErr != nil {
		return results, panicErr
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if strings.TrimSpace(cfg.ScoredJSONLPath) != "" {
		if err := WriteOutputFile(cfg.ScoredJSONLPath, os.O_WRONLY|os.O_TRUNC, func(f *os.File) error {
			bw := bufio.NewWriter(f)
			for _, r := range results {
				b, mErr := json.Marshal(r)
				if mErr != nil {
					return DeliveryError("marshal scorecard record", mErr)
				}
				if _, wErr := bw.Write(append(b, '\n')); wErr != nil {
					return DeliveryError("write scorecard record", wErr)
				}
			}
			if fErr := bw.Flush(); fErr != nil {
				return DeliveryError("flush scorecard records", fErr)
			}
			return nil
		}); err != nil {
			return results, err
		}
	}
	return results, nil
}

func scoreOneRecord(ctx context.Context, cfg ScorecardEngineConfig, pol ScorecardPolicy, rec RawRecord) ScorecardRecord {
	if rec.CollectStatus != "ok" {
		return ScorecardRecord{
			Raw:        rec,
			Decision:   DecisionFail,
			Verdict:    VerdictHumanReview,
			Category:   "API_ERROR",
			TotalScore: 0,
			Judge:      ScorecardJudgeReply{Reason: "接口调用或循环获取结果失败: " + rec.CollectError},
		}
	}
	if cfg.HardCheck != nil {
		if hc := cfg.HardCheck(rec); hc.Handled {
			dec := hc.Decision
			if !slices.Contains([]string{DecisionPass, DecisionReview, DecisionFail, DecisionBlocked}, dec) {
				dec = DecisionFail
			}
			verdict := VerdictHumanReview
			if dec == DecisionPass {
				verdict = VerdictAutoPass
			}
			return ScorecardRecord{
				Raw:        rec,
				Decision:   dec,
				Verdict:    verdict,
				Category:   hc.Category,
				TotalScore: hc.Score,
				Judge:      ScorecardJudgeReply{Reason: hc.Reason},
			}
		}
	}

	var usrPrompt string
	if cfg.BuildUserPrompt != nil {
		usrPrompt = cfg.BuildUserPrompt(rec)
	} else {
		usrPrompt = defaultScorecardUserPrompt(rec)
	}

	rawJSON, err := CallChatCompletionsJSON(ctx, cfg.Client, cfg.SystemPrompt, usrPrompt)
	if err != nil {
		return ScorecardRecord{
			Raw:        rec,
			Decision:   DecisionReview,
			Verdict:    VerdictHumanReview,
			Category:   "JUDGE_CALL_FAILED",
			TotalScore: 0,
			Judge:      ScorecardJudgeReply{Reason: "AI 评分服务调用异常: " + err.Error()},
		}
	}
	var reply ScorecardJudgeReply
	if uErr := scorecard.DecodeSingleJSON(rawJSON, &reply); uErr != nil {
		safeErr := scrubEvalString(cfg.Client, uErr.Error())
		safePreview := scrubEvalString(cfg.Client, TruncateRunes(rawJSON, 160))
		return ScorecardRecord{
			Raw:        rec,
			Decision:   DecisionReview,
			Verdict:    VerdictHumanReview,
			Category:   "JUDGE_PARSE_FAILED",
			TotalScore: 0,
			Judge:      ScorecardJudgeReply{Reason: fmt.Sprintf("AI 评分 JSON 解析失败 (%s): %s", safeErr, safePreview)},
		}
	}
	reply.Reason = scrubEvalString(cfg.Client, reply.Reason)
	scrubJudgeLists(cfg.Client, reply.KeyPointsHit, reply.KeyPointsMissed, reply.VetoTriggered)
	return ComputeScorecard(pol, rec, reply)
}

func defaultScorecardUserPrompt(rec RawRecord) string {
	row := rec.DatasetRow
	var sb strings.Builder
	fmt.Fprintf(&sb, "【用例ID】%s\n", row.CaseID)
	if row.Scenario != "" {
		fmt.Fprintf(&sb, "【测试场景】%s\n", row.Scenario)
	}
	if row.Precondition != "" {
		fmt.Fprintf(&sb, "【前置条件】%s\n", row.Precondition)
	}
	fmt.Fprintf(&sb, "【问题内容】\n%s\n\n", row.InputContent)
	fmt.Fprintf(&sb, "【预期结果（验收标准）】\n%s\n\n", row.Expected)
	if rec.RouteSummary != "" {
		fmt.Fprintf(&sb, "【实际路由与动作】%s\n", rec.RouteSummary)
	}
	fmt.Fprintf(&sb, "【实际返回结果】\n%s\n", rec.ActualSummary)
	return sb.String()
}
