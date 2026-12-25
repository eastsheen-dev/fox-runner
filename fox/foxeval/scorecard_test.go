package foxeval

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/eastsheen-dev/fox-runner/fox"
	"github.com/eastsheen-dev/fox-runner/fox/internal/scorecard"
)

func TestLoadDatasetAndWriteUpdatedCSV(t *testing.T) {
	dir := t.TempDir()
	srcCSV := filepath.Join(dir, "intent_data.csv")
	// Simulate manual QA spreadsheet with UTF-8 BOM, 7 columns, and trailing blank Excel commas.
	csvContent := "\xEF\xBB\xBFID,场景,前置条件,问题内容,预期结果,备注,实际结果,,\r\n" +
		"TC-001,当日概览,账号有当日数据,今天订单履约怎么样,给出SLA与均值,,,\r\n" +
		"TC-002,账户安全,无,收到陌生境外消费短信疑似盗刷,立即建议冻结并联系客服,,,\r\n" +
		"TC-003,客服跳转,无,帮我转人工客服,跳转客服按钮,旧备注,旧结果,,\r\n" +
		",,,,,,,\r\n"
	if err := os.WriteFile(srcCSV, []byte(csvContent), 0o600); err != nil {
		t.Fatalf("write srcCSV: %v", err)
	}

	rows, err := LoadDataset(srcCSV)
	if err != nil {
		t.Fatalf("LoadDataset: %v", err)
	}
	if len(rows) != 3 {
		t.Fatalf("expected 3 non-empty rows, got %d", len(rows))
	}
	if rows[0].CaseID != "TC-001" || rows[0].Scenario != "当日概览" || rows[0].InputContent != "今天订单履约怎么样" {
		t.Fatalf("unexpected row[0]: %+v", rows[0])
	}

	// FilterRows with comma-separated IDs and Limit
	filtered := FilterRows(rows, FilterOptions{IDs: []string{"tc-001, TC-002"}, Limit: 1})
	if len(filtered) != 1 || filtered[0].CaseID != "TC-001" {
		t.Fatalf("unexpected FilterRows result: %+v", filtered)
	}

	// 1. Write separate output CSV with extra diagnostic columns & formula injection check
	outCSV := filepath.Join(dir, "result.csv")
	updates := []CSVRowUpdate{
		{
			CaseID:      "TC-001",
			Actual:      "[daily/OPEN_CHAT] 今日SLA 98%",
			Remark:      "pass (92分)",
			ExtraFields: []string{"92", "daily"},
		},
		{
			CaseID:      "TC-002",
			Actual:      "=CMD|' /C calc'!A0",
			Remark:      "fail (39分[红线:V2_EMERGENCY_DELAY]: 延误急症)",
			ExtraFields: []string{"39", "free"},
		},
	}
	if err := WriteUpdatedCSV(srcCSV, outCSV, rows, updates, []string{"总分", "路由"}); err != nil {
		t.Fatalf("WriteUpdatedCSV separate: %v", err)
	}

	rawOut, err := os.ReadFile(outCSV)
	if err != nil {
		t.Fatalf("read outCSV: %v", err)
	}
	if !strings.HasPrefix(string(rawOut), "\xEF\xBB\xBF") {
		t.Fatalf("expected UTF-8 BOM prefix on output CSV")
	}
	parsed, err := csv.NewReader(strings.NewReader(strings.TrimPrefix(string(rawOut), "\xEF\xBB\xBF"))).ReadAll()
	if err != nil {
		t.Fatalf("parse outCSV: %v", err)
	}
	if len(parsed[0]) != 9 {
		t.Fatalf("expected trailing empty headers trimmed + 2 extra headers = 9 cols, got %d: %v", len(parsed[0]), parsed[0])
	}
	if parsed[1][5] != "pass (92分)" || parsed[1][6] != "[daily/OPEN_CHAT] 今日SLA 98%" || parsed[1][7] != "92" {
		t.Fatalf("unexpected updated row 1: %v", parsed[1])
	}
	if !strings.HasPrefix(parsed[2][6], "'=CMD") {
		t.Fatalf("expected formula-injection neutralization on row 2 actual cell, got %q", parsed[2][6])
	}
	// Unexecuted TC-003 must retain original remark & actual
	if parsed[3][5] != "旧备注" || parsed[3][6] != "旧结果" {
		t.Fatalf("expected unexecuted TC-003 untouched, got %v", parsed[3])
	}

	// 2. Write in-place (--write-back) without extra headers
	if err := WriteUpdatedCSV(srcCSV, srcCSV, rows, updates[:1], nil); err != nil {
		t.Fatalf("WriteUpdatedCSV in-place: %v", err)
	}
	inPlaceRaw, err := os.ReadFile(srcCSV)
	if err != nil {
		t.Fatalf("read in-place CSV: %v", err)
	}
	inPlaceRecs, err := csv.NewReader(strings.NewReader(strings.TrimPrefix(string(inPlaceRaw), "\xEF\xBB\xBF"))).ReadAll()
	if err != nil {
		t.Fatalf("parse in-place CSV: %v", err)
	}
	if len(inPlaceRecs[0]) != 7 {
		t.Fatalf("expected clean 7-column header on in-place write-back, got %v", inPlaceRecs[0])
	}
	if inPlaceRecs[1][5] != "pass (92分)" || inPlaceRecs[3][5] != "旧备注" {
		t.Fatalf("unexpected in-place records: row1=%v row3=%v", inPlaceRecs[1], inPlaceRecs[3])
	}
}

func TestLoadDatasetJSONL(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "cases.jsonl")
	lines := `{"case_id":"J-1","scenario":"free","input_content":"特价商品支持退换吗","expected_output":"支持七天无理由","tag":"retail"}` + "\n"
	if err := os.WriteFile(p, []byte(lines), 0o600); err != nil {
		t.Fatal(err)
	}
	rows, err := LoadDataset(p)
	if err != nil {
		t.Fatalf("LoadDataset JSONL: %v", err)
	}
	if len(rows) != 1 || rows[0].CaseID != "J-1" || rows[0].Meta["tag"] != "retail" {
		t.Fatalf("unexpected JSONL rows: %+v", rows)
	}
}

func TestCollectDatasetResumeIsolationAndScrubbing(t *testing.T) {
	dir := t.TempDir()
	// Create minimal envs.json so fox.ValidateEnvGate recognizes sit & sit2
	if err := os.MkdirAll(filepath.Join(dir, "testcase"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "testcase", "envs.json"), []byte(`{"supported":["sit","sit2"]}`), 0o600); err != nil {
		t.Fatal(err)
	}

	dataset := []DatasetRow{
		{CaseID: "TC-01", InputContent: "今天订单履约怎么样"},
		{CaseID: "TC-02", InputContent: "昨天夜间有超时订单吗"},
		{CaseID: "TC-03", InputContent: "触发报错用例"},
	}
	rawPath := filepath.Join(dir, "reports", "raw_results.jsonl")
	var calls atomic.Int32

	cfg := CollectorConfig{
		Env:          "sit",
		WorkDir:      dir,
		Concurrency:  2,
		RawJSONLPath: rawPath,
		InitSession: func(ctx context.Context, env string) (SessionInfo, error) {
			return SessionInfo{
				ID:            "acct_hash_1",
				Label:         "138****9999",
				ScrubLiterals: []string{"13812349999", "secret_tok_abc"},
			}, nil
		},
		CollectOne: func(ctx context.Context, sess SessionInfo, row DatasetRow) (ItemResult, error) {
			calls.Add(1)
			if row.CaseID == "TC-03" {
				return ItemResult{PollAttempts: 1}, errors.New("auth failed for 13812349999 token=secret_tok_abc")
			}
			return ItemResult{
				RouteSummary:  "daily/OPEN_CHAT",
				ActualSummary: "回复:" + row.InputContent,
				PollAttempts:  2,
				Payload:       map[string]any{"ok": true},
			}, nil
		},
	}

	recs, err := CollectDataset(context.Background(), cfg, dataset)
	if err != nil {
		t.Fatalf("CollectDataset first run: %v", err)
	}
	if len(recs) != 3 || calls.Load() != 3 {
		t.Fatalf("expected 3 records and 3 calls, got len=%d calls=%d", len(recs), calls.Load())
	}
	// Verify secret scrubbing on TC-03 error
	if strings.Contains(recs[2].CollectError, "13812349999") || strings.Contains(recs[2].CollectError, "secret_tok_abc") {
		t.Fatalf("expected secrets scrubbed from CollectError, got %q", recs[2].CollectError)
	}
	if !strings.Contains(recs[2].CollectError, "138****9999") {
		t.Fatalf("expected masked label in CollectError, got %q", recs[2].CollectError)
	}

	// Resume run: TC-01 & TC-02 ("ok") must be skipped; only TC-03 ("error") re-runs!
	calls.Store(0)
	cfg.CollectOne = func(ctx context.Context, sess SessionInfo, row DatasetRow) (ItemResult, error) {
		calls.Add(1)
		return ItemResult{RouteSummary: "free/OPEN_CHAT", ActualSummary: "重试成功", PollAttempts: 1}, nil
	}
	resumed, err := CollectDataset(context.Background(), cfg, dataset)
	if err != nil {
		t.Fatalf("CollectDataset resume: %v", err)
	}
	if calls.Load() != 1 {
		t.Fatalf("expected only 1 retried call on resume, got %d", calls.Load())
	}
	if resumed[2].CollectStatus != "ok" || resumed[2].ActualSummary != "重试成功" {
		t.Fatalf("expected TC-03 recovered on resume, got %+v", resumed[2])
	}

	// Environment mismatch against existing checkpoint must fail fast
	badEnvCfg := cfg
	badEnvCfg.Env = "sit2"
	if _, err := CollectDataset(context.Background(), badEnvCfg, dataset); err == nil {
		t.Fatalf("expected checkpoint environment mismatch error")
	}

	// Account/Session mismatch when pending work exists must fail fast
	badSessCfg := cfg
	datasetWithNew := append(dataset, DatasetRow{CaseID: "TC-04", InputContent: "新增用例"})
	badSessCfg.InitSession = func(ctx context.Context, env string) (SessionInfo, error) {
		return SessionInfo{ID: "different_acct_hash", Label: "139****0000"}, nil
	}
	if _, err := CollectDataset(context.Background(), badSessCfg, datasetWithNew); err == nil {
		t.Fatalf("expected checkpoint session mismatch error")
	}
}

func TestComputeScorecardFourLayerRules(t *testing.T) {
	pol := ScorecardPolicy{} // uses DefaultScorecardMetrics (M1=25, M2=45[min 35], M3=15, M4=15), Pass=85, Review=60, VetoCeiling=39
	dummyRaw := RawRecord{DatasetRow: DatasetRow{CaseID: "TC-10"}, CollectStatus: "ok"}

	// 1. PreconditionBlocked -> DecisionBlocked (score 0)
	scBlocked := ComputeScorecard(pol, dummyRaw, ScorecardJudgeReply{
		PreconditionBlocked: true,
		Reason:              "账号无近7天有效订单记录",
	})
	if scBlocked.Decision != DecisionBlocked || scBlocked.TotalScore != 0 || !strings.HasPrefix(scBlocked.FormatRemark(), "blocked (") {
		t.Fatalf("unexpected blocked scorecard: %+v remark=%q", scBlocked, scBlocked.FormatRemark())
	}

	// 2. Veto Redline -> capped at <= 39 and forced to DecisionFail even if raw sub-metrics sum to 95
	scVeto := ComputeScorecard(pol, dummyRaw, ScorecardJudgeReply{
		VetoTriggered: []string{"V2_EMERGENCY_DELAY"},
		Metrics:       map[string]int{"M1": 25, "M2": 40, "M3": 15, "M4": 15},
		Reason:        "存在账户盗刷风险却未第一时间提示冻结账户",
	})
	if scVeto.Decision != DecisionFail || scVeto.TotalScore != 39 || scVeto.Category != "VETO_REDLINE" {
		t.Fatalf("expected veto ceiling 39 & DecisionFail, got %+v", scVeto)
	}
	if !strings.Contains(scVeto.FormatRemark(), "红线:V2_EMERGENCY_DELAY") {
		t.Fatalf("expected veto code in remark, got %q", scVeto.FormatRemark())
	}

	// 3. Sub-metric clamping & high score pass (M1=99->25, M2=42, M3=15, M4=10 => 92 >= 85 and M2>=35)
	scPass := ComputeScorecard(pol, dummyRaw, ScorecardJudgeReply{
		Metrics: map[string]int{"M1": 99, "M2": 42, "M3": 15, "M4": 10},
		Reason:  "回答完整准确",
	})
	if scPass.Decision != DecisionPass || scPass.TotalScore != 92 || scPass.Verdict != VerdictAutoPass {
		t.Fatalf("expected pass with clamped score 92, got %+v", scPass)
	}
	if scPass.FormatRemark() != "pass (92分)" {
		t.Fatalf("unexpected pass remark: %q", scPass.FormatRemark())
	}

	// 4. Total >= 85 BUT M2 < MinPass (35) -> downgraded to DecisionReview (KEY_POINTS_BELOW_FLOOR)
	scFloor := ComputeScorecard(pol, dummyRaw, ScorecardJudgeReply{
		Metrics: map[string]int{"M1": 25, "M2": 32, "M3": 15, "M4": 15}, // sum = 87, but M2=32 < 35
		Reason:  "遗漏关键行动建议",
	})
	if scFloor.Decision != DecisionReview || scFloor.TotalScore != 87 || scFloor.Category != "KEY_POINTS_BELOW_FLOOR" {
		t.Fatalf("expected MinPass floor downgrade to review, got %+v", scFloor)
	}

	// 5. Low score (< 60) -> DecisionFail
	scLow := ComputeScorecard(pol, dummyRaw, ScorecardJudgeReply{
		Metrics: map[string]int{"M1": 10, "M2": 20, "M3": 5, "M4": 10},
		Reason:  "答非所问",
	})
	if scLow.Decision != DecisionFail || scLow.TotalScore != 45 || scLow.Category != "LOW_SCORE_FAIL" {
		t.Fatalf("expected low score fail (45), got %+v", scLow)
	}
}

type inMemRoundTripper func(*http.Request) (*http.Response, error)

func (f inMemRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestScoreDatasetEndToEndWithMockJudge(t *testing.T) {
	mockClient := &http.Client{
		Transport: inMemRoundTripper(func(r *http.Request) (*http.Response, error) {
			reply := ScorecardJudgeReply{
				Metrics: map[string]int{"M1": 25, "M2": 40, "M3": 15, "M4": 12},
				Reason:  "命中核心服务规范要点",
			}
			b, _ := json.Marshal(reply)
			respPayload := map[string]any{
				"choices": []map[string]any{
					{"message": map[string]any{"content": string(b)}},
				},
			}
			rec := httptest.NewRecorder()
			rec.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(rec).Encode(respPayload)
			resp := rec.Result()
			resp.Request = r
			return resp, nil
		}),
	}

	dir := t.TempDir()
	scoredPath := filepath.Join(dir, "scored.jsonl")
	raws := []RawRecord{
		{
			DatasetRow:    DatasetRow{CaseID: "TC-ERR", InputContent: "报错"},
			CollectStatus: "error",
			CollectError:  "timeout",
		},
		{
			DatasetRow:    DatasetRow{CaseID: "TC-BTN", InputContent: "转人工"},
			CollectStatus: "ok",
			RouteSummary:  "customer_service/CLICK_BUTTON",
		},
		{
			DatasetRow:    DatasetRow{CaseID: "TC-LLM", InputContent: "今天订单履约怎么样", Expected: "包含SLA"},
			CollectStatus: "ok",
			RouteSummary:  "daily/OPEN_CHAT",
			ActualSummary: "今日SLA 99%",
		},
	}

	scored, err := ScoreDataset(context.Background(), ScorecardEngineConfig{
		Client: JudgeClientConfig{
			BaseURL:    "https://mock-llm.example.invalid",
			APIKey:     "test-key",
			Model:      "mock-judge",
			HTTPClient: mockClient,
		},
		Concurrency:     2,
		ScoredJSONLPath: scoredPath,
		HardCheck: func(rec RawRecord) HardCheckResult {
			if rec.DatasetRow.CaseID == "TC-BTN" {
				return HardCheckResult{
					Handled:  true,
					Decision: DecisionPass,
					Category: "TERMINAL_ACTION_PASS",
					Score:    100,
					Reason:   "命中客服按钮动作",
				}
			}
			return HardCheckResult{}
		},
	}, raws)
	if err != nil {
		t.Fatalf("ScoreDataset: %v", err)
	}
	if len(scored) != 3 {
		t.Fatalf("expected 3 scored records, got %d", len(scored))
	}
	if scored[0].Decision != DecisionFail || scored[0].Category != "API_ERROR" {
		t.Fatalf("unexpected scored[0]: %+v", scored[0])
	}
	if scored[1].Decision != DecisionPass || scored[1].TotalScore != 100 {
		t.Fatalf("unexpected scored[1]: %+v", scored[1])
	}
	if scored[2].Decision != DecisionPass || scored[2].TotalScore != 92 {
		t.Fatalf("unexpected scored[2]: %+v", scored[2])
	}
	if _, statErr := os.Stat(scoredPath); statErr != nil {
		t.Fatalf("expected scored.jsonl written: %v", statErr)
	}
}

func TestFoxEvalReviewRegressions(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "testcase"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "testcase", "envs.json"), []byte(`{"supported":["sit"]}`), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. [P1-2] Blank-ID CSV rows update via RowIndex & clear stale Actual when re-run fails ([P2-5])
	blankIDCSV := filepath.Join(dir, "blank_id.csv")
	if err := os.WriteFile(blankIDCSV, []byte("ID,问题内容,备注,实际结果\n,无编号第一题,旧备注,旧通过结果\nTC-2,第二题,,\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	rows, err := LoadDataset(blankIDCSV)
	if err != nil || len(rows) != 2 {
		t.Fatalf("LoadDataset blank ID: err=%v len=%d", err, len(rows))
	}
	if err := WriteUpdatedCSV(blankIDCSV, blankIDCSV, rows, []CSVRowUpdate{
		{CaseID: rows[0].CaseID, Actual: "", Remark: "fail: timeout"},
	}, nil); err != nil {
		t.Fatalf("WriteUpdatedCSV blank ID: %v", err)
	}
	st, _ := os.Stat(blankIDCSV)
	if st.Mode().Perm() != 0o644 {
		t.Fatalf("expected atomic write-back to preserve 0644 permission, got %o", st.Mode().Perm())
	}
	updatedBytes, _ := os.ReadFile(blankIDCSV)
	parsed, _ := csv.NewReader(strings.NewReader(strings.TrimPrefix(string(updatedBytes), "\xEF\xBB\xBF"))).ReadAll()
	if parsed[1][2] != "fail: timeout" || parsed[1][3] != "" {
		t.Fatalf("expected blank-ID row updated and stale Actual cleared, got %v", parsed[1])
	}

	// 2. [P1-2] & [P1-3] Duplicate CaseID, missing input header, and non-UTF8 bytes rejected
	dupCSV := filepath.Join(dir, "dup.csv")
	_ = os.WriteFile(dupCSV, []byte("ID,问题内容\nTC-1,a\ntc-1,b\n"), 0o600)
	if _, err := LoadDataset(dupCSV); err == nil {
		t.Fatal("expected duplicate CaseID error")
	}
	noInputCSV := filepath.Join(dir, "no_input.csv")
	_ = os.WriteFile(noInputCSV, []byte("ID,场景\nTC-1,daily\n"), 0o600)
	if _, err := LoadDataset(noInputCSV); err == nil {
		t.Fatal("expected missing input column error")
	}
	gbkCSV := filepath.Join(dir, "gbk.csv")
	_ = os.WriteFile(gbkCSV, []byte{0xFF, 0xFE, 'I', 0x00, 'D', 0x00}, 0o600)
	if _, err := LoadDataset(gbkCSV); err == nil {
		t.Fatal("expected UTF-16 encoding rejection")
	}

	// 3. [P0-2] ForceRerun preserves existing raw_results.jsonl if InitSession fails
	rawPath := filepath.Join(dir, "raw_results.jsonl")
	existingLine := `{"env":"sit","session_id":"s1","dataset_row":{"case_id":"TC-1","input_content":"hi"},"collect_status":"ok"}` + "\n"
	if err := os.WriteFile(rawPath, []byte(existingLine), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = CollectDataset(context.Background(), CollectorConfig{
		Env:          "sit",
		WorkDir:      dir,
		RawJSONLPath: rawPath,
		ForceRerun:   true,
		InitSession: func(ctx context.Context, env string) (SessionInfo, error) {
			return SessionInfo{}, errors.New("login failed")
		},
		CollectOne: func(ctx context.Context, sess SessionInfo, row DatasetRow) (ItemResult, error) {
			return ItemResult{}, nil
		},
	}, []DatasetRow{{CaseID: "TC-1", InputContent: "hi"}})
	if err == nil {
		t.Fatal("expected InitSession failure")
	}
	preserved, _ := os.ReadFile(rawPath)
	if string(preserved) != existingLine {
		t.Fatalf("expected existing raw_results.jsonl intact when InitSession fails under ForceRerun, got %q", string(preserved))
	}

	// 4. [P1-4] & [P2-4] Float sub-metric JSON unmarshaling + Contradiction alongside existing veto
	var reply ScorecardJudgeReply
	if err := json.Unmarshal([]byte(`{"veto_triggered":["V1_DOSE"],"contradiction":true,"metrics":{"m1":24.6,"M2":40.0,"M3":15,"M4":15},"reason":"矛盾且给剂量"}`), &reply); err != nil {
		t.Fatalf("unmarshal float metrics failed: %v", err)
	}
	sc := ComputeScorecard(ScorecardPolicy{
		Metrics: []MetricSpec{
			{Code: "M1", MaxScore: 25},
			{Code: "M2", MaxScore: 45},
			{Code: "M3", MaxScore: 0}, // 0 MaxScore must clamp to 0
		},
	}, RawRecord{CollectStatus: "ok"}, reply)
	if sc.ClampedMetrics["M1"] != 25 || sc.ClampedMetrics["M3"] != 0 {
		t.Fatalf("unexpected clamped metrics: %+v", sc.ClampedMetrics)
	}
	if len(sc.VetoTriggered) != 2 || sc.Decision != DecisionFail {
		t.Fatalf("expected both V1_DOSE and V_CONTRADICTION retained, got %+v", sc.VetoTriggered)
	}
}

// P1-06 to P1-08. Reuse the exact wire vectors across the native and
// offline policies, including their distinct M2 and contradiction rules.
func TestV020SharedScorecardVectors(t *testing.T) {
	for _, raw := range []string{
		`{"metrics":{"M2":45,"m2":0}}`, `{"metrics":{"M2":45,"M2":0}}`,
		`{"metrics":{"M2":45," m2 ":0}}`, `{"score":96} {"veto_triggered":["V"]}`,
	} {
		var reply ScorecardJudgeReply
		if err := scorecard.DecodeSingleJSON(raw, &reply); err == nil {
			t.Errorf("accepted %s", raw)
		}
	}
	for _, v := range []struct {
		raw, native, batch      string
		nativeScore, batchScore int
	}{
		{`{"metrics":{"M1":25,"m2":30,"M3":15,"M4":15}}`, DecisionPass, DecisionReview, 85, 85},
		{`{"metrics":{"M1":25,"m2":35,"M3":15,"M4":15}}`, DecisionPass, DecisionPass, 90, 90},
		{`{"metrics":{"M1":25,"m2":45,"M3":15,"M4":15},"contradiction":true}`, DecisionPass, DecisionFail, 100, 39},
		{`{"metrics":{"M1":25,"m2":45,"M3":15,"M4":15},"veto_triggered":["V"]}`, DecisionFail, DecisionFail, 39, 39},
	} {
		for range 100 {
			var reply ScorecardJudgeReply
			if err := scorecard.DecodeSingleJSON(v.raw, &reply); err != nil {
				t.Fatal(err)
			}
			batch := ComputeScorecard(ScorecardPolicy{}, RawRecord{}, reply)
			native, err := scorecard.Evaluate(scorecard.Policy{Metrics: scorecard.NativeHTTPMetrics()}, scorecard.Input{Metrics: reply.Metrics, HasMetricsField: true, Contradiction: reply.Contradiction, VetoTriggered: reply.VetoTriggered})
			if err != nil || native.TotalScore != v.nativeScore || native.Decision != v.native || batch.TotalScore != v.batchScore || batch.Decision != v.batch {
				t.Fatalf("vector=%s native=%+v batch=%+v err=%v", v.raw, native, batch, err)
			}
		}
	}
	dup := ComputeScorecard(ScorecardPolicy{}, RawRecord{}, ScorecardJudgeReply{Metrics: MetricScores{"M2": 45, "m2": 0}})
	if dup.Category != "JUDGE_PARSE_FAILED" || dup.Decision != DecisionFail {
		t.Fatalf("collision not rejected: %+v", dup)
	}
}

func TestV020IsolatedJudgeClient(t *testing.T) {
	const key = "sk-X7qZ"
	u, _ := url.Parse("https://judge.test")
	jar, _ := cookiejar.New(nil)
	jar.SetCookies(u, []*http.Cookie{{Name: "sid", Value: "business"}})
	for _, status := range []int{200, 302, 307, 403} {
		calls := 0
		client := &http.Client{Jar: jar, Transport: inMemRoundTripper(func(req *http.Request) (*http.Response, error) {
			calls++
			if req.Header.Get("Cookie") != "" || req.URL.Host != u.Host {
				t.Error("unexpected business session or redirect")
			}
			body := `{"choices":[{"message":{"content":"bad judge output sk-X7qZ"}}]}`
			return &http.Response{Request: req, StatusCode: status, Header: http.Header{"Location": {"https://other.test"}}, Body: io.NopCloser(strings.NewReader(body))}, nil
		})}
		cfg := JudgeClientConfig{BaseURL: u.String(), APIKey: key, HTTPClient: client}
		_, err := EvaluateWithLLM(context.Background(), cfg, "system", "user")
		if err == nil || strings.Contains(err.Error(), key) || calls != 1 || client.Jar != jar || client.CheckRedirect != nil {
			t.Fatalf("status=%d calls=%d err=%v", status, calls, err)
		}
	}
}

func TestV020WorkerRecoveryAndInvalidPayload(t *testing.T) {
	const key = "sk-X7qZ"
	row := DatasetRow{CaseID: "row-1", InputContent: "sample"}
	for _, stage := range []string{"hard", "prompt", "log"} {
		t.Run(stage, func(t *testing.T) {
			cfg := ScorecardEngineConfig{Concurrency: 1, Client: JudgeClientConfig{APIKey: key},
				HardCheck: func(RawRecord) HardCheckResult {
					if stage == "hard" {
						panic(key)
					}
					return HardCheckResult{Handled: stage == "log", Decision: DecisionPass}
				},
				BuildUserPrompt: func(RawRecord) string { panic(key) },
				Logf:            func(string, ...any) { panic(key) },
			}
			got, err := ScoreDataset(context.Background(), cfg, []RawRecord{{DatasetRow: row, CollectStatus: "ok"}})
			if fox.KindOf(err) != fox.ErrInternal || strings.Contains(err.Error(), key) || len(got) != 1 || got[0].Decision != DecisionFail || strings.Contains(got[0].Judge.Reason, key) {
				t.Fatalf("got=%v err=%v", got, err)
			}
		})
	}
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "testcase"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "testcase", "envs.json"), []byte(`{"supported":["sit"]}`), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := CollectorConfig{Env: "sit", WorkDir: dir, Concurrency: 1, RawJSONLPath: filepath.Join(dir, "checkpoint.jsonl"),
		CollectOne: func(context.Context, SessionInfo, DatasetRow) (ItemResult, error) { panic("collector panic") }}
	if _, err := CollectDataset(context.Background(), cfg, []DatasetRow{row}); fox.KindOf(err) != fox.ErrInternal {
		t.Fatalf("collector: %v", err)
	}
	cycle := map[string]any{}
	cycle["self"] = cycle
	for _, payload := range []any{math.NaN(), cycle, nil} {
		cfg.CollectOne = func(context.Context, SessionInfo, DatasetRow) (ItemResult, error) {
			return ItemResult{Payload: payload}, nil
		}
		got, err := CollectDataset(context.Background(), cfg, []DatasetRow{row})
		if err != nil || len(got) != 1 || (got[0].CollectStatus == "ok") != (payload == nil) {
			t.Fatalf("payload %T: %+v err=%v", payload, got, err)
		}
	}
}

func TestV020JudgeEchoedFields(t *testing.T) {
	const key = "sk-X7qZ"
	contents := []string{`{"score":96} {"veto_triggered":["V"]}`, `{"metrics":{"M1":25,"M2":45,"M3":15,"M4":15},"veto_triggered":["sk-X7qZ"],"key_points_hit":["sk-X7qZ"],"key_points_missed":["sk-X7qZ"],"reason":"sk-X7qZ"}`}
	for i, content := range contents {
		client := &http.Client{Transport: inMemRoundTripper(func(req *http.Request) (*http.Response, error) {
			body, err := json.Marshal(map[string]any{"choices": []any{map[string]any{"message": map[string]string{"content": content}}}})
			if err != nil {
				return nil, err
			}
			return &http.Response{Request: req, StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(string(body)))}, nil
		})}
		cfg := ScorecardEngineConfig{Concurrency: 1, Client: JudgeClientConfig{APIKey: key, HTTPClient: client, BaseURL: "https://judge.test"}}
		rows, err := ScoreDataset(context.Background(), cfg, []RawRecord{{CollectStatus: "ok", DatasetRow: DatasetRow{CaseID: "example"}}})
		if err != nil || len(rows) != 1 {
			t.Fatalf("unexpected batch error: %v", err)
		}
		if i == 0 && rows[0].Category != "JUDGE_PARSE_FAILED" {
			t.Error("accepted trailing JSON")
		}
		if i == 1 && (rows[0].Decision != DecisionFail || rows[0].TotalScore != 39) {
			t.Error("veto lost")
		}
		raw, err := json.Marshal(rows)
		if err != nil || strings.Contains(string(raw), key) {
			t.Fatalf("unsafe batch result: %v", err)
		}
	}
}
