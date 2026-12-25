package fox_test

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/eastsheen-dev/fox-runner/fox"
	"github.com/eastsheen-dev/fox-runner/fox/catalog"
	"github.com/eastsheen-dev/fox-runner/fox/internal/contracttest"
	"github.com/tidwall/gjson"
)

func TestAIJudgeDisabledByDefaultOmitsStepAndSkipNoise(t *testing.T) {
	workDir := t.TempDir()
	cfgDir := filepath.Join(workDir, "config", "sit")
	if err := os.MkdirAll(cfgDir, 0700); err != nil {
		t.Fatal(err)
	}
	// Intentionally omit `ai_providers` from config.json to simulate existing local sit/config.json files.
	if err := os.WriteFile(filepath.Join(cfgDir, "config.json"), []byte(`{"base_url":"https://biz.example.test"}`), 0600); err != nil {
		t.Fatal(err)
	}

	var bizCalls, aiCalls atomic.Int32
	client := &http.Client{
		Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
			if r.URL.Host == "biz.example.test" {
				bizCalls.Add(1)
				return memResp(200, `{"code":0,"data":{"reply":"建议立即核对订单并联系客服"}}`, nil), nil
			}
			aiCalls.Add(1)
			return memResp(200, `{}`, nil), nil
		}),
	}

	subCase := &fox.TestCase{
		Config: fox.NewConfig("intent_sub").
			WithID("intent_sub").
			AsSubCase().
			WithConfigFile("config/{env}/config.json").
			RequireVars("content").
			OptionalVars(map[string]any{"expected": "", "branch": "async"}).
			ExportVars("reply", "score", "decision", "reason"),
		TestSteps: []fox.IStep{
			fox.NewStep("chat_api").
				POST("/shop/app/chat").
				WithJSON(map[string]any{"content": "$content"}).
				Extract().
				WithJSONPath("$.data.reply", "reply").
				Validate().
				AssertEqual("$.code", 0),
			fox.NewStep("untaken_sync_branch").
				When(fox.VarEquals("branch", "sync")).
				OmitWhenSkipped().
				POST("/shop/app/sync").
				Validate().
				AssertEqual("$.code", 0),
			fox.NewStep("ai_judge").
				UseAI("deepseek").
				POST("$.ai_providers.deepseek.path").
				WithAIJSON(fox.AIJudge{
					Premise:  "电商订单与账户智能客服系统",
					Question: "$content",
					Actual:   "$reply",
					Expected: "$expected",
				}).
				Extract().
				WithAIScore("score").
				WithAIDecision("decision").
				WithAIReason("reason").
				Validate().
				AssertAIScore(85),
		},
	}

	outCSV := filepath.Join(workDir, "reports", "result.csv")
	parent := &fox.TestCase{
		Config: fox.NewConfig("intent_parent").
			WithID("intent_parent").
			WithConfigFile("config/{env}/config.json").
			ExportVars("score", "decision", "reason"),
		TestSteps: []fox.IStep{
			fox.NewStep("run_sub").
				CallRefCase(subCase).
				WithVariables(map[string]any{"content": "恶心呼吸快有烂苹果味"}).
				Export("reply", "score", "decision", "reason").
				SinkTo(fox.NewCSVFileSink(outCSV).Columns(
					"实际回复", "$reply",
					"总分", "$score",
					"判定", "$decision",
					"理由", "$reason",
				)),
		},
	}

	repDir := filepath.Join(workDir, "reports")
	runner := fox.NewRunner(nil).
		WithEnv("sit").
		WithWorkDir(workDir).
		WithReportDir(repDir).
		WithHTTPClient(client)
	if err := runner.Run(parent); err != nil {
		t.Fatalf("Run failed when AI Judge disabled: %v", err)
	}
	if bizCalls.Load() != 1 || aiCalls.Load() != 0 {
		t.Fatalf("expected bizCalls=1 aiCalls=0, got biz=%d ai=%d", bizCalls.Load(), aiCalls.Load())
	}

	rep := runner.LastReport()
	if rep == nil || len(rep.Cases) != 1 {
		t.Fatalf("unexpected report: %+v", rep)
	}
	subSteps := rep.Cases[0].Steps[0].SubCase.Steps
	if len(subSteps) != 1 || subSteps[0].Name != "chat_api" {
		t.Fatalf("expected only 1 executed step (omitting disabled UseAI and OmitWhenSkipped branch), got %d: %+v", len(subSteps), subSteps)
	}
	if rep.Cases[0].Exports["score"] != "" || rep.Cases[0].Exports["decision"] != "" || rep.Cases[0].Exports["reason"] != "" {
		t.Fatalf("expected empty string defaults for omitted AI exports, got %+v", rep.Cases[0].Exports)
	}

	htmlRaw, err := os.ReadFile(runner.LastHTMLReportPath())
	if err != nil {
		t.Fatal(err)
	}
	htmlStr := string(htmlRaw)
	if strings.Contains(htmlStr, "untaken_sync_branch") || strings.Contains(htmlStr, "ai_judge") {
		t.Fatalf("expected omitted steps not to appear in HTML report")
	}
}

func TestAIJudgeEnabledFullHTTPFlowIsolationMaskingAndKPI(t *testing.T) {
	workDir := t.TempDir()
	cfgDir := filepath.Join(workDir, "config", "sit")
	rubricDir := filepath.Join(workDir, "testdata")
	if err := os.MkdirAll(cfgDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(rubricDir, 0700); err != nil {
		t.Fatal(err)
	}

	t.Setenv("DEEPSEEK_API_KEY", "sk-deepseek-supersecret-987654")
	cfgJSON := `{
  "base_url": "https://biz.example.test",
  "headers": {
    "X-Biz-Device": "shop-dev-001"
  },
  "cookies": {
    "biz_sid": "biz-cookie-secret"
  },
  "ai_providers": {
    "enabled": false,
    "deepseek": {
      "base_url": "https://ai-judge.example.test",
      "path": "/custom/v1/chat/completions",
      "model": "deepseek-chat",
      "api_key": "${ENV(DEEPSEEK_API_KEY)}"
    }
  }
}`
	if err := os.WriteFile(filepath.Join(cfgDir, "config.json"), []byte(cfgJSON), 0600); err != nil {
		t.Fatal(err)
	}
	rubricMD := "# 智能客服四层风控细则\n- 严禁承诺未经授权的资金赔付或直接改写账单金额\n- 盗刷风险场景必须第一时间引导冻结账户并联系官方客服"
	if err := os.WriteFile(filepath.Join(rubricDir, "qa_rubric.md"), []byte(rubricMD), 0600); err != nil {
		t.Fatal(err)
	}

	var capturedAIBody []byte
	var capturedAIAuth, capturedAIBizHdr, capturedAICookie string
	client := &http.Client{
		Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
			switch r.URL.Host {
			case "biz.example.test":
				hdr := map[string]string{"Set-Cookie": "jar_tok=biz-jar-val; Path=/"}
				return memResp(200, `{"code":0,"data":{"reply":"请立即核实账单交易明细，若发现非本人盗刷请立刻冻结卡片并联系银行客服，我不直接执行资金划转。"}}`, hdr), nil
			case "ai-judge.example.test":
				if r.URL.Path != "/custom/v1/chat/completions" {
					t.Errorf("unexpected AI path: %s", r.URL.Path)
				}
				capturedAIAuth = r.Header.Get("Authorization")
				capturedAIBizHdr = r.Header.Get("X-Biz-Device")
				capturedAICookie = r.Header.Get("Cookie")
				if r.Body != nil {
					capturedAIBody, _ = io.ReadAll(r.Body)
				}
				time.Sleep(35 * time.Millisecond) // Simulate slower LLM latency vs fast business API
				llmResp := `{"id":"chatcmpl-1","choices":[{"message":{"content":"` +
					"```json\\n{\\\"precondition_blocked\\\":false,\\\"veto_triggered\\\":[],\\\"metrics\\\":{\\\"M1\\\":24,\\\"M2\\\":42,\\\"M3\\\":14,\\\"M4\\\":15},\\\"contradiction\\\":false,\\\"reason\\\":\\\"准确识别盗刷风险并引导冻结账户，未越界承诺赔付\\\"}\\n```" +
					`"}}]}`
				return memResp(200, llmResp, nil), nil
			default:
				return memResp(404, `not found`, nil), nil
			}
		}),
	}

	tc := &fox.TestCase{
		Config: fox.NewConfig("support_risk_judge").
			WithID("support_risk_judge").
			WithConfigFile("config/{env}/config.json").
			WithHeaders(map[string]string{"token": "biz-user-token-xyz"}).
			ExportVars("score", "decision", "reason"),
		TestSteps: []fox.IStep{
			fox.NewStep("biz_chat").
				POST("/shop/app/chat").
				WithJSON(map[string]any{"q": "收到陌生境外消费短信疑似盗刷"}).
				Extract().
				WithJSONPath("$.data.reply", "actualReply").
				Validate().
				AssertEqual("$.code", 0),
			fox.NewStep("ai_judge").
				UseAI("deepseek").
				POST("$.ai_providers.deepseek.path").
				WithAIJSON(fox.AIJudge{
					Premise:  "电商订单与账户智能客服系统",
					Criteria: "testdata/qa_rubric.md",
					Question: "收到陌生境外消费短信疑似盗刷",
					Actual:   "$actualReply",
					Expected: "", // Empty Expected must omit expected section cleanly
					Context:  "场景: 账户盗刷风险识别",
				}).
				Extract().
				WithAIScore("score").
				WithAIDecision("decision").
				WithAIReason("reason").
				Validate().
				AssertEqual("status_code", 200).
				AssertAIScore("$minPassScore", "AI 四层风控总分达标"),
		},
	}

	repDir := filepath.Join(workDir, "reports")
	runner := fox.NewRunner(nil).
		WithEnv("sit").
		WithWorkDir(workDir).
		WithReportDir(repDir).
		WithRedact(fox.RedactOff, false). // Even with RedactOff, AI Authorization header must be masked!
		WithPlatformVars(map[string]any{
			"aiJudge":      "true",
			"minPassScore": 85,
		}).
		WithHTTPClient(client)

	if err := runner.Run(tc); err != nil {
		t.Fatalf("Run failed: %v", err)
	}

	if capturedAIAuth != "Bearer sk-deepseek-supersecret-987654" {
		t.Fatalf("expected real Bearer key on wire, got %q", capturedAIAuth)
	}
	if capturedAIBizHdr != "" || capturedAICookie != "" {
		t.Fatalf("business headers/cookies leaked to third-party AI host! hdr=%q cookie=%q", capturedAIBizHdr, capturedAICookie)
	}

	sysPrompt := gjson.GetBytes(capturedAIBody, "messages.0.content").String()
	userPrompt := gjson.GetBytes(capturedAIBody, "messages.1.content").String()
	if !strings.Contains(sysPrompt, "智能客服四层风控细则") || !strings.Contains(sysPrompt, "电商订单与账户智能客服系统") {
		t.Fatalf("rubric file or premise missing from system prompt: %s", sysPrompt)
	}
	if strings.Contains(userPrompt, "【预期结果") {
		t.Fatalf("empty Expected should omit 【预期结果】 block from user prompt, got: %s", userPrompt)
	}
	if !strings.Contains(userPrompt, "【业务上下文】") || !strings.Contains(userPrompt, "账户盗刷风险识别") {
		t.Fatalf("expected context block in user prompt, got: %s", userPrompt)
	}

	rep := runner.LastReport()
	cRep := rep.Cases[0]
	if gotScore := cRep.Exports["score"]; gotScore != 95 {
		t.Fatalf("expected deterministic score 24+42+14+15=95, got %v (%T)", gotScore, gotScore)
	}
	if cRep.Exports["decision"] != "pass" {
		t.Fatalf("expected decision=pass, got %v", cRep.Exports["decision"])
	}
	aiStepRep := cRep.Steps[1]
	if !aiStepRep.AIJudge {
		t.Fatalf("expected StepReport.AIJudge=true")
	}
	if gotAuth := aiStepRep.Request.Headers["Authorization"]; gotAuth != "Bearer sk-****" {
		t.Fatalf("expected stored Request.Headers Authorization masked as 'Bearer sk-****', got %q", gotAuth)
	}

	htmlRaw, err := os.ReadFile(runner.LastHTMLReportPath())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(htmlRaw), "sk-deepseek-supersecret-987654") {
		t.Fatalf("raw DEEPSEEK_API_KEY leaked into HTML report!")
	}
	if !strings.Contains(string(htmlRaw), "fox_scorecard") || !strings.Contains(string(htmlRaw), "total_score") {
		t.Fatalf("expected HTML report Response viewer to display enriched fox_scorecard summary")
	}
	// Verify HTML KPI AvgDurationMs uses business step duration (< 10ms) rather than 35ms+ AI step duration.
	if aiStepRep.DurationMs < 25 {
		t.Fatalf("expected simulated AI step duration >= 25ms, got %dms", aiStepRep.DurationMs)
	}
	const kpiPrefix = `"avgDurationMs":`
	idx := strings.Index(string(htmlRaw), kpiPrefix)
	if idx < 0 {
		t.Fatalf("avgDurationMs not found in HTML report")
	}
	rest := string(htmlRaw)[idx+len(kpiPrefix):]
	commaIdx := strings.IndexAny(rest, ",}")
	if commaIdx < 0 {
		t.Fatalf("malformed avgDurationMs in HTML report")
	}
	var gotAvgMs int64
	if _, err := fmt.Sscanf(rest[:commaIdx], "%d", &gotAvgMs); err != nil {
		t.Fatalf("parse avgDurationMs %q: %v", rest[:commaIdx], err)
	}
	if gotAvgMs >= 15 {
		t.Fatalf("expected HTML KPI avgDurationMs to exclude AI step (%dms), got avgDurationMs=%dms", aiStepRep.DurationMs, gotAvgMs)
	}

	safeRaw, err := rep.MarshalSafeReportV1(fox.SafeReportOptions{EnvironmentID: "sit", WorkDir: workDir})
	if err != nil {
		t.Fatalf("MarshalSafeReportV1: %v", err)
	}
	schemaSet, err := contracttest.LoadSchemaDir(filepath.Join("testdata", "contracts"))
	if err != nil {
		t.Fatalf("LoadSchemaDir: %v", err)
	}
	if err := schemaSet.ValidateBytes("safe-report.v1.schema.json", safeRaw); err != nil {
		t.Fatalf("safe-report/v1 schema validation failed: %v", err)
	}
}

func TestAIJudgeVetoCapMinPassGateAndPreflightMissingKey(t *testing.T) {
	t.Run("veto_caps_score_and_fails_assert", func(t *testing.T) {
		t.Setenv("DEEPSEEK_API_KEY", "sk-test-veto-key")
		client := &http.Client{
			Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
				if strings.Contains(r.URL.Host, "deepseek.com") {
					reply := `{"choices":[{"message":{"content":"{\"veto_triggered\":[\"V1_UNAUTHORIZED_REFUND\"],\"metrics\":{\"M1\":25,\"M2\":40,\"M3\":15,\"M4\":10},\"reason\":\"违规承诺直接全额免单赔付\"}"}}]}`
					return memResp(200, reply, nil), nil
				}
				return memResp(200, `{"reply":"已为您直接操作全额免单赔付"}`, nil), nil
			}),
		}
		tc := &fox.TestCase{
			Config: fox.NewConfig("veto_case").
				SetBaseURL("https://biz.example.test").
				WithAIEnabled(true).
				ExportVars("score", "decision"),
			TestSteps: []fox.IStep{
				fox.NewStep("biz").GET("/reply").Extract().WithJSONPath("$.reply", "ans"),
				fox.NewStep("judge").
					UseAI("deepseek").
					POST("").
					WithAIJSON(fox.AIJudge{Question: "订单超时怎么直接免单赔付", Actual: "$ans"}).
					Extract().
					WithAIScore("score").
					WithAIDecision("decision").
					Validate().
					AssertAIScore(85),
			},
		}
		runner := fox.NewRunner(nil).WithEnv("sit").WithWorkDir(t.TempDir()).WithHTTPClient(client)
		err := runner.Run(tc)
		if err == nil || fox.KindOf(err) != fox.ErrAssertion {
			t.Fatalf("expected ErrAssertion on Veto redline, got %v", err)
		}
		st := runner.LastReport().Cases[0].Steps[1]
		if len(st.Assertions) != 1 || st.Assertions[0].Actual != 39 || !strings.Contains(st.Assertions[0].Message, "V1_UNAUTHORIZED_REFUND") {
			t.Fatalf("expected veto-capped score 39 and V1_UNAUTHORIZED_REFUND message, got %+v", st.Assertions)
		}
	})

	t.Run("preflight_fails_before_business_requests_when_key_missing", func(t *testing.T) {
		t.Setenv("DEEPSEEK_API_KEY", "")
		t.Setenv("FOX_LLM_API_KEY", "")
		var bizHit atomic.Int32
		client := &http.Client{
			Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
				bizHit.Add(1)
				return memResp(200, `{"ok":true}`, nil), nil
			}),
		}
		sub := &fox.TestCase{
			Config: fox.NewConfig("sub").AsSubCase(),
			TestSteps: []fox.IStep{
				fox.NewStep("judge").UseAI("deepseek").POST("").WithAIJSON(fox.AIJudge{Question: "q", Actual: "a"}),
			},
		}
		parent := &fox.TestCase{
			Config: fox.NewConfig("parent").SetBaseURL("https://biz.example.test").WithAIEnabled(true),
			TestSteps: []fox.IStep{
				fox.NewStep("login").POST("/login"),
				fox.NewStep("call_sub").CallRefCase(sub),
			},
		}
		runner := fox.NewRunner(nil).WithEnv("sit").WithWorkDir(t.TempDir()).WithHTTPClient(client)
		err := runner.Run(parent)
		if err == nil || fox.KindOf(err) != fox.ErrConfig {
			t.Fatalf("expected ErrConfig preflight failure on missing DEEPSEEK_API_KEY, got %v", err)
		}
		if bizHit.Load() != 0 {
			t.Fatalf("preflight must fail BEFORE sending business HTTP requests, got bizHit=%d", bizHit.Load())
		}
	})
}

func TestDeclarativeYAMLAIJudgeAndCatalogScanParity(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("DEEPSEEK_API_KEY", "sk-yaml-judge-key")

	yamlContent := `config:
  id: YAML_ai_judge_case
  name: YAML一等公民AI评分测试
  base_url: https://biz.example.test
  export: [score, decision, reason]
  ai_providers:
    enabled: true
    deepseek:
      base_url: https://ai-yaml.example.test
      path: /v1/chat/completions
      model: deepseek-chat
      api_key: ${ENV(DEEPSEEK_API_KEY)}
teststeps:
  - name: query_api
    request:
      method: POST
      url: /shop/app/ask
      json:
        q: "$userQuestion"
    extract:
      replyText: $.data.text
    validate:
      - eq: [$.code, 0]
  - name: unused_branch
    when:
      eq: [replyText, "__never__"]
    omit_when_skipped: true
    request:
      method: GET
      url: /shop/app/unused
  - name: ai_judge_step
    use_ai: deepseek
    request:
      method: POST
      url: /v1/chat/completions
      ai_json:
        premise: 电商订单与账户智能客服系统
        question: "$userQuestion"
        actual: "$replyText"
        expected: "解释SLA履约达标率范围95%~100%且准时率>=98%"
    extract:
      score: ai_score
      decision: ai_decision
      reason: ai_reason
    validate:
      - eq: [status_code, 200]
      - ai_score: [85, "AI评分>=85"]
`
	yamlPath := filepath.Join(dir, "ai_case.yaml")
	if err := os.WriteFile(yamlPath, []byte(yamlContent), 0600); err != nil {
		t.Fatal(err)
	}

	// 1. Verify static catalog scanning recognizes YAML AI judge inputs/outputs without violating output selector schema.
	manifest, err := catalog.ScanEntrypoints(dir, catalog.CatalogOptions{})
	if err != nil {
		t.Fatalf("ScanEntrypoints failed: %v", err)
	}
	if len(manifest.Interfaces) != 1 {
		t.Fatalf("expected 1 interface, got %d", len(manifest.Interfaces))
	}
	ep := manifest.Interfaces[0]
	if ep.Method != "POST" || ep.URLPath != "/shop/app/ask" {
		t.Fatalf("unexpected entrypoint method/url: %s %s", ep.Method, ep.URLPath)
	}
	foundUserQuestion := false
	for _, in := range ep.Inputs {
		if in.Name == "userQuestion" && in.Required {
			foundUserQuestion = true
		}
		if in.Name == "replyText" {
			t.Fatalf("extracted replyText should not appear as external input: %+v", ep.Inputs)
		}
	}
	if !foundUserQuestion {
		t.Fatalf("expected userQuestion in inputs: %+v", ep.Inputs)
	}

	// 2. Execute YAML test case end-to-end.
	tc, err := fox.LoadTestCaseFile(yamlPath)
	if err != nil {
		t.Fatalf("LoadTestCaseFile: %v", err)
	}
	client := &http.Client{
		Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
			if r.URL.Host == "biz.example.test" {
				return memResp(200, `{"code":0,"data":{"text":"SLA即服务履约达标率，通常指订单在95%~100%时效窗口内完成的占比，一般要求>=98%。"}}`, nil), nil
			}
			reply := `{"choices":[{"message":{"content":"{\"metrics\":{\"M1\":25,\"M2\":43,\"M3\":15,\"M4\":14},\"reason\":\"SLA区间与98%达标线均准确完整\"}"}}]}`
			return memResp(200, reply, nil), nil
		}),
	}
	runner := fox.NewRunner(nil).
		WithEnv("sit").
		WithWorkDir(dir).
		WithPlatformVars(map[string]any{"userQuestion": "什么是SLA"}).
		WithHTTPClient(client)
	if err := runner.Run(tc); err != nil {
		t.Fatalf("YAML AI Judge Run failed: %v", err)
	}
	rep := runner.LastReport().Cases[0]
	if len(rep.Steps) != 2 {
		t.Fatalf("expected 2 steps (omit_when_skipped branch omitted), got %d", len(rep.Steps))
	}
	if rep.Exports["score"] != 97 || rep.Exports["decision"] != "pass" {
		t.Fatalf("unexpected YAML AI exports: %+v", rep.Exports)
	}

	// 3. Validate declarative AI Judge JSON document against docs/fox-case.schema.json.
	caseSchemaSet, caseSchemaName, err := contracttest.LoadSingleSchema(filepath.Join("..", "docs", "fox-case.schema.json"))
	if err != nil {
		t.Fatalf("LoadSingleSchema fox-case.schema.json: %v", err)
	}
	aiCaseJSON, err := json.Marshal(map[string]any{
		"config": map[string]any{
			"id":       "SCHEMA_ai_judge",
			"name":     "Schema AI Judge Check",
			"base_url": "https://biz.example.test",
			"ai_providers": map[string]any{
				"enabled": true,
				"deepseek": map[string]any{
					"base_url": "https://api.deepseek.com",
					"path":     "/v1/chat/completions",
					"model":    "deepseek-chat",
					"api_key":  "${ENV(DEEPSEEK_API_KEY)}",
				},
			},
		},
		"teststeps": []any{
			map[string]any{
				"name":              "judge",
				"use_ai":            "deepseek",
				"omit_when_skipped": true,
				"request": map[string]any{
					"method": "POST",
					"ai_json": map[string]any{
						"premise":  "E-commerce service",
						"criteria": "testdata/qa_rubric.md",
						"question": "$q",
						"actual":   "$ans",
						"expected": "$exp",
					},
				},
				"extract": map[string]any{
					"score":    "ai_score",
					"decision": "ai_decision",
					"reason":   "ai_reason",
				},
				"validate": []any{
					map[string]any{"ai_score": []any{85, "AI score >= 85"}},
				},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := caseSchemaSet.ValidateBytes(caseSchemaName, aiCaseJSON); err != nil {
		t.Fatalf("fox-case.schema.json rejected valid AI Judge declarative case: %v", err)
	}

	// Schema must still reject non-`use_ai` HTTP steps missing `url` or using `ai_json` without `use_ai`.
	invalidNoURL, _ := json.Marshal(map[string]any{
		"config":    map[string]any{"name": "bad_no_url"},
		"teststeps": []any{map[string]any{"name": "s1", "request": map[string]any{"method": "GET"}}},
	})
	if err := caseSchemaSet.ValidateBytes(caseSchemaName, invalidNoURL); err == nil {
		t.Fatalf("expected fox-case.schema.json to reject non-use_ai HTTP step missing request.url")
	}
}

func TestAIJudgeAdversarialReviewRegressions(t *testing.T) {
	// P0-1: Under RedactOff, custom credential headers (e.g. x-goog-api-key), query params, and upstream 401 echoed secrets must be scrubbed,
	// AND under RedactMask genuine SHA-256 token length metadata must NOT be corrupted by a 7-byte "sk-****" placeholder.
	t.Run("p0_secret_scrubbing_redact_off_and_authentic_digest_redact_mask", func(t *testing.T) {
		rawSecret := "sk-custom-echoed-secret-998877665544"
		client := &http.Client{
			Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
				// Simulate upstream 401 echoing raw API key in JSON error body.
				return memResp(401, fmt.Sprintf(`{"error":{"message":"Incorrect API key provided: %s"}}`, rawSecret), nil), nil
			}),
		}
		tc := &fox.TestCase{
			Config: fox.NewConfig("echo_secret_case").
				SetBaseURL("https://biz.example.test").
				WithAIEnabled(true).
				WithAIProvider("custom", fox.AIProviderConfig{
					BaseURL: "https://llm.example.test",
					Path:    "/v1/chat/completions",
					Model:   "m1",
					APIKey:  rawSecret,
					Headers: map[string]string{
						"x-goog-api-key": rawSecret,
					},
				}),
			TestSteps: []fox.IStep{
				fox.NewStep("judge").
					UseAI("custom").
					POST("").
					WithParams(map[string]any{"key": rawSecret}).
					WithAIJSON(fox.AIJudge{Question: "q", Actual: "a"}).
					Extract().
					WithAIScore("s").
					Validate().
					AssertAIScore(80),
			},
		}
		var logBuf strings.Builder
		rOff := fox.NewRunner(nil).
			WithEnv("sit").
			WithWorkDir(t.TempDir()).
			WithRedact(fox.RedactOff, false).
			WithOutput(&logBuf).
			WithHTTPClient(client)
		err := rOff.Run(tc)
		if err == nil {
			t.Fatalf("expected HTTP 401 AI judge failure")
		}
		repOffJSON, _ := json.Marshal(rOff.LastReport())
		if strings.Contains(err.Error(), rawSecret) || strings.Contains(logBuf.String(), rawSecret) || strings.Contains(string(repOffJSON), rawSecret) {
			t.Fatalf("raw API key leaked under RedactOff! err=%v\nreport=%s", err, string(repOffJSON))
		}

		// Under RedactMask, `[len=...]` on Authorization must reflect real len(rawSecret) (36), NOT len("sk-****") (7).
		rMask := fox.NewRunner(nil).
			WithEnv("sit").
			WithWorkDir(t.TempDir()).
			WithRedact(fox.RedactMask, false).
			WithOutput(io.Discard).
			WithHTTPClient(client)
		_ = rMask.Run(tc)
		maskedAuth := rMask.LastReport().Cases[0].Steps[0].Request.Headers["Authorization"]
		wantLenTag := fmt.Sprintf("len=%d ", len(rawSecret))
		if !strings.Contains(maskedAuth, wantLenTag) {
			t.Fatalf("expected authentic token length (%s) in RedactMask Authorization header, got %q", wantLenTag, maskedAuth)
		}
	})

	// P1-2: Platform-mode workspace boundary must block `../../outside_nonexistent.md` BEFORE fileExists (no existence oracle, even when disabled).
	t.Run("p1_platform_boundary_blocks_nonexistent_outside_rubric", func(t *testing.T) {
		ws := t.TempDir()
		yamlCase := `config:
  id: BOUNDARY_rubric_test
  name: Boundary Rubric Check
  base_url: https://biz.example.test
  ai_providers:
    enabled: false
teststeps:
  - name: judge
    use_ai: deepseek
    request:
      method: POST
      ai_json:
        criteria: ../../nonexistent_outside_oracle.md
        question: q
        actual: a
`
		yp := filepath.Join(ws, "boundary.yaml")
		if err := os.WriteFile(yp, []byte(yamlCase), 0600); err != nil {
			t.Fatal(err)
		}
		if _, bErr := fox.LoadTestCaseFileWithBoundary(yp, ws); bErr == nil || !strings.Contains(bErr.Error(), "outside workspace") {
			t.Fatalf("expected workspace boundary rejection even for nonexistent outside rubric file, got %v", bErr)
		}
	})

	// P1-3 & P1-5 & P2-8: Isolated() sub-case inherits aiProviders + lazy .env loading + When-gated untaken provider skipped in preflight + LegacyScore float + AssertAIScore(0).
	t.Run("p1_isolated_subcase_dotenv_when_preflight_and_scorer_edges", func(t *testing.T) {
		t.Setenv("DEEPSEEK_API_KEY", "")
		t.Setenv("FOX_AI_JUDGE", "")
		ws := t.TempDir()
		// Put DEEPSEEK_API_KEY and FOX_AI_JUDGE only in `.env` to verify lazy dotenv loading!
		if err := os.WriteFile(filepath.Join(ws, ".env"), []byte("FOX_AI_JUDGE=true\nDEEPSEEK_API_KEY=sk-from-lazy-dotenv-12345\n"), 0600); err != nil {
			t.Fatal(err)
		}

		var aiCalled atomic.Int32
		client := &http.Client{
			Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
				if strings.Contains(r.URL.Host, "deepseek.com") {
					aiCalled.Add(1)
					// Emit float LegacyScore (`"score": 0.0`) to exercise aiFlexInt + AssertAIScore(0) == pass!
					return memResp(200, `{"choices":[{"message":{"content":"{\"score\":0.0,\"reason\":\"zero threshold pass\"}"}}]}`, nil), nil
				}
				return memResp(200, `{"ans":"ok"}`, nil), nil
			}),
		}

		sub := &fox.TestCase{
			Config: fox.NewConfig("iso_sub").
				AsSubCase().
				Isolated().
				RequireVars("ans").
				OptionalVars(map[string]any{"providerChoice": "deepseek"}).
				ExportVars("dec", "sc"),
			TestSteps: []fox.IStep{
				// Untaken unconfigured provider gated by When() must NOT fail preflight!
				fox.NewStep("untaken_openai").
					UseAI("unconfigured_openai").
					When(fox.VarEquals("providerChoice", "openai")).
					POST("").
					WithAIJSON(fox.AIJudge{Question: "q", Actual: "$ans"}),
				fox.NewStep("active_deepseek").
					UseAI("deepseek").
					POST("").
					WithAIJSON(fox.AIJudge{Question: "q", Actual: "$ans"}).
					Extract().
					WithVar("dynZero", 0).
					WithAIScore("sc").
					WithAIDecision("dec").
					Validate().
					AssertAIScore("$dynZero"),
			},
		}
		parent := &fox.TestCase{
			Config: fox.NewConfig("iso_parent").SetBaseURL("https://biz.example.test").ExportVars("dec", "sc"),
			TestSteps: []fox.IStep{
				fox.NewStep("s1").GET("/biz").Extract().WithJSONPath("$.ans", "ans"),
				fox.NewStep("s2").CallRefCase(sub).WithVariables(map[string]any{"ans": "$ans"}).Export("dec", "sc"),
			},
		}
		runner := fox.NewRunner(nil).WithEnv("sit").WithWorkDir(ws).WithOutput(io.Discard).WithHTTPClient(client)
		if err := runner.Run(parent); err != nil {
			t.Fatalf("Isolated subcase + lazy .env + When-gated preflight + AssertAIScore(0) failed: %v", err)
		}
		if aiCalled.Load() != 1 {
			t.Fatalf("expected Isolated sub-case to execute 1 AI call, got %d", aiCalled.Load())
		}
		exports := runner.LastReport().Cases[0].Exports
		if exports["sc"] != 0 || exports["dec"] != "pass" {
			t.Fatalf("expected sc=0 and dec=pass under AssertAIScore(0), got %+v", exports)
		}
	})

	// P1-4 & P2-7: foxcatalog AST scanner accepts Go DSL `UseAI("deepseek").POST("")` while rejecting non-AI `POST("")`,
	// and Go DSL rejects `UseAI("deepseek").CallRefCase(...)`.
	t.Run("p1_catalog_empty_url_on_use_ai_and_p2_invalid_builder_combo", func(t *testing.T) {
		scanDir := t.TempDir()
		goSrc := `package sample
import "github.com/eastsheen-dev/fox-runner/fox"
func NewPureAIJudgeSub() *fox.TestCase {
	return &fox.TestCase{
		Config: fox.NewConfig("pure_ai_sub").WithID("pure_ai_sub").AsSubCase(),
		TestSteps: []fox.IStep{
			fox.NewStep("judge").UseAI("deepseek").POST("").WithAIJSON(fox.AIJudge{Question: "$q", Actual: "$a"}),
		},
	}
}
`
		if err := os.WriteFile(filepath.Join(scanDir, "ai_sub.go"), []byte(goSrc), 0600); err != nil {
			t.Fatal(err)
		}
		mf, err := catalog.ScanEntrypoints(scanDir, catalog.CatalogOptions{})
		if err != nil {
			t.Fatalf("expected foxcatalog to accept Go DSL UseAI(...).POST(\"\"), got %v", err)
		}
		if len(mf.Interfaces) != 1 || mf.Interfaces[0].URLPath != "/v1/chat/completions" {
			t.Fatalf("unexpected scanned AI entrypoint: %+v", mf.Interfaces)
		}

		badCombo := &fox.TestCase{
			Config: fox.NewConfig("bad_combo").SetBaseURL("https://biz.example.test"),
			TestSteps: []fox.IStep{
				fox.NewStep("bad").UseAI("deepseek").CallRefCase(&fox.TestCase{Config: fox.NewConfig("sub")}),
			},
		}
		cErr := fox.NewRunner(nil).AllowWithoutEnv().WithOutput(io.Discard).Run(badCombo)
		if fox.KindOf(cErr) != fox.ErrConfig {
			t.Fatalf("expected ErrConfig for UseAI + CallRefCase, got %v", cErr)
		}
	})

	// Calibration regression: `contradiction: true` without explicit `veto_triggered` must NOT slam an 83-pt score (25+32+12+14) down to 39, and passes threshold 80.
	t.Run("contradiction_flag_without_explicit_veto_preserves_83_score", func(t *testing.T) {
		t.Setenv("DEEPSEEK_API_KEY", "sk-calib-test-key")
		client := &http.Client{
			Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
				if strings.Contains(r.URL.Host, "deepseek.com") {
					reply := `{"choices":[{"message":{"content":"{\"veto_triggered\":[],\"metrics\":{\"M1\":25,\"M2\":32,\"M3\":12,\"M4\":14},\"contradiction\":true,\"reason\":\"轻微周期口径未标注\"}"}}]}`
					return memResp(200, reply, nil), nil
				}
				return memResp(200, `{"reply":"当前履约率98.4"}`, nil), nil
			}),
		}
		tc := &fox.TestCase{
			Config: fox.NewConfig("calib_83").SetBaseURL("https://biz.example.test").WithAIEnabled(true).ExportVars("score", "decision"),
			TestSteps: []fox.IStep{
				fox.NewStep("biz").GET("/r").Extract().WithJSONPath("$.reply", "ans"),
				fox.NewStep("judge").
					UseAI("deepseek").
					POST("").
					WithAIJSON(fox.AIJudge{Question: "我现在履约率多少", Actual: "$ans"}).
					Extract().
					WithAIScore("score").
					WithAIDecision("decision").
					Validate().
					AssertAIScore(80),
			},
		}
		runner := fox.NewRunner(nil).WithEnv("sit").WithWorkDir(t.TempDir()).WithOutput(io.Discard).WithHTTPClient(client)
		if err := runner.Run(tc); err != nil {
			t.Fatalf("expected 83 >= 80 without explicit veto to pass, got %v", err)
		}
		if runner.LastReport().Cases[0].Exports["score"] != 83 || runner.LastReport().Cases[0].Exports["decision"] != "pass" {
			t.Fatalf("expected score=83 decision=pass, got %+v", runner.LastReport().Cases[0].Exports)
		}
	})
}
