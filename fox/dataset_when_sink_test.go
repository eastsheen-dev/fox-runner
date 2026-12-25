package fox_test

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/eastsheen-dev/fox-runner/fox"
	"github.com/eastsheen-dev/fox-runner/fox/catalog"
	"github.com/eastsheen-dev/fox-runner/fox/internal/contracttest"
)

func TestShopUserLoginStyleRangeAndHeaderlessCSVSeedingWithFileSink(t *testing.T) {
	workDir := t.TempDir()

	client := &http.Client{
		Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
			var raw []byte
			if r.Body != nil {
				raw, _ = io.ReadAll(r.Body)
			}
			bodyStr := string(raw)
			switch r.URL.Path {
			case "/shop/app/login_by_sms":
				if strings.Contains(bodyStr, "77806000003") {
					return memResp(200, `{"code":4001,"message":"invalid account"}`, nil), nil
				}
				// Token intentionally starts with '+' and ends with '==' to verify raw perf token sink omits Excel quoting.
				for _, p := range []string{"77806000001", "77806000002", "77806000004"} {
					if strings.Contains(bodyStr, p) {
						return memResp(200, fmt.Sprintf(`{"code":0,"data":{"token":"+tok_%s=="}}`, p), nil), nil
					}
				}
				return memResp(200, `{"code":0,"data":{"token":"+tok_default=="}}`, nil), nil
			case "/shop/app/init_user_base_info", "/shop/app/save_device_connection_event":
				if r.Header.Get("token") == "" {
					return memResp(401, `{"code":401,"message":"missing token"}`, nil), nil
				}
				return memResp(200, `{"code":0,"data":{}}`, nil), nil
			default:
				return memResp(404, `{"code":404}`, nil), nil
			}
		}),
	}

	seedUserSub := &fox.TestCase{
		Config: fox.NewConfig("seed_shop_user_sub").
			AsSubCase().
			RequireVars("phone", "vcode").
			ExportVars("deviceId", "token"),
		TestSteps: []fox.IStep{
			fox.NewStep("1_login").
				WithVariables(map[string]any{
					"deviceId": "DEV_$phone",
				}).
				POST("/shop/app/login_by_sms").
				WithJSON(map[string]any{
					"data": map[string]any{"country_code": "86", "tel": "$phone", "vcode": "$vcode"},
				}).
				Extract().
				WithJSONPath("$.data.token", "token").
				WithVar("deviceId", "$deviceId").
				Validate().
				AssertEqual("$.code", 0),
			fox.NewStep("2_init_user").
				POST("/shop/app/init_user_base_info").
				WithHeaders(map[string]string{"token": "$token"}).
				WithJSON(map[string]any{"data": map[string]any{"sex_tag": 1}}).
				Validate().
				AssertEqual("$.code", 0),
			fox.NewStep("3_bind_device").
				POST("/shop/app/save_device_connection_event").
				WithHeaders(map[string]string{"token": "$token"}).
				WithJSON(map[string]any{"data": map[string]any{"device_id": "$deviceId"}}).
				Validate().
				AssertEqual("$.code", 0),
		},
	}

	// Step A: Generate producePhone.txt via RangeDataSet + LineFileSink, and seed tokens via SinkOnPass.
	phoneSink := fox.NewLineFileSink("out/producePhone.txt").Format("$phone")
	tokenSink := fox.NewCSVFileSink("out/produceToken.txt").
		NoHeader().
		Fields("$deviceId", "$token").
		When(fox.SinkOnPass)

	tcRange := &fox.TestCase{
		Config: fox.NewConfig("seed_by_range").SetBaseURL("https://mock.invalid"),
		TestSteps: []fox.IStep{
			fox.NewStep("seed-$phone").
				CallRefCase(seedUserSub).
				WithParameters(
					fox.RangeDataSet("phone", 77806000001, 77806000004).
						WithVar("vcode", "446455"),
				).
				Export("deviceId", "token").
				SinkTo(phoneSink).
				SinkTo(tokenSink).
				ContinueOnError(),
		},
	}

	runner := fox.NewRunner(nil).
		AllowWithoutEnv().
		WithWorkDir(workDir).
		WithHTTPClient(client).
		WithOutput(io.Discard)
	err := runner.Run(tcRange)
	if err == nil {
		t.Fatalf("expected partial failure from 77806000003 while continuing remaining accounts")
	}

	tokenBytes, rErr := os.ReadFile(filepath.Join(workDir, "out/produceToken.txt"))
	if rErr != nil {
		t.Fatalf("read produceToken.txt: %v", rErr)
	}
	if bytes.HasPrefix(tokenBytes, []byte("\xEF\xBB\xBF")) {
		t.Fatalf("perf token sink must not prepend UTF-8 BOM by default")
	}
	wantTokens := strings.Join([]string{
		"DEV_77806000001,+tok_77806000001==",
		"DEV_77806000002,+tok_77806000002==",
		"DEV_77806000004,+tok_77806000004==",
	}, "\n") + "\n"
	if string(tokenBytes) != wantTokens {
		t.Fatalf("unexpected produceToken.txt:\ngot:\n%s\nwant:\n%s", string(tokenBytes), wantTokens)
	}

	// Step B: Read the headerless producePhone.txt via JMeter-style CSVDataSet + VariableNames("phone")
	// and append 1 extra account using .Append().
	if wErr := os.WriteFile(filepath.Join(workDir, "out/morePhones.txt"), []byte("77806000001\n77806000002\n"), 0600); wErr != nil {
		t.Fatal(wErr)
	}
	appendSink := fox.NewCSVFileSink("out/produceToken.txt").
		NoHeader().
		Append().
		Fields("$deviceId", "$token")
	tcHeaderlessCSV := &fox.TestCase{
		Config: fox.NewConfig("seed_by_headerless_csv").
			SetBaseURL("https://mock.invalid").
			WithVariables(map[string]any{"vcode": "446455"}),
		TestSteps: []fox.IStep{
			fox.NewStep("csv-seed-$phone").
				CallRefCase(seedUserSub).
				WithParameters(
					fox.CSVDataSet("out/morePhones.txt").
						VariableNames("phone").
						Limit(1),
				).
				Export("deviceId", "token").
				SinkTo(appendSink),
		},
	}
	if err := runner.Run(tcHeaderlessCSV); err != nil {
		t.Fatalf("headerless CSVDataSet run failed: %v", err)
	}
	afterAppend, _ := os.ReadFile(filepath.Join(workDir, "out/produceToken.txt"))
	lines := strings.Split(strings.TrimSpace(string(afterAppend)), "\n")
	if len(lines) != 4 || lines[3] != "DEV_77806000001,+tok_77806000001==" {
		t.Fatalf("expected 4th appended token line, got: %v", lines)
	}
}

func TestChineseHeaderCSVDataSetLiteralDollarFilterLimitAndRowIsolation(t *testing.T) {
	workDir := t.TempDir()
	testdataDir := filepath.Join(workDir, "testdata")
	if err := os.MkdirAll(testdataDir, 0750); err != nil {
		t.Fatal(err)
	}

	// Includes UTF-8 BOM, Chinese headers, literal "$USD50" & "$unknownVar" inside cell text,
	// blank Excel padding row, footer note with empty 问题内容, and "=CMD()" formula payload.
	csvContent := "\xEF\xBB\xBF" + strings.Join([]string{
		"ID,场景,前置条件,问题内容,预期结果,备注,实际结果",
		"TC-001,对话场景,无,\"买耳机花了 $USD50，而且提示 $unknownVar 怎么办\",给出售后建议,,",
		"TC-002,异常场景,无,触发下游失败,预期报错,,",
		",,,,,,",
		"TC-003,相机场景,无,=1+1 我要上传收据照片,拉起相机,,",
		"TC-004,被Limit截断,无,这条不应该执行,不执行,,",
		",表格底部说明（问题内容为空应自动跳过）,,,,,",
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(testdataDir, "intent_data.csv"), []byte(csvContent), 0600); err != nil {
		t.Fatal(err)
	}

	var chatCalls atomic.Int32
	client := &http.Client{
		Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
			var raw []byte
			if r.Body != nil {
				raw, _ = io.ReadAll(r.Body)
			}
			bodyStr := string(raw)
			switch r.URL.Path {
			case "/login":
				return memResp(200, `{"code":0,"data":{"token":"tok_login_once_1234567890123456"}}`, nil), nil
			case "/intent/submit":
				if strings.Contains(bodyStr, "触发下游失败") {
					return memResp(200, `{"code":5001,"message":"downstream engine error"}`, nil), nil
				}
				if strings.Contains(bodyStr, "上传收据照片") {
					return memResp(200, `{"code":0,"data":{"route":"receipt_photo","next_action":[{"action_type":"OPEN_CAMERA"}]}}`, nil), nil
				}
				// Verify literal "$USD50" and "$unknownVar" arrived unexpanded in request JSON!
				if !strings.Contains(bodyStr, "$USD50") || !strings.Contains(bodyStr, "$unknownVar") {
					return memResp(400, fmt.Sprintf(`{"code":400,"message":"literal dollar corrupted: %s"}`, bodyStr), nil), nil
				}
				return memResp(200, `{"code":0,"data":{"route":"free","next_action":[{"action_type":"OPEN_CHAT","action_desc":"get_chatbot_chat_result","params":{"intent":"free","content":"买耳机花了 $USD50"}}]}}`, nil), nil
			case "/chat/get":
				chatCalls.Add(1)
				return memResp(200, `{"code":0,"data":{"text":"请先核对订单状态并联系客服"}}`, nil), nil
			default:
				return memResp(404, `{"code":404}`, nil), nil
			}
		}),
	}

	intentSub := &fox.TestCase{
		Config: fox.NewConfig("intent_sub").
			AsSubCase().
			RequireVars("token", "content").
			ExportVars("routeSummary", "actualReply"),
		TestSteps: []fox.IStep{
			fox.NewStep("router").
				POST("/intent/submit").
				WithHeaders(map[string]string{"token": "$token"}).
				WithJSON(map[string]any{"content": "$content"}).
				Extract().
				WithJSONPath("$.data.route", "route").
				WithJSONPath("$.data.next_action.0.action_type", "actionType").
				WithOptionalJSONPath("$.data.next_action.0.action_desc", "actionDesc").
				WithOptionalJSONPath("$.data.next_action.0.params.content", "chatContent").
				Validate().
				AssertEqual("$.code", 0).
				TeardownHook(func(hc *fox.HookContext) error {
					route := hc.GetString("route")
					act := hc.GetString("actionType")
					desc := hc.GetString("actionDesc")
					hc.SetSessionVar("routeSummary", fmt.Sprintf("%s/%s/%s", route, act, desc))
					if act == "OPEN_CAMERA" {
						hc.SetSessionVar("actualReply", "[CLIENT_ACTION] OPEN_CAMERA")
					}
					return nil
				}),
			fox.NewStep("chat_branch").
				When(fox.VarEquals("actionType", "OPEN_CHAT")).
				POST("/chat/get").
				WithJSON(map[string]any{"content": "$chatContent"}).
				Extract().
				WithJSONPath("$.data.text", "actualReply").
				Validate().
				AssertEqual("$.code", 0),
		},
	}

	resultSink := fox.NewCSVFileSink("reports/intent_result.csv").
		ForExcel().
		When(fox.SinkAlways).
		Columns(
			"ID", "$caseId",
			"问题内容", "$content",
			"路由摘要", "$routeSummary",
			"实际结果", "$actualReply",
			"执行状态", "$_step_status",
			"错误信息", "$_step_error",
		)

	batchTC := &fox.TestCase{
		Config: fox.NewConfig("intent_batch").
			SetBaseURL("https://mock.invalid").
			OptionalVars(map[string]any{
				"ids":   "TC-001,TC-002,TC-003,TC-004",
				"limit": 3,
			}),
		TestSteps: []fox.IStep{
			fox.NewStep("login_once").
				POST("/login").
				Extract().
				WithJSONPath("$.data.token", "token"),
			fox.NewStep("intent_${caseId}").
				CallRefCase(intentSub).
				WithParameters(
					fox.CSVDataSet("testdata/intent_data.csv").
						IgnoreFirstLine(true).
						VariableNames("caseId", "scenario", "precondition", "content", "expected").
						SkipEmpty("content").
						RowID("caseId").
						FilterIDs("$ids").
						Limit("$limit"),
				).
				Export("routeSummary", "actualReply").
				SinkTo(resultSink).
				ContinueOnError(),
		},
	}

	runner := fox.NewRunner(nil).
		AllowWithoutEnv().
		WithWorkDir(workDir).
		WithHTTPClient(client).
		WithOutput(io.Discard)
	err := runner.Run(batchTC)
	if err == nil {
		t.Fatalf("expected TC-002 failure to surface as batch error while TC-001 and TC-003 complete")
	}
	if got := chatCalls.Load(); got != 1 {
		t.Fatalf("expected chat_branch to execute ONLY once (for TC-001, skipped for TC-003 OPEN_CAMERA), got %d (err=%v rep=%+v)", got, err, runner.LastReport())
	}

	outBytes, rErr := os.ReadFile(filepath.Join(workDir, "reports/intent_result.csv"))
	if rErr != nil {
		t.Fatalf("read intent_result.csv: %v", rErr)
	}
	if !bytes.HasPrefix(outBytes, []byte("\xEF\xBB\xBF")) {
		t.Fatalf("ForExcel() CSV sink must write UTF-8 BOM")
	}
	recs, cErr := csv.NewReader(bytes.NewReader(bytes.TrimPrefix(outBytes, []byte("\xEF\xBB\xBF")))).ReadAll()
	if cErr != nil {
		t.Fatalf("parse intent_result.csv: %v", cErr)
	}
	if len(recs) != 4 { // 1 header + 3 limited rows (TC-001, TC-002, TC-003)
		t.Fatalf("expected 4 CSV rows (header + 3 data), got %d: %v", len(recs), recs)
	}
	// Row 1 (TC-001): passed
	if recs[1][0] != "TC-001" || recs[1][2] != "free/OPEN_CHAT/get_chatbot_chat_result" || recs[1][3] != "请先核对订单状态并联系客服" || recs[1][4] != "passed" {
		t.Fatalf("unexpected TC-001 row: %v", recs[1])
	}
	// Row 2 (TC-002): failed, AND actualReply / routeSummary MUST be empty (zero cross-row pollution from TC-001!)
	if recs[2][0] != "TC-002" || recs[2][2] != "" || recs[2][3] != "" || recs[2][4] != "failed" || recs[2][5] == "" {
		t.Fatalf("expected TC-002 row to have empty routeSummary/actualReply without cross-row leak, got: %v", recs[2])
	}
	// Row 3 (TC-003): passed via OPEN_CAMERA terminal branch, formula "=1+1 ..." neutralized with leading "'"
	if recs[3][0] != "TC-003" || !strings.HasPrefix(recs[3][1], "'=1+1") || recs[3][3] != "[CLIENT_ACTION] OPEN_CAMERA" || recs[3][4] != "passed" {
		t.Fatalf("unexpected TC-003 row: %v", recs[3])
	}
}

func TestWhenPredicatesOptionalExtractJSONLAndLineSinksAndSecurityGates(t *testing.T) {
	workDir := t.TempDir()
	var calledPaths []string
	client := &http.Client{
		Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
			calledPaths = append(calledPaths, r.URL.Path)
			return memResp(200, `{"code":0,"data":{"count":3,"flag":true}}`, nil), nil
		}),
	}

	jsonlSink := fox.NewJSONLFileSink("out/events.jsonl").
		Fields("step", "$_step_name", "count", "$count", "opt", "$optMissing", "status", "$_step_status")

	tc := &fox.TestCase{
		Config: fox.NewConfig("when_and_sinks").
			SetBaseURL("https://mock.invalid").
			WithVariables(map[string]any{
				"mode":  "CALL_API",
				"sub":   "act_nlp",
				"empty": "",
			}),
		TestSteps: []fox.IStep{
			fox.NewStep("skip_by_ne").
				When(fox.VarEquals("mode", "OPEN_CHAT")).
				GET("/should-not-call-1"),
			fox.NewStep("skip_by_not").
				When(fox.Not(fox.VarIn("sub", "act_nlp", "predict"))).
				GET("/should-not-call-2"),
			fox.NewStep("run_by_and_or").
				When(fox.And(
					fox.VarNotEquals("mode", "OPEN_CHAT"),
					fox.Or(fox.VarEmpty("empty"), fox.VarNotEmpty("missingVar")),
					fox.WhenFunc(func(dc *fox.DynamicContext) (bool, error) {
						return dc.GetString("sub") == "act_nlp", nil
					}),
				)).
				SetupHook(func(hc *fox.HookContext) error {
					hc.SetSessionVar("fromSetup", "ready")
					return nil
				}).
				GET("/active").
				WithParams(map[string]any{"s": "$fromSetup"}).
				Extract().
				WithJSONPath("$.data.count", "count").
				WithJSONPath("$.data.missing_key", "optMissing").Optional("default_val").
				Validate().
				AssertEqual("$.code", 0).
				SinkTo(jsonlSink),
		},
	}

	runner := fox.NewRunner(nil).
		AllowWithoutEnv().
		WithWorkDir(workDir).
		WithHTTPClient(client).
		WithOutput(io.Discard)
	if err := runner.Run(tc); err != nil {
		t.Fatalf("run failed: %v", err)
	}
	if strings.Join(calledPaths, ",") != "/active" {
		t.Fatalf("expected only /active to execute, got %v", calledPaths)
	}
	rep := runner.LastReport()
	if len(rep.Cases) != 1 || rep.Cases[0].Steps[0].State != "skipped" || rep.Cases[0].Steps[1].State != "skipped" || rep.Cases[0].Steps[2].State != "passed" {
		t.Fatalf("unexpected step states: %+v", rep.Cases[0].Steps)
	}

	rawJSONL, err := os.ReadFile(filepath.Join(workDir, "out/events.jsonl"))
	if err != nil {
		t.Fatalf("read events.jsonl: %v", err)
	}
	var obj map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(rawJSONL), &obj); err != nil {
		t.Fatalf("unmarshal jsonl: %v (%s)", err, string(rawJSONL))
	}
	if obj["opt"] != "default_val" || obj["status"] != "passed" || fmt.Sprint(obj["count"]) != "3" {
		t.Fatalf("unexpected jsonl payload: %+v", obj)
	}
	info, err := os.Stat(filepath.Join(workDir, "out/events.jsonl"))
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("expected 0600 permissions on sink output, got %v (err=%v)", info.Mode().Perm(), err)
	}

	// Security Gate 1: --platform-mode (TenantID != "") MUST block SinkTo with ErrGate.
	platRunner := fox.NewRunner(nil).
		AllowWithoutEnv().
		WithWorkDir(workDir).
		WithHTTPClient(client).
		WithOutput(io.Discard)
	_, pErr := platRunner.RunPlatform(fox.PlatformRunConfig{
		Env:              "sit",
		TenantID:         "tenant_1",
		ProjectID:        "proj_1",
		BusinessModuleID: "mod_1",
		WorkDir:          workDir,
	}, []fox.CaseEntry{{
		ID:      "when_and_sinks",
		Name:    "when_and_sinks",
		WorkDir: workDir,
		Factory: func() fox.ITestCase { return tc },
	}})
	if fox.KindOf(pErr) != fox.ErrGate {
		t.Fatalf("expected ErrGate when running FileSink in platform mode, got %v (kind=%v)", pErr, fox.KindOf(pErr))
	}

	// Security Gate 2: Workspace boundary traversal (`../escape.txt`) MUST be rejected with ErrGate.
	escapeTC := &fox.TestCase{
		Config: fox.NewConfig("escape_sink").SetBaseURL("https://mock.invalid"),
		TestSteps: []fox.IStep{
			fox.NewStep("escape").
				GET("/active").
				SinkTo(fox.NewLineFileSink("../escape.txt").Format("bad")),
		},
	}
	boundRunner := fox.NewRunner(nil).
		AllowWithoutEnv().
		WithWorkDir(workDir).
		WithHTTPClient(client).
		WithOutput(io.Discard)
	if bErr := boundRunner.Run(escapeTC); fox.KindOf(bErr) != fox.ErrGate {
		t.Fatalf("expected ErrGate on ../escape.txt sink path, got %v (kind=%v)", bErr, fox.KindOf(bErr))
	}
}

func TestDeclarativeYAMLDataSetWhenOptionalExtractSinkAndCatalogScan(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("module example.com/testcases\n\ngo 1.24\n"), 0600); err != nil {
		t.Fatal(err)
	}
	pkgDir := filepath.Join(root, "testcase", "demo")
	if err := os.MkdirAll(filepath.Join(pkgDir, "testdata"), 0750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pkgDir, "testdata", "rows.csv"), []byte("ID,问题\nTC-01,头晕怎么办\nTC-02,拍照片\n"), 0600); err != nil {
		t.Fatal(err)
	}

	yamlCase := `config:
  id: DEMO_yaml_dataset_when_sink
  name: Declarative DataSet When Sink
  base_url: https://mock.invalid
  optional_vars:
    ids: ""
    limit: 0
teststeps:
  - name: route_${caseId}
    parameters:
      csv: testdata/rows.csv
      ignore_first_line: true
      variable_names: [caseId, question]
      skip_empty: [question]
      row_id: caseId
      filter_ids: "$ids"
      limit: "$limit"
    request:
      method: POST
      url: /demo/route
      json:
        q: "$question"
    extract:
      actionType: $.data.action_type
      optDesc?: $.data.action_desc
      summary: "var:$actionType/$optDesc"
    validate:
      - eq: [$.code, 0]
    sink:
      path: reports/yaml_out.csv
      format: csv
      when: always
      for_excel: true
      columns:
        - header: ID
          expr: "$caseId"
        - header: Summary
          expr: "$summary"
        - header: Status
          expr: "$_step_status"
  - name: skip_when_not_chat
    when:
      eq: ["$actionType", "NEVER_MATCH"]
    request:
      method: GET
      url: /demo/never
`
	yamlPath := filepath.Join(pkgDir, "demo_flow.yaml")
	if err := os.WriteFile(yamlPath, []byte(yamlCase), 0600); err != nil {
		t.Fatal(err)
	}

	// Validate YAML document against docs/fox-case.schema.json!
	loadedTC, err := fox.LoadTestCaseFile(yamlPath)
	if err != nil {
		t.Fatalf("LoadTestCaseFile failed: %v", err)
	}
	schemaPath := filepath.Join("..", "docs", "fox-case.schema.json")
	schemaSet, schemaName, err := contracttest.LoadSingleSchema(schemaPath)
	if err != nil {
		t.Fatalf("LoadSingleSchema fox-case.schema.json: %v", err)
	}
	asJSON, err := json.Marshal(map[string]any{
		"config": map[string]any{
			"id":       "DEMO_yaml_dataset_when_sink",
			"name":     "Declarative DataSet When Sink",
			"base_url": "https://mock.invalid",
		},
		"teststeps": []any{
			map[string]any{
				"name": "route_${caseId}",
				"parameters": map[string]any{
					"csv":               "testdata/rows.csv",
					"ignore_first_line": true,
					"variable_names":    []any{"caseId", "question"},
					"filter_ids":        "$ids",
					"limit":             "$limit",
				},
				"request": map[string]any{"method": "POST", "url": "/demo/route"},
				"extract": map[string]any{"actionType": "$.data.action_type", "optDesc?": "$.data.action_desc"},
				"sink": map[string]any{
					"path":   "reports/yaml_out.csv",
					"format": "csv",
					"when":   "always",
					"columns": []any{
						map[string]any{"header": "ID", "expr": "$caseId"},
					},
				},
			},
			map[string]any{
				"name":    "skip_when_not_chat",
				"when":    map[string]any{"eq": []any{"$actionType", "NEVER_MATCH"}},
				"request": map[string]any{"method": "GET", "url": "/demo/never"},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := schemaSet.ValidateBytes(schemaName, asJSON); err != nil {
		t.Fatalf("fox-case.schema.json rejected valid dataset/when/sink document: %v", err)
	}

	// Also write a Go DSL case in pkgDir to verify AST catalog scanning of CSVDataSet, VarEquals, WithOptionalJSONPath, SetSessionVar, and $_step_status.
	goCase := `package demo

import "github.com/eastsheen-dev/fox-runner/fox"

func NewGoDemoBatch() *fox.TestCase {
	sink := fox.NewCSVFileSink("reports/go_out.csv").Columns("ID", "$caseId", "Status", "$_step_status", "Err", "$_step_error")
	return &fox.TestCase{
		Config: fox.NewConfig("DEMO_go_dataset_when_sink").
			SetBaseURL("https://mock.invalid").
			OptionalVars(map[string]any{"ids": "", "limit": 0}),
		TestSteps: []fox.IStep{
			fox.NewStep("step_${caseId}").
				POST("/demo/go").
				WithParameters(
					fox.CSVDataSet("testdata/rows.csv").
						IgnoreFirstLine(true).
						VariableNames("caseId", "question").
						FilterIDs("$ids").
						Limit("$limit"),
				).
				WithJSON(map[string]any{"q": "$question"}).
				Extract().
				WithOptionalJSONPath("$.data.action_type", "actionType").
				Validate().
				AssertEqual("$.code", 0).
				TeardownHook(func(hc *fox.HookContext) error {
					hc.SetSessionVar("hookSummary", "ok")
					return nil
				}).
				SinkTo(sink),
			fox.NewStep("cond").
				When(fox.VarEquals("actionType", "OPEN_CHAT")).
				GET("/demo/chat").
				WithParams(map[string]any{"s": "$hookSummary"}),
		},
	}
}
`
	if err := os.WriteFile(filepath.Join(pkgDir, "demo.go"), []byte(goCase), 0600); err != nil {
		t.Fatal(err)
	}

	manifest, err := catalog.ScanEntrypoints(filepath.Join(root, "testcase"), catalog.CatalogOptions{
		ModulePath:    "example.com/testcases",
		FoxImportPath: "github.com/eastsheen-dev/fox-runner/fox",
	})
	if err != nil {
		t.Fatalf("ScanEntrypoints failed: %v", err)
	}
	if len(manifest.Interfaces) != 2 {
		t.Fatalf("expected 2 scanned interfaces, got %d: %+v", len(manifest.Interfaces), manifest.Interfaces)
	}
	for _, it := range manifest.Interfaces {
		for _, inp := range it.Inputs {
			if inp.Required {
				t.Fatalf("interface %s misclassified internal/CSV/meta var %q as required input! all inputs=%+v", it.InterfaceID, inp.Name, it.Inputs)
			}
		}
	}

	// Execute loadedTC end-to-end.
	client := &http.Client{
		Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
			if r.URL.Path == "/demo/never" {
				t.Errorf("/demo/never should have been skipped by `when`")
			}
			return memResp(200, `{"code":0,"data":{"action_type":"OPEN_CAMERA"}}`, nil), nil
		}),
	}
	runner := fox.NewRunner(nil).AllowWithoutEnv().WithWorkDir(pkgDir).WithHTTPClient(client).WithOutput(io.Discard)
	if err := runner.Run(loadedTC); err != nil {
		t.Fatalf("run declarative YAML case failed: %v", err)
	}
	csvOut, err := os.ReadFile(filepath.Join(pkgDir, "reports", "yaml_out.csv"))
	if err != nil {
		t.Fatalf("read yaml_out.csv: %v", err)
	}
	if !strings.Contains(string(csvOut), "TC-01,OPEN_CAMERA/,passed") || !strings.Contains(string(csvOut), "TC-02,OPEN_CAMERA/,passed") {
		t.Fatalf("unexpected yaml_out.csv:\n%s", string(csvOut))
	}
}

func TestStage1ReviewRegressionFixes(t *testing.T) {
	workDir := t.TempDir()
	client := &http.Client{
		Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
			return memResp(200, `{"code":5001,"data":{"nick":"alice"}}`, nil), nil
		}),
	}

	// P0-1: Signed int64 overflow in RangeDataSet (`MinInt64..MaxInt64` and `-1..MaxInt64`) MUST return ErrConfig without panic or OOM.
	for _, span := range [][2]int64{{math.MinInt64, math.MaxInt64}, {-1, math.MaxInt64}} {
		overflowTC := &fox.TestCase{
			Config: fox.NewConfig("overflow_range").SetBaseURL("https://mock.invalid").
				WithParameters(fox.RangeDataSet("n", span[0], span[1])),
			TestSteps: []fox.IStep{fox.NewStep("s").GET("/ok")},
		}
		err := fox.NewRunner(nil).AllowWithoutEnv().WithHTTPClient(client).WithOutput(io.Discard).Run(overflowTC)
		if fox.KindOf(err) != fox.ErrConfig {
			t.Fatalf("expected ErrConfig on RangeDataSet(%d, %d), got %v", span[0], span[1], err)
		}
	}

	// P1-1: Short/numeric secrets (`vcode` = "446455") MUST be masked in When SkipReason and post-run RedactStepReport.
	whenSecretTC := &fox.TestCase{
		Config: fox.NewConfig("when_secret").
			SetBaseURL("https://mock.invalid").
			SensitiveVars("vcode").
			WithVariables(map[string]any{"vcode": "446455"}),
		TestSteps: []fox.IStep{
			fox.NewStep("skip_vcode").
				When(fox.VarEquals("vcode", "000000")).
				GET("/never"),
		},
	}
	var logBuf bytes.Buffer
	secRunner := fox.NewRunner(nil).
		AllowWithoutEnv().
		WithRedact(fox.RedactMask, false).
		WithHTTPClient(client).
		WithOutput(&logBuf)
	if err := secRunner.Run(whenSecretTC); err != nil {
		t.Fatalf("when_secret run failed: %v", err)
	}
	skipReason := secRunner.LastReport().Cases[0].Steps[0].SkipReason
	if strings.Contains(skipReason, "446455") || strings.Contains(skipReason, "000000") || strings.Contains(logBuf.String(), "446455") {
		t.Fatalf("leaked sensitive vcode in SkipReason=%q or log=%q", skipReason, logBuf.String())
	}

	// P1-2: Extract().Optional() MUST only mark the immediately preceding rule, NOT earlier required extractions!
	reqThenOptTC := &fox.TestCase{
		Config: fox.NewConfig("req_then_opt").SetBaseURL("https://mock.invalid"),
		TestSteps: []fox.IStep{
			fox.NewStep("extract_step").
				GET("/ok").
				Extract().
				WithJSONPath("$.data.missing_token", "token").
				WithJSONPath("$.data.nick", "nick").Optional("guest"),
		},
	}
	extErr := fox.NewRunner(nil).AllowWithoutEnv().WithHTTPClient(client).WithOutput(io.Discard).Run(reqThenOptTC)
	if fox.KindOf(extErr) != fox.ErrExtract {
		t.Fatalf("expected required extraction before .Optional() to still fail with ErrExtract, got %v", extErr)
	}

	// P1-3: Declarative YAML `extract:` derived `var:` rule whose key sorts BEFORE its dependency (`a_summary` < `z_route`).
	yamlOrderPath := filepath.Join(workDir, "extract_order.yaml")
	yamlOrder := `config:
  id: extract_topo_order
  base_url: https://mock.invalid
teststeps:
  - name: step1
    request:
      method: GET
      url: /ok
    extract:
      a_summary: "var:user=$z_nick"
      z_nick: $.data.nick
    sink:
      path: out/topo.txt
      format: line
      line: "$a_summary"
`
	if err := os.WriteFile(yamlOrderPath, []byte(yamlOrder), 0600); err != nil {
		t.Fatal(err)
	}
	topoTC, err := fox.LoadTestCaseFile(yamlOrderPath)
	if err != nil {
		t.Fatalf("LoadTestCaseFile extract_order.yaml: %v", err)
	}
	if err := fox.NewRunner(nil).AllowWithoutEnv().WithWorkDir(workDir).WithHTTPClient(client).WithOutput(io.Discard).Run(topoTC); err != nil {
		t.Fatalf("topological var: extract failed: %v", err)
	}
	topoOut, _ := os.ReadFile(filepath.Join(workDir, "out/topo.txt"))
	if strings.TrimSpace(string(topoOut)) != "user=alice" {
		t.Fatalf("expected user=alice, got %q", string(topoOut))
	}

	// P1-4.2 & P2-2: Failed assertion step with ContinueOnError + SinkAlways in platform mode MUST surface ErrGate (not swallow it),
	// and in local mode SinkAlways preserves partial tokens & succeeded extractions (`$bizCode`) on multi-token LineFileSink!
	lineFailTC := &fox.TestCase{
		Config: fox.NewConfig("line_fail_sink").SetBaseURL("https://mock.invalid"),
		TestSteps: []fox.IStep{
			fox.NewStep("fail_step").
				WithVariables(map[string]any{"caseId": "TC-99"}).
				GET("/ok").
				Extract().
				WithJSONPath("$.code", "bizCode").
				Validate().
				AssertEqual("$.code", 0).
				SinkTo(fox.NewLineFileSink("out/partial.txt").When(fox.SinkAlways).Format("$caseId|$bizCode|$missingVar|$_step_status")).
				ContinueOnError(),
		},
	}
	_ = fox.NewRunner(nil).AllowWithoutEnv().WithWorkDir(workDir).WithHTTPClient(client).WithOutput(io.Discard).Run(lineFailTC)
	partialRaw, _ := os.ReadFile(filepath.Join(workDir, "out/partial.txt"))
	if strings.TrimSpace(string(partialRaw)) != "TC-99|5001||failed" {
		t.Fatalf("expected partial tokens preserved (`TC-99|5001||failed`), got %q", string(partialRaw))
	}
	_, pGateErr := fox.NewRunner(nil).AllowWithoutEnv().WithHTTPClient(client).WithOutput(io.Discard).RunPlatform(fox.PlatformRunConfig{
		Env:              "sit",
		TenantID:         "t1",
		ProjectID:        "p1",
		BusinessModuleID: "m1",
		WorkDir:          workDir,
	}, []fox.CaseEntry{{ID: "line_fail_sink", Name: "line_fail_sink", WorkDir: workDir, Factory: func() fox.ITestCase { return lineFailTC }}})
	if fox.KindOf(pGateErr) != fox.ErrGate {
		t.Fatalf("expected ErrGate to override assertion failure in platform mode, got %v (kind=%v)", pGateErr, fox.KindOf(pGateErr))
	}

	// P1-5 & P2-4: Case-level Config.WithParameters(CSVDataSet) using OptionalVars + FilterIDs matching `ID` column when `desc` exists.
	csvFilterPath := filepath.Join(workDir, "id_with_desc.csv")
	if err := os.WriteFile(csvFilterPath, []byte("ID,desc,nick\nTC-10,first row,alice\nTC-20,second row,bob\n"), 0600); err != nil {
		t.Fatal(err)
	}
	caseLevelCSV := &fox.TestCase{
		Config: fox.NewConfig("case_level_csv").
			SetBaseURL("https://mock.invalid").
			OptionalVars(map[string]any{"ids": "TC-20"}).
			WithParameters(fox.CSVDataSet("id_with_desc.csv").FilterIDs("$ids")),
		TestSteps: []fox.IStep{
			fox.NewStep("check").GET("/ok").WithParams(map[string]any{"n": "$nick"}),
		},
	}
	cRunner := fox.NewRunner(nil).AllowWithoutEnv().WithWorkDir(workDir).WithHTTPClient(client).WithOutput(io.Discard)
	if err := cRunner.Run(caseLevelCSV); err != nil {
		t.Fatalf("case-level CSVDataSet with OptionalVars + ID/desc filter failed: %v", err)
	}
	if len(cRunner.LastReport().Cases) != 1 {
		t.Fatalf("expected 1 filtered case row (TC-20), got %d", len(cRunner.LastReport().Cases))
	}
}
