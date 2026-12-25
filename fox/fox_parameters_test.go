package fox_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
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

func TestStepAndCaseWithParameters_AllModesAndContracts(t *testing.T) {
	schemas, err := contracttest.LoadSchemaDir("testdata/contracts")
	if err != nil {
		t.Fatalf("LoadSchemaDir: %v", err)
	}

	var loginCalls atomic.Int32
	var saveCalls atomic.Int32
	var cleanupCalls atomic.Int32

	client := &http.Client{Transport: rtFunc(func(req *http.Request) (*http.Response, error) {
		switch req.URL.Path {
		case "/login":
			n := loginCalls.Add(1)
			raw, _ := io.ReadAll(req.Body)
			var body map[string]any
			_ = json.Unmarshal(raw, &body)
			return memResp(200, fmt.Sprintf(`{"code":0,"data":{"token":"tok-%d-%v"}}`, n, body["tel"]), nil), nil
		case "/save":
			saveCalls.Add(1)
			if !strings.HasPrefix(req.Header.Get("X-Token"), "tok-") {
				return memResp(401, `{"code":401,"message":"missing token"}`, nil), nil
			}
			raw, _ := io.ReadAll(req.Body)
			var body struct {
				SexTag int     `json:"sex_tag"`
				Height float64 `json:"height"`
			}
			_ = json.Unmarshal(raw, &body)
			if body.SexTag < 0 || body.SexTag > 3 {
				return memResp(200, `{"code":16012,"message":"无效的性别"}`, nil), nil
			}
			if body.Height < 0 || body.Height > 1000 {
				return memResp(200, `{"code":16014,"message":"无效的身高"}`, nil), nil
			}
			return memResp(200, `{"code":0,"message":"ok"}`, nil), nil
		case "/cleanup":
			cleanupCalls.Add(1)
			return memResp(200, `{"code":0}`, nil), nil
		default:
			return memResp(404, `{}`, nil), nil
		}
	})}

	// 1. Step.WithParameters with HttpRunner v5 compact table: login runs ONCE, step loops N times,
	//    numeric $expectCode preserves integer type, HTML & safe-report/v1 validate cleanly.
	repDir := t.TempDir()
	tcCompact := &fox.TestCase{
		Config: fox.NewConfig("compact_step_params").SetBaseURL("https://mock.invalid"),
		TestSteps: []fox.IStep{
			fox.NewStep("login").POST("/login").
				WithJSON(map[string]any{"tel": "13800000001"}).
				Extract().WithJSONPath("$.data.token", "token").
				Validate().AssertEqual("$.code", 0),

			fox.NewStep("save-$caseName").POST("/save").
				WithHeader("X-Token", "$token").
				WithJSON(map[string]any{
					"sex_tag": "$sexTag",
					"height":  "$height",
				}).
				WithParameters(map[string][][]any{
					"caseName-sexTag-height-expectCode-expectMsg": {
						{"N01_无效性别", -1, 170.5, 16012, "无效的性别"},
						{"N02_性别越界", 4, 170.5, 16012, "无效的性别"},
						{"N03_无效身高", 1, -0.1, 16014, "无效的身高"},
					},
				}).
				ContinueOnError().
				Validate().
				AssertEqual("status_code", 200).
				AssertEqual("$.code", "$expectCode").
				AssertContains("$.message", "$expectMsg"),
		},
	}

	r1 := fox.NewRunner(nil).WithEnv("sit").WithReportDir(repDir).WithOutput(io.Discard).WithHTTPClient(client)
	if err := r1.Run(tcCompact); err != nil {
		t.Fatalf("compact step parameters failed: %v", err)
	}
	if loginCalls.Load() != 1 || saveCalls.Load() != 3 {
		t.Fatalf("expected login=1 save=3, got login=%d save=%d", loginCalls.Load(), saveCalls.Load())
	}
	safeRaw, err := r1.LastReport().MarshalSafeReportV1(fox.SafeReportOptions{EnvironmentID: "sit"})
	if err != nil {
		t.Fatalf("MarshalSafeReportV1: %v", err)
	}
	if err := schemas.ValidateBytes("safe-report.v1.schema.json", safeRaw); err != nil {
		t.Fatalf("safe-report/v1 schema failed: %v\n%s", err, string(safeRaw))
	}
	htmlRaw, err := os.ReadFile(r1.LastHTMLReportPath())
	if err != nil {
		t.Fatalf("read html report: %v", err)
	}
	if strings.Contains(string(htmlRaw), "save-$caseName") || !strings.Contains(string(htmlRaw), "save-N01_无效性别") {
		t.Fatalf("expected rendered row title without $caseName placeholder in HTML report")
	}

	// 2. Fallback defaults in Config.WithVariables + []map[string]any + zero row-to-row variable leakage
	//    + ContinueOnError runs all rows AND subsequent cleanup step while failing overall case.
	loginCalls.Store(0)
	saveCalls.Store(0)
	cleanupCalls.Store(0)
	tcOverrideAndContinue := &fox.TestCase{
		Config: fox.NewConfig("override_and_continue").
			SetBaseURL("https://mock.invalid").
			WithVariables(map[string]any{
				"sexTag": 1,
				"height": 170.5,
			}),
		TestSteps: []fox.IStep{
			fox.NewStep("login").POST("/login").WithJSON(map[string]any{"tel": "13800000001"}).
				Extract().WithJSONPath("$.data.token", "token"),

			fox.NewStep("save_override").POST("/save").
				WithHeader("X-Token", "$token").
				WithJSON(map[string]any{"sex_tag": "$sexTag", "height": "$height"}).
				WithParameters([]map[string]any{
					// Row 1 overrides sexTag=-1, deliberate wrong expectCode=99999 -> FAILS!
					{"caseName": "row1_deliberate_fail", "sexTag": -1, "expectCode": 99999},
					// Row 2 does NOT specify sexTag -> MUST fall back to Config sexTag=1 (NOT leaked -1!) and override height=-0.1 -> 16014 PASSES!
					{"caseName": "row2_no_leak_pass", "height": -0.1, "expectCode": 16014},
				}).
				Validate().
				AssertEqual("$.code", "$expectCode").
				ContinueOnError(),

			fox.NewStep("cleanup").POST("/cleanup"),
		},
	}
	r2 := fox.NewRunner(nil).WithEnv("sit").WithOutput(io.Discard).WithHTTPClient(client)
	err = r2.Run(tcOverrideAndContinue)
	if err == nil || fox.KindOf(err) != fox.ErrAssertion {
		t.Fatalf("expected ErrAssertion when row 1 fails under ContinueOnError, got %v", err)
	}
	if saveCalls.Load() != 2 || cleanupCalls.Load() != 1 {
		t.Fatalf("expected both rows (2) and cleanup (1) to execute under ContinueOnError, got save=%d cleanup=%d", saveCalls.Load(), cleanupCalls.Load())
	}
	subSteps := r2.LastReport().Cases[0].Steps[1].SubCase.Steps
	if len(subSteps) != 2 || subSteps[0].State != "failed" || subSteps[1].State != "passed" {
		t.Fatalf("expected row1=failed and row2=passed (no variable leakage), got %+v", subSteps)
	}

	// 3. Without ContinueOnError: stops immediately after failing row 1.
	saveCalls.Store(0)
	tcStop := &fox.TestCase{
		Config: fox.NewConfig("stop_on_row1").SetBaseURL("https://mock.invalid"),
		TestSteps: []fox.IStep{
			fox.NewStep("login").POST("/login").WithJSON(map[string]any{"tel": "13800000001"}).
				Extract().WithJSONPath("$.data.token", "token"),
			fox.NewStep("save").POST("/save").WithHeader("X-Token", "$token").
				WithJSON(map[string]any{"sex_tag": -1, "height": 170}).
				WithParameters([]map[string]any{
					{"name": "r1", "expectCode": 99999},
					{"name": "r2", "expectCode": 16012},
				}).
				Validate().AssertEqual("$.code", "$expectCode"),
		},
	}
	if err := fox.NewRunner(nil).WithEnv("sit").WithOutput(io.Discard).WithHTTPClient(client).Run(tcStop); err == nil || saveCalls.Load() != 1 {
		t.Fatalf("expected stop after row 1 when ContinueOnError is not set, got saveCalls=%d err=%v", saveCalls.Load(), err)
	}

	// 4. Case-level Config.WithParameters (re-runs login per row + resolves JSONPath from data.json).
	ws := t.TempDir()
	_ = os.MkdirAll(filepath.Join(ws, "config", "sit"), 0o755)
	_ = os.WriteFile(filepath.Join(ws, "config", "sit", "data.json"), []byte(`{"accounts":{"u1":"1380001","u2":"1380002"}}`), 0o600)
	loginCalls.Store(0)
	saveCalls.Store(0)
	tcCaseParams := &fox.TestCase{
		Config: fox.NewConfig("case_level_params").
			SetBaseURL("https://mock.invalid").
			WithDataFile("config/{env}/data.json").
			WithParameters(map[string][][]any{
				"caseName-tel-sexTag": {
					{"acct1", "$.accounts.u1", 1},
					{"acct2", "$.accounts.u2", 2},
				},
			}),
		TestSteps: []fox.IStep{
			fox.NewStep("login").POST("/login").WithJSON(map[string]any{"tel": "$tel"}).
				Extract().WithJSONPath("$.data.token", "token"),
			fox.NewStep("save").POST("/save").WithHeader("X-Token", "$token").
				WithJSON(map[string]any{"sex_tag": "$sexTag", "height": 170}).
				Validate().AssertEqual("$.code", 0),
		},
	}
	rCase := fox.NewRunner(nil).WithEnv("sit").WithWorkDir(ws).WithOutput(io.Discard).WithHTTPClient(client)
	if err := rCase.Run(tcCaseParams); err != nil {
		t.Fatalf("Config.WithParameters failed: %v", err)
	}
	if loginCalls.Load() != 2 || saveCalls.Load() != 2 || len(rCase.LastReport().Cases) != 2 {
		t.Fatalf("expected 2 full case runs (login=2 save=2), got login=%d save=%d cases=%d", loginCalls.Load(), saveCalls.Load(), len(rCase.LastReport().Cases))
	}

	// 5. YAML step-level compact parameters + continue_on_error + catalog scanning (no false external inputs).
	yamlCaseDir := filepath.Join(ws, "testcase", "demo")
	_ = os.MkdirAll(yamlCaseDir, 0o755)
	yamlPath := filepath.Join(yamlCaseDir, "step_params.yaml")
	yamlContent := `config:
  id: DEMO_step_params_yaml
  name: YAML步骤级参数化
  base_url: https://mock.invalid
teststeps:
  - name: login
    request:
      method: POST
      url: /login
      json:
        tel: "13800009999"
    extract:
      token: $.data.token
  - name: save-$caseName
    parameters:
      caseName-sexTag-height-expectCode:
        - ["bad_sex", -1, 170.5, 16012]
        - ["bad_height", 1, 1001, 16014]
    continue_on_error: true
    request:
      method: POST
      url: /save
      headers:
        X-Token: "$token"
      json:
        sex_tag: "$sexTag"
        height: "$height"
    validate:
      - eq: ["$.code", "$expectCode"]
`
	if err := os.WriteFile(yamlPath, []byte(yamlContent), 0o644); err != nil {
		t.Fatal(err)
	}
	goCaseSrc := `package demo
import "github.com/eastsheen-dev/fox-runner/fox"
func NewDemoGoParams() *fox.TestCase {
	return &fox.TestCase{
		Config: fox.NewConfig("Go步骤级参数化").WithID("DEMO_step_params_go"),
		TestSteps: []fox.IStep{
			fox.NewStep("save-$caseName").POST("/save").
				WithJSON(map[string]any{"sex_tag": "$sexTag"}).
				WithParameters(map[string][][]any{
					"caseName-sexTag-expectCode": {{"bad_sex", -1, 16012}},
				}).
				Validate().AssertEqual("$.code", "$expectCode"),
		},
	}
}
`
	if err := os.WriteFile(filepath.Join(yamlCaseDir, "go_params_case.go"), []byte(goCaseSrc), 0o644); err != nil {
		t.Fatal(err)
	}

	loadedYAML, err := fox.LoadTestCaseFile(yamlPath)
	if err != nil {
		t.Fatalf("LoadTestCaseFile step_params.yaml: %v", err)
	}
	loginCalls.Store(0)
	saveCalls.Store(0)
	if err := fox.NewRunner(nil).WithEnv("sit").WithWorkDir(yamlCaseDir).WithOutput(io.Discard).WithHTTPClient(client).Run(loadedYAML); err != nil {
		t.Fatalf("run YAML step parameters failed: %v", err)
	}
	if loginCalls.Load() != 1 || saveCalls.Load() != 2 {
		t.Fatalf("YAML step parameters expected login=1 save=2, got login=%d save=%d", loginCalls.Load(), saveCalls.Load())
	}

	cat, err := catalog.ScanEntrypoints(filepath.Join(ws, "testcase"), catalog.CatalogOptions{ModulePath: "example.invalid/runner"})
	if err != nil {
		t.Fatalf("ScanEntrypoints: %v", err)
	}
	if len(cat.Interfaces) != 2 {
		t.Fatalf("expected 2 catalog interfaces, got %d", len(cat.Interfaces))
	}
	for _, it := range cat.Interfaces {
		if len(it.Inputs) != 0 {
			t.Fatalf("interface %s should have 0 external inputs (parameter columns are local), got %+v", it.InterfaceID, it.Inputs)
		}
	}

	// 6. Strict ErrConfig validation on empty / mismatched / duplicate parameter specs.
	badInputs := []any{
		nil,
		[]map[string]any{},
		[]fox.ParameterRow{},
		map[string][][]any{},
		map[string][][]any{"a-b": {}},
		map[string][][]any{"a-b": {{1}}}, // 1 col instead of 2
		map[string][][]any{"caseName-x": {{"dup", 1}, {"dup", 2}}},
	}
	for idx, bad := range badInputs {
		badTC := &fox.TestCase{
			Config: fox.NewConfig("bad").SetBaseURL("https://mock.invalid"),
			TestSteps: []fox.IStep{
				fox.NewStep("s").GET("/cleanup").WithParameters(bad),
			},
		}
		bErr := fox.NewRunner(nil).WithEnv("sit").WithOutput(io.Discard).WithHTTPClient(client).Run(badTC)
		if bErr == nil || fox.KindOf(bErr) != fox.ErrConfig {
			t.Fatalf("bad input #%d (%#v): expected ErrConfig, got %v", idx, bad, bErr)
		}
	}
}

func TestWithParametersReviewEdgeCases(t *testing.T) {
	// 1. Multi-key Cartesian ParametersFromTable with caseName column (M1).
	rows, err := fox.ParametersFromTable(map[string][][]any{
		"caseName-sexTag": {{"bad_sex", -1}},
		"lang":            {{"zh"}, {"en"}},
	})
	if err != nil {
		t.Fatalf("ParametersFromTable multi-key with caseName: %v", err)
	}
	if len(rows) != 2 || rows[0].Name != "bad_sex_lang=zh" || rows[1].Name != "bad_sex_lang=en" {
		t.Fatalf("unexpected Cartesian row names: %+v", rows)
	}

	// 2. CSV caseName column + {env} file path expansion + Scheme A ancestor lookup without WorkDir (M2 + L2).
	ws := t.TempDir()
	appDir := filepath.Join(ws, "testcase", "shop", "app")
	userDir := filepath.Join(appDir, "user")
	if err := os.MkdirAll(filepath.Join(appDir, "config", "sit"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(appDir, "data"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(userDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws, "go.mod"), []byte("module example.invalid/runner\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	csvContent := "caseName,code\ncsv_a,101\ncsv_b,102\n"
	if err := os.WriteFile(filepath.Join(appDir, "config", "sit", "rows.csv"), []byte(csvContent), 0o644); err != nil {
		t.Fatal(err)
	}
	jsonRows := `[{"caseName":"anc_1","code":201}]`
	if err := os.WriteFile(filepath.Join(appDir, "data", "rows.json"), []byte(jsonRows), 0o644); err != nil {
		t.Fatal(err)
	}

	var seenCodes []string
	client := &http.Client{
		Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
			seenCodes = append(seenCodes, r.URL.Query().Get("code"))
			return memResp(200, `{"code":0}`, nil), nil
		}),
	}

	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(userDir); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chdir(origWD) }()

	fileTC := &fox.TestCase{
		Config: fox.NewConfig("文件参数化与祖先查找").
			SetBaseURL("https://mock.invalid").
			WithParameters("config/{env}/rows.csv"),
		TestSteps: []fox.IStep{
			fox.NewStep("req-$caseName").GET("/ping").WithParams(map[string]any{"code": "$code"}),
			fox.NewStep("anc-$caseName").GET("/ping").WithParams(map[string]any{"code": "$code"}).WithParameters("data/rows.json"),
		},
	}
	// Run without WithWorkDir to verify os.Getwd() + Scheme A ancestor lookup + {env} expansion.
	if err := fox.NewRunner(nil).WithEnv("sit").WithOutput(io.Discard).WithHTTPClient(client).Run(fileTC); err != nil {
		t.Fatalf("file-based WithParameters without WorkDir failed: %v", err)
	}
	if got := strings.Join(seenCodes, ","); got != "101,201,102,201" {
		t.Fatalf("unexpected file parameter execution sequence: %s", got)
	}

	// 3. Context cancellation after ContinueOnError row assertion failure must report ErrCancelled (M3).
	ctx, cancel := context.WithCancel(context.Background())
	var rowHit atomic.Int32
	cancelClient := &http.Client{
		Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
			if rowHit.Add(1) == 2 {
				cancel()
				return nil, ctx.Err()
			}
			return memResp(200, `{"code":999}`, nil), nil
		}),
	}
	cancelTC := &fox.TestCase{
		Config: fox.NewConfig("取消优先于断言失败").SetBaseURL("https://mock.invalid"),
		TestSteps: []fox.IStep{
			fox.NewStep("s-$caseName").
				GET("/check").
				WithParameters(map[string][][]any{
					"caseName-expect": {{"r1_fail", 0}, {"r2_cancel", 0}, {"r3_skip", 0}},
				}).
				ContinueOnError().
				Validate().
				AssertEqual("$.code", "$expect"),
		},
	}
	cRunner := fox.NewRunner(nil).WithEnv("sit").WithOutput(io.Discard).WithHTTPClient(cancelClient)
	cErr := cRunner.RunContext(ctx, cancelTC)
	if fox.KindOf(cErr) != fox.ErrCancelled {
		t.Fatalf("expected ErrCancelled after ContinueOnError assertion fail + cancel, got kind=%s err=%v", fox.KindOf(cErr), cErr)
	}
	if rep := cRunner.LastReport(); rep == nil || rep.Complete == nil || *rep.Complete || rep.Cases[0].State != "cancelled" {
		t.Fatalf("expected incomplete cancelled report, got %+v", cRunner.LastReport())
	}

	// 4. CallRefCase rejects subTC.Config.WithParameters with ErrConfig, while step-level CallRefCase.WithParameters.Export works (M4).
	subBad := &fox.TestCase{
		Config: fox.NewConfig("sub_bad").AsSubCase().WithParameters(map[string][]any{"x": {1, 2}}),
		TestSteps: []fox.IStep{
			fox.NewStep("sub").GET("/ping"),
		},
	}
	parentBad := &fox.TestCase{
		Config: fox.NewConfig("parent_bad").SetBaseURL("https://mock.invalid"),
		TestSteps: []fox.IStep{
			fox.NewStep("call").CallRefCase(subBad),
		},
	}
	if pErr := fox.NewRunner(nil).WithEnv("sit").WithOutput(io.Discard).WithHTTPClient(client).Run(parentBad); fox.KindOf(pErr) != fox.ErrConfig {
		t.Fatalf("expected ErrConfig when CallRefCase target has Config.WithParameters, got %v", pErr)
	}

	subGood := &fox.TestCase{
		Config: fox.NewConfig("sub_good").AsSubCase().RequireVars("code").ExportVars("lastEcho"),
		TestSteps: []fox.IStep{
			fox.NewStep("sub").GET("/ping").WithParams(map[string]any{"code": "$code"}).
				Extract().WithStatusCode("lastEcho"),
		},
	}
	parentGood := &fox.TestCase{
		Config: fox.NewConfig("parent_good").SetBaseURL("https://mock.invalid"),
		TestSteps: []fox.IStep{
			fox.NewStep("call-$caseName").
				CallRefCase(subGood).
				WithParameters(map[string][][]any{"caseName-code": {{"c1", "301"}, {"c2", "302"}}}).
				Export("lastEcho"),
			fox.NewStep("verify-export").GET("/ping").WithParams(map[string]any{"code": "$lastEcho"}),
		},
	}
	seenCodes = nil
	if err := fox.NewRunner(nil).WithEnv("sit").WithOutput(io.Discard).WithHTTPClient(client).Run(parentGood); err != nil {
		t.Fatalf("parameterized CallRefCase with Export failed: %v", err)
	}
	if got := strings.Join(seenCodes, ","); got != "301,302,200" {
		t.Fatalf("unexpected parameterized CallRefCase sequence: %s", got)
	}

	// 5. Catalog AST scanning: cross-package step helpers (.Export) + direct map[string]map[string]any in WithParameters (H1 + L1).
	helperSrc := `package app
import "github.com/eastsheen-dev/fox-runner/fox"
func NewLoginSub() *fox.TestCase {
	return &fox.TestCase{
		Config: fox.NewConfig("login").WithID("SUB_login").AsSubCase().ExportVars("token"),
		TestSteps: []fox.IStep{fox.NewStep("l").POST("/login").Extract().WithJSONPath("$.token", "token")},
	}
}
func StepLogin(tel string) *fox.RefCaseStep {
	return fox.NewStep("login").CallRefCase(NewLoginSub()).WithVariables(map[string]any{"tel": tel}).Export("token")
}
func StepLoginDefault() *fox.RefCaseStep {
	return StepLogin("13800000000")
}
`
	callerSrc := `package user
import (
	"github.com/eastsheen-dev/fox-runner/fox"
	app "example.invalid/runner/testcase/shop/app"
)
func NewUserCase() *fox.TestCase {
	return &fox.TestCase{
		Config: fox.NewConfig("user").WithID("USER_case"),
		TestSteps: []fox.IStep{
			app.StepLoginDefault(),
			fox.NewStep("save").POST("/save").
				WithHeader("X-Token", "$token").
				WithJSON(map[string]any{"age": "$age"}).
				WithParameters(map[string]map[string]any{
					"r1": {"age": 18},
				}),
		},
	}
}
`
	if err := os.WriteFile(filepath.Join(appDir, "helper.go"), []byte(helperSrc), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(userDir, "user_case.go"), []byte(callerSrc), 0o644); err != nil {
		t.Fatal(err)
	}
	cat, err := catalog.ScanEntrypoints(filepath.Join(ws, "testcase"), catalog.CatalogOptions{ModulePath: "example.invalid/runner"})
	if err != nil {
		t.Fatalf("ScanEntrypoints helper export test: %v", err)
	}
	foundUser := false
	for _, it := range cat.Interfaces {
		if it.InterfaceID == "USER_case" {
			foundUser = true
			if len(it.Inputs) != 0 {
				t.Fatalf("USER_case should have 0 external inputs (token exported by transitive step helper, age from keyed map parameters), got %+v", it.Inputs)
			}
		}
	}
	if !foundUser {
		t.Fatalf("USER_case not found in catalog")
	}
}
