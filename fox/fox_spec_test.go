package fox_test

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/eastsheen-dev/fox-runner/fox"
	"github.com/eastsheen-dev/fox-runner/fox/catalog"
)

func TestFoxAssertNotExistsEmptyAndNotEmpty(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return jsonHTTPResponse(200, `{
			"code": 1001,
			"msg": "invalid vcode",
			"data": {
				"emptyStr": "",
				"emptyList": [],
				"emptyObj": {},
				"nullVal": null,
				"nonEmpty": "abc"
			}
		}`), nil
	})}

	// Passing case for not_exists, empty, and not_empty.
	passTC := &fox.TestCase{
		Config: fox.NewConfig("assertions-pass").SetBaseURL("https://sit.example.invalid"),
		TestSteps: []fox.IStep{
			fox.NewStep("check").
				GET("/check").
				Validate().
				AssertNotExists("body.data.token", "token field absent").
				AssertEmpty("body.data.emptyStr", "empty string").
				AssertEmpty("body.data.emptyList", "empty slice").
				AssertEmpty("body.data.emptyObj", "empty object").
				AssertEmpty("body.data.nullVal", "null value").
				AssertNotEmpty("body.data.nonEmpty", "non-empty string"),
		},
	}
	if err := fox.NewRunner(t).AllowWithoutEnv().WithHTTPClient(client).Run(passTC); err != nil {
		t.Fatalf("expected not_exists/empty/not_empty assertions to pass: %v", err)
	}

	// Empty string MUST FAIL not_exists (strictly checks field absence, while empty handles "").
	failNotExistsTC := &fox.TestCase{
		Config: fox.NewConfig("not-exists-must-fail-on-empty-str").SetBaseURL("https://sit.example.invalid"),
		TestSteps: []fox.IStep{
			fox.NewStep("check").
				GET("/check").
				Validate().
				AssertNotExists("body.data.emptyStr"),
		},
	}
	if err := fox.NewRunner(t).AllowWithoutEnv().WithHTTPClient(client).Run(failNotExistsTC); err == nil {
		t.Fatal("expected AssertNotExists to fail when field exists with empty string")
	}

	// Absent field MUST FAIL empty (only checks existing empty values).
	failEmptyMissingTC := &fox.TestCase{
		Config: fox.NewConfig("empty-must-fail-on-missing").SetBaseURL("https://sit.example.invalid"),
		TestSteps: []fox.IStep{
			fox.NewStep("check").
				GET("/check").
				Validate().
				AssertEmpty("body.data.missing"),
		},
	}
	if err := fox.NewRunner(t).AllowWithoutEnv().WithHTTPClient(client).Run(failEmptyMissingTC); err == nil {
		t.Fatal("expected AssertEmpty to fail when selector is absent")
	}
}

func TestFoxDeclarativeYAMLAndJSONExecution(t *testing.T) {
	// Setup Scheme A temp directory:
	//   <root>/go.mod
	//   <root>/testcase/envs.json
	//   <root>/testcase/shop/app/config/sit/{config.json,data.json}
	//   <root>/testcase/shop/app/data/order.json
	//   <root>/testcase/shop/app/login/{login_sub.json,validation.yaml,flow.yaml,rows.json}
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("module example.invalid/decl\n\ngo 1.24\n"), 0600); err != nil {
		t.Fatal(err)
	}
	tcRoot := filepath.Join(root, "testcase")
	appDir := filepath.Join(tcRoot, "shop", "app")
	loginDir := filepath.Join(appDir, "login")
	for _, d := range []string{
		filepath.Join(appDir, "config", "sit"),
		filepath.Join(appDir, "data"),
		loginDir,
	} {
		if err := os.MkdirAll(d, 0750); err != nil {
			t.Fatal(err)
		}
	}

	if err := os.WriteFile(filepath.Join(tcRoot, "envs.json"), []byte(`{"defaultEnvs":["sit","sit2"]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(appDir, "config", "sit", "config.json"), []byte(`{"base_url":"https://sit.decl.invalid"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(appDir, "config", "sit", "data.json"), []byte(`{"accounts":{"positive":{"tel":"18900001111","vcode":"111111"}}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(appDir, "data", "order.json"), []byte(`{"data":{"created_at":"${timestamp_ms()}","note":"$note"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	// Non-case JSON file in login/ must be ignored by IsDeclarativeCaseFile & ScanEntrypoints!
	if err := os.WriteFile(filepath.Join(loginDir, "rows.json"), []byte(`[{"name":"row1","tel":"138"}]`), 0600); err != nil {
		t.Fatal(err)
	}

	// Register a Go sub-case to test YAML -> Go cross-format CallRefCase.
	fox.ReplaceSubCase("GO_sub_login_helper", func() fox.ITestCase {
		return &fox.TestCase{
			Config: fox.NewConfig("GO_sub_login_helper").AsSubCase().ExportVars("goTok"),
			TestSteps: []fox.IStep{
				fox.NewStep("go-login").
					POST("/shop/app/go_login").
					Extract().WithJSONPath("$.data.token", "goTok").
					Validate().AssertEqual("status_code", 200),
			},
		}
	})

	// 1. JSON declarative sub-case.
	subJSON := `{
  "config": {
    "id": "YAML_sub_login",
    "name": "YAML_sub_login-JSON登录子用例",
    "sub_case": true,
    "export": ["declToken"]
  },
  "teststeps": [
    {
      "name": "sub-login",
      "request": {
        "method": "POST",
        "url": "/shop/app/login_by_tel",
        "json": {"tel": "$positiveTel", "vcode": "$positiveVcode"}
      },
      "extract": {"declToken": "$.data.token"},
      "validate": [
        {"eq": ["status_code", 200]},
        {"not_empty": "body.data.token"}
      ]
    }
  ]
}`
	if err := os.WriteFile(filepath.Join(loginDir, "login_sub.json"), []byte(subJSON), 0600); err != nil {
		t.Fatal(err)
	}

	// 2. Parameterized YAML case with ContinueOnError (row 1 intentionally fails assertion, row 2 must still run).
	valYAML := `
config:
  id: SHOP_yaml_validation
  name: SHOP_yaml_validation-参数化校验
  tags: [shop, app, validation]
  variables:
    positiveTel: "${JSON($.accounts.positive.tel)}"
    positiveVcode: "${JSON($.accounts.positive.vcode)}"

parameters:
  - { name: row_empty_tel, tel: "", vcode: "$positiveVcode" }
  - { name: row_bad_code, tel: "$positiveTel", vcode: "000000" }

teststeps:
  - name: "${name}"
    request:
      method: POST
      url: /shop/app/login_by_tel
      json:
        data: { tel: "$tel", vcode: "$vcode" }
    validate:
      - eq: [status_code, 200, "HTTP 200"]
      - ne: [body.code, 0, "业务码非0"]
      - not_exists: [body.data.token, "不应返回token"]
`
	valPath := filepath.Join(loginDir, "validation.yaml")
	if err := os.WriteFile(valPath, []byte(valYAML), 0600); err != nil {
		t.Fatal(err)
	}

	// 3. Flow YAML referencing both Go sub-case & JSON sub-case + shared data/order.json template.
	flowYAML := `
config:
  id: SHOP_yaml_flow
  name: SHOP_yaml_flow-跨格式复用集合
  tags: [shop, app, positive]
  variables:
    positiveTel: "${JSON($.accounts.positive.tel)}"
    positiveVcode: "${JSON($.accounts.positive.vcode)}"
    note: from-yaml

teststeps:
  - name: call-json-subcase
    testcase: login_sub.json
    export: [declToken]

  - name: call-go-subcase
    testcase: GO_sub_login_helper
    export: [goTok]

  - name: save-order
    request:
      method: POST
      url: /shop/app/save_user_order
      headers:
        X-Decl-Token: "$declToken"
        X-Go-Token: "$goTok"
      json_file: data/order.json
    validate:
      - eq: [status_code, 200]
      - eq: [body.code, 0]
`
	flowPath := filepath.Join(loginDir, "flow.yaml")
	if err := os.WriteFile(flowPath, []byte(flowYAML), 0600); err != nil {
		t.Fatal(err)
	}

	// Verify IsDeclarativeCaseFile distinguishes cases vs plain data files.
	if ok, err := fox.IsDeclarativeCaseFile(filepath.Join(loginDir, "rows.json")); err != nil || ok {
		t.Fatalf("rows.json must not be detected as declarative case (ok=%v err=%v)", ok, err)
	}
	if ok, err := fox.IsDeclarativeCaseFile(valPath); err != nil || !ok {
		t.Fatalf("validation.yaml must be detected as declarative case (ok=%v err=%v)", ok, err)
	}

	var calls atomic.Int32
	var gotDeclTok, gotGoTok, gotNote string
	var gotCreatedAt json.Number
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "sit.decl.invalid" {
			t.Fatalf("expected auto-attached sit.decl.invalid host, got %q", req.URL.Host)
		}
		calls.Add(1)
		switch req.URL.Path {
		case "/shop/app/login_by_tel":
			raw, _ := io.ReadAll(req.Body)
			var payload map[string]any
			_ = json.Unmarshal(raw, &payload)
			if dataObj, ok := payload["data"].(map[string]any); ok {
				if dataObj["tel"] == "" {
					// Simulate row 1 failing assertion when tel=="" so ContinueOnError must still run row 2.
					if req.Header.Get("X-Force-Row1-Fail") == "1" {
						return jsonHTTPResponse(200, `{"code":0,"msg":"unexpected pass"}`), nil
					}
					return jsonHTTPResponse(200, `{"code":1001,"msg":"tel empty"}`), nil
				}
				return jsonHTTPResponse(200, `{"code":1002,"msg":"bad vcode"}`), nil
			}
			// JSON sub-case login returns token
			return jsonHTTPResponse(200, `{"code":0,"data":{"token":"tok-from-json"}}`), nil
		case "/shop/app/go_login":
			return jsonHTTPResponse(200, `{"code":0,"data":{"token":"tok-from-go"}}`), nil
		case "/shop/app/save_user_order":
			gotDeclTok = req.Header.Get("X-Decl-Token")
			gotGoTok = req.Header.Get("X-Go-Token")
			raw, _ := io.ReadAll(req.Body)
			dec := json.NewDecoder(strings.NewReader(string(raw)))
			dec.UseNumber()
			var body map[string]any
			_ = dec.Decode(&body)
			dataObj := body["data"].(map[string]any)
			gotNote, _ = dataObj["note"].(string)
			gotCreatedAt, _ = dataObj["created_at"].(json.Number)
			return jsonHTTPResponse(200, `{"code":0}`), nil
		default:
			return jsonHTTPResponse(404, `{}`), nil
		}
	})}

	// Run parameterized YAML via Runner.RunFile.
	r := fox.NewRunner(t).WithEnv("sit").WithHTTPClient(client)
	if err := r.RunFile(valPath); err != nil {
		t.Fatalf("RunFile(validation.yaml) failed: %v", err)
	}
	if calls.Load() != 2 {
		t.Fatalf("expected 2 parameterized requests, got %d", calls.Load())
	}
	rep := r.LastReport()
	if rep == nil || len(rep.Cases) != 2 {
		t.Fatalf("expected 2 per-row CaseReports for case-level YAML parameters, got %+v", rep)
	}
	if len(rep.Cases[0].Steps) != 1 || rep.Cases[0].Steps[0].Name != "row_empty_tel" ||
		len(rep.Cases[1].Steps) != 1 || rep.Cases[1].Steps[0].Name != "row_bad_code" {
		t.Fatalf("expected resolved dynamic step names per row CaseReport, got %+v", rep.Cases)
	}

	// Verify ContinueOnError when row 1 genuinely fails assertion: row 2 MUST still run, and overall run fails.
	failRow1YAML := `
config:
  id: SHOP_yaml_fail_row1_continue
parameters:
  - { name: row1_fail, tel: "", vcode: "111111" }
  - { name: row2_pass, tel: "18900001111", vcode: "000000" }
teststeps:
  - name: "${name}"
    request:
      method: POST
      url: https://sit.decl.invalid/shop/app/login_by_tel
      headers:
        X-Force-Row1-Fail: "1"
      json:
        data: { tel: "$tel", vcode: "$vcode" }
    validate:
      - eq: [status_code, 200]
      - ne: [body.code, 0, "业务码非0"]
`
	calls.Store(0)
	failRow1TC, err := fox.LoadTestCaseBytes([]byte(failRow1YAML), "yaml", filepath.Join(loginDir, "fail_row1.yaml"))
	if err != nil {
		t.Fatalf("LoadTestCaseBytes fail_row1: %v", err)
	}
	contRunner := fox.NewRunner(t).WithEnv("sit").WithWorkDir(loginDir).WithHTTPClient(client)
	contErr := contRunner.Run(failRow1TC)
	if contErr == nil {
		t.Fatal("expected overall error when row 1 failed assertion")
	}
	if calls.Load() != 2 {
		t.Fatalf("expected ContinueOnError to execute row 2 after row 1 failed, calls=%d err=%v", calls.Load(), contErr)
	}
	contCases := contRunner.LastReport().Cases
	if len(contCases) != 2 || contCases[0].State != "failed" || contCases[1].State != "passed" {
		t.Fatalf("expected row1=failed and row2=passed CaseReports, got %+v", contCases)
	}

	// Run cross-format flow YAML.
	if err := fox.NewRunner(t).WithEnv("sit").WithHTTPClient(client).RunFile(flowPath); err != nil {
		t.Fatalf("RunFile(flow.yaml) failed: %v", err)
	}
	if gotDeclTok != "tok-from-json" || gotGoTok != "tok-from-go" || gotNote != "from-yaml" {
		t.Fatalf("flow mismatch: declTok=%q goTok=%q note=%q", gotDeclTok, gotGoTok, gotNote)
	}
	if ms, err := gotCreatedAt.Int64(); err != nil || ms <= 0 {
		t.Fatalf("expected timestamp_ms int64 in data/order.json, got %T (%#v)", gotCreatedAt, gotCreatedAt)
	}

	// Explicit config_file / data_file must override auto-attached defaults.
	customCfgPath := filepath.Join(loginDir, "custom_cfg.json")
	if err := os.WriteFile(customCfgPath, []byte(`{"base_url":"https://override.decl.invalid"}`), 0600); err != nil {
		t.Fatal(err)
	}
	overrideYAML := `
config:
  id: override_cfg_case
  config_file: custom_cfg.json
teststeps:
  - name: ping
    request:
      method: GET
      url: /ping
    validate:
      - eq: [status_code, 200]
`
	overrideHost := ""
	overrideClient := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		overrideHost = req.URL.Host
		return jsonHTTPResponse(200, `{}`), nil
	})}
	overrideFile := filepath.Join(loginDir, "override.yaml")
	if err := os.WriteFile(overrideFile, []byte(overrideYAML), 0600); err != nil {
		t.Fatal(err)
	}
	if err := fox.NewRunner(t).WithEnv("sit").WithHTTPClient(overrideClient).RunFile(overrideFile); err != nil {
		t.Fatalf("override config_file run failed: %v", err)
	}
	if overrideHost != "override.decl.invalid" {
		t.Fatalf("explicit config_file did not override default config/{env}/config.json: %q", overrideHost)
	}

	// Test ScanEntrypoints & MarshalRegisterGo on mixed YAML + JSON directory:
	// - JSON & YAML top-level cases get Case_* wrapper functions in zz_register_gen.go
	// - fox.entrypoints.json preserves strict 9-key whitelist and .go scriptEntry.path!
	m, err := catalog.ScanEntrypoints(tcRoot, catalog.CatalogOptions{})
	if err != nil {
		t.Fatalf("ScanEntrypoints failed on declarative files: %v", err)
	}
	if len(m.Interfaces) != 4 {
		t.Fatalf("expected 4 interfaces (1 subcase + 3 top-level), got %d: %+v", len(m.Interfaces), m.Interfaces)
	}
	for _, it := range m.Interfaces {
		if it.ScriptEntry.Path != "zz_register_gen.go" || !strings.HasPrefix(it.ScriptEntry.Function, "Case_") {
			t.Fatalf(".go scriptEntry wrapper mismatch: %+v", it)
		}
	}
	regBytes, err := m.MarshalRegisterGo("example.invalid/decl", "testcase")
	if err != nil {
		t.Fatalf("MarshalRegisterGo failed: %v", err)
	}
	regSrc := string(regBytes)
	if !strings.Contains(regSrc, `fox.RegisterSubCaseE("YAML_sub_login"`) ||
		!strings.Contains(regSrc, `func Case_SHOP_yaml_flow() *fox.TestCase`) ||
		!strings.Contains(regSrc, `fox.MustLoadTestCaseFile("testcase/shop/app/login/validation.yaml")`) {
		t.Fatalf("unexpected generated zz_register_gen.go:\n%s", regSrc)
	}
}

func TestFoxDeclarativeStrictErrors(t *testing.T) {
	// Unknown field typo in YAML must fail strictly with field name.
	badTypoYAML := `
config:
  name: typo-case
teststeps:
  - name: step1
    request:
      method: GET
      url: /ping
    validte:
      - eq: [status_code, 200]
`
	if _, err := fox.LoadTestCaseBytes([]byte(badTypoYAML), "yaml", "typo.yaml"); err == nil || !strings.Contains(err.Error(), "validte") {
		t.Fatalf("expected strict YAML unknown field error mentioning `validte`, got %v", err)
	}

	// Unknown field typo in JSON must fail strictly.
	badTypoJSON := `{"config":{"name":"j"},"teststeps":[{"name":"s","request":{"method":"GET","url":"/x"},"validte":[]}]}`
	if _, err := fox.LoadTestCaseBytes([]byte(badTypoJSON), "json", "typo.json"); err == nil || !strings.Contains(err.Error(), "validte") {
		t.Fatalf("expected strict JSON unknown field error mentioning `validte`, got %v", err)
	}

	// Unknown validate operator must fail strictly.
	badOpYAML := `
config:
  name: bad-op
teststeps:
  - name: s
    request:
      method: GET
      url: /ping
    validate:
      - unknown_op: [status_code, 200]
`
	if _, err := fox.LoadTestCaseBytes([]byte(badOpYAML), "yaml", ""); err == nil || !strings.Contains(err.Error(), "unknown_op") {
		t.Fatalf("expected unknown validate operator error, got %v", err)
	}
}
