package fox_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/eastsheen-dev/fox-runner/fox"
)

func assertValidSafeReportV1(t *testing.T, raw []byte) {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("invalid safe-report/v1 JSON: %v", err)
	}
	if doc["schema"] != "fox.safe-report/v1" {
		t.Fatalf("unexpected schema: %v", doc["schema"])
	}
	for _, key := range []string{"runId", "requestHash", "scope", "state", "collections", "sourceMode", "observedSource", "observedProfile", "cancellation", "classification"} {
		if _, ok := doc[key]; !ok {
			t.Fatalf("missing required safe-report/v1 key %q", key)
		}
	}
	mode, _ := doc["sourceMode"].(string)
	switch mode {
	case "local_development":
		if doc["frozenInputs"] == nil || doc["localIdentity"] == nil {
			t.Fatalf("local_development mode requires non-null frozenInputs and localIdentity")
		}
	case "platform_approved":
		scope, _ := doc["scope"].(map[string]any)
		for _, k := range []string{"tenantId", "projectId", "businessModuleId"} {
			if s, _ := scope[k].(string); s == "" {
				t.Fatalf("platform_approved mode requires scope.%s", k)
			}
		}
	default:
		t.Fatalf("unexpected sourceMode: %q", mode)
	}
	colls, _ := doc["collections"].([]any)
	if len(colls) == 0 {
		t.Fatalf("safe-report/v1 must have at least one collection")
	}
	c0, _ := colls[0].(map[string]any)
	ifaces, _ := c0["interfaces"].([]any)
	if len(ifaces) == 0 {
		t.Fatalf("safe-report/v1 collection must have at least one interface")
	}
	for _, rawIf := range ifaces {
		iface, _ := rawIf.(map[string]any)
		reqs, _ := iface["requests"].([]any)
		for _, rawReq := range reqs {
			req, _ := rawReq.(map[string]any)
			if req["writeState"] != "complete" {
				t.Fatalf("safe-report/v1 request writeState must be complete, got %v", req["writeState"])
			}
		}
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func jsonHTTPResponse(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Proto:      "HTTP/1.1",
		Header:     http.Header{"Content-Type": []string{"application/json"}, "X-Trace-Id": []string{"trace-001"}},
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

func TestFoxCallRefCaseAndMultiSourceVariables(t *testing.T) {
	dir := t.TempDir()
	sitFile := filepath.Join(dir, "sit.json")
	if err := os.WriteFile(sitFile, []byte(`{
		"base_url": "https://shop-sit.example.invalid",
		"accounts": {"positive": {"tel": "13800138000", "vcode": "654321"}},
		"limits": {"threshold": 13.9, "enabled": true}
	}`), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FOX_TEST_ECHO", "Aliyun Service Inspection")

	var seenRequests []string
	var seenLoginBody map[string]any
	var seenDetailToken string

	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		seenRequests = append(seenRequests, req.Method+" "+req.URL.String())
		raw, _ := io.ReadAll(req.Body)
		switch req.URL.Path {
		case "/shop/app/login_by_tel":
			_ = json.Unmarshal(raw, &seenLoginBody)
			return jsonHTTPResponse(200, `{"code":0,"data":{"token":"tok-abc-123","uid":42}}`), nil
		case "/shop/app/get_user_detail_info":
			seenDetailToken = req.Header.Get("X-Auth-Token")
			return jsonHTTPResponse(200, `{"code":0,"data":{"base_info":{"name":"alice","threshold":13.9},"items":["a","b"]}}`), nil
		default:
			return jsonHTTPResponse(404, `{"code":404}`), nil
		}
	})}

	loginCase := &fox.TestCase{
		Config: fox.NewConfig("SHOP_app_login_by_tel-手机号登录").
			ExportVars("authToken"),
		TestSteps: []fox.IStep{
			fox.NewStep("SHOP_app_login_by_tel").
				POST("/shop/app/login_by_tel").
				WithHeaders(map[string]string{"X-Auth-Token": ""}).
				WithJSON(map[string]any{
					"data": map[string]any{
						"tel":       "$tel",
						"vcode":     "$vcode",
						"threshold": "$threshold",
						"enabled":   "$enabled",
					},
					"echo": "${ENV(FOX_TEST_ECHO)}",
				}).
				Extract().
				WithJSONPath("$.data.token", "authToken").
				WithHeader("X-Trace-Id", "traceId").
				Validate().
				AssertEqual("status_code", 200, "HTTP 200").
				AssertEqual("body.code", 0, "业务码为0").
				AssertTypeMatch("body.data.token", "string", "token为字符串").
				AssertLengthGreaterThan("body.data.token", 0, "token非空"),
		},
	}

	hookOrder := []string{}
	flow := &fox.TestCase{
		Config: fox.NewConfig("SHOP_app_get_user_detail_info-获取个人信息").
			WithDataFile(sitFile).
			SetBaseURL("${JSON($.base_url)}").
			WithVariables(map[string]any{
				"tel":       "${JSON($.accounts.positive.tel)}",
				"vcode":     "${JSON($.accounts.positive.vcode)}",
				"threshold": "${JSON($.limits.threshold)}",
				"enabled":   "${JSON($.limits.enabled)}",
			}),
		TestSteps: []fox.IStep{
			fox.NewStep("前置登录").
				SetupHook(func(ctx *fox.HookContext) error {
					hookOrder = append(hookOrder, "before-login")
					return nil
				}).
				CallRefCase(loginCase).
				Export("authToken"),

			fox.NewStep("SHOP_app_get_user_detail_info").
				POST("/shop/app/get_user_detail_info").
				WithHeaders(map[string]string{"X-Auth-Token": "$authToken"}).
				WithJSON(map[string]any{
					"data": map[string]any{},
					"echo": "${ENV(FOX_TEST_ECHO)}",
				}).
				Validate().
				AssertEqual("status_code", 200, "HTTP 200").
				AssertEqual("body.code", 0, "业务码为0").
				AssertTypeMatch("body.data", "map", "个人信息为对象").
				AssertEqual("$.data.base_info.threshold", 13.9, "保留小数精度").
				AssertContains("$.data.items", "b", "数组包含成员").
				TeardownHook(func(ctx *fox.HookContext) error {
					hookOrder = append(hookOrder, "after-detail")
					return nil
				}),
		},
	}

	reportDir := filepath.Join(dir, "reports")
	var logBuf bytes.Buffer
	runner := fox.NewRunner(t).
		WithEnv("sit").
		WithHTTPClient(client).
		WithOutput(&logBuf).
		WithReportDir(reportDir).
		WithSafeReportOptions(fox.SafeReportOptions{
			CollectionID:     "collection-shop",
			EnvironmentID:    "sit",
			RowID:            "row-positive",
			TenantID:         "tenant-1",
			ProjectID:        "project-1",
			BusinessModuleID: "shop",
		})

	if err := runner.Run(flow); err != nil {
		t.Fatalf("flow failed: %v\nlogs:\n%s", err, logBuf.String())
	}
	if len(seenRequests) != 2 || seenRequests[0] != "POST https://shop-sit.example.invalid/shop/app/login_by_tel" || seenRequests[1] != "POST https://shop-sit.example.invalid/shop/app/get_user_detail_info" {
		t.Fatalf("unexpected requests: %+v", seenRequests)
	}
	if seenDetailToken != "tok-abc-123" {
		t.Fatalf("exported token mismatch: %q", seenDetailToken)
	}
	// Verify native JSON types were preserved when substituting "$threshold" and "$enabled".
	dataObj, _ := seenLoginBody["data"].(map[string]any)
	if dataObj["threshold"] != 13.9 || dataObj["enabled"] != true {
		t.Fatalf("variable type lost in JSON body: %#v", dataObj)
	}
	if strings.Join(hookOrder, ",") != "before-login,after-detail" {
		t.Fatalf("hooks out of order: %v", hookOrder)
	}

	// Verify generated fox.safe-report/v1 passes the bundled contract schema validation!
	rep := runner.LastReport()
	if rep == nil || !rep.Success {
		t.Fatalf("expected successful report: %+v", rep)
	}
	safePath := rep.ArtifactPath(reportDir, ".safe-report.json")
	safeRaw, err := os.ReadFile(safePath)
	if err != nil {
		t.Fatalf("safe-report/v1 not written: %v", err)
	}
	assertValidSafeReportV1(t, safeRaw)
}

func TestFoxPlatformVarPrecedenceAndArbitraryURL(t *testing.T) {
	t.Setenv("TARGET_HOST", "https://from-env.example.invalid")
	var gotURL string
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		gotURL = req.URL.String()
		return jsonHTTPResponse(200, `{"ok":true}`), nil
	})}

	tc := &fox.TestCase{
		Config: fox.NewConfig("arbitrary-url-and-precedence").
			SetBaseURL("${ENV(TARGET_HOST)}"),
		TestSteps: []fox.IStep{
			fox.NewStep("override-full-url").
				GET("https://any-other-host.example.invalid/ping").
				WithParams(map[string]any{"env": "$envTag"}).
				Validate().
				AssertEqual("status_code", 200).
				AssertEqual("$.ok", true),
		},
	}

	r := fox.NewRunner(t).
		AllowWithoutEnv().
		WithPlatformVars(map[string]any{"envTag": "from-platform"}).
		WithHTTPClient(client)
	if err := r.Run(tc); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if gotURL != "https://any-other-host.example.invalid/ping?env=from-platform" {
		t.Fatalf("unexpected url: %s", gotURL)
	}
}

func TestFoxWayBEnvSafetyGuards(t *testing.T) {
	t.Setenv("FOX_ENV", "")

	called := false
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		called = true
		return jsonHTTPResponse(200, `{}`), nil
	})}

	tc := &fox.TestCase{
		Config: fox.NewConfig("guard-check").SetBaseURL("https://example.invalid"),
		TestSteps: []fox.IStep{
			fox.NewStep("get").GET("/health").Validate().AssertEqual("status_code", 200),
		},
	}

	// Without *testing.T and without FOX_ENV -> explicit refusal, 0 HTTP calls.
	if err := fox.NewRunner(nil).WithHTTPClient(client).Run(tc); err == nil {
		t.Fatal("expected refusal when FOX_ENV is unset")
	}
	if called {
		t.Fatal("HTTP request was sent despite missing FOX_ENV")
	}

	// Protected env "pro" without explicit confirmation MUST be refused with 0 HTTP calls.
	if err := fox.NewRunner(nil).WithEnv("pro").WithHTTPClient(client).Run(tc); err == nil {
		t.Fatal("expected refusal when protected env pro lacks explicit confirmation")
	}
	if called {
		t.Fatal("HTTP request was sent to protected env pro despite missing confirmation")
	}

	// Explicitly confirming pro allows execution.
	if err := fox.NewRunner(t).WithEnv("pro").WithConfirmEnv("pro").WithHTTPClient(client).Run(tc); err != nil {
		t.Fatalf("confirmed FOX_ENV=pro should run: %v", err)
	}
	if !called {
		t.Fatal("expected HTTP call when FOX_ENV=pro is explicitly confirmed")
	}
}

func TestFoxAssertionFailureCollectsAllChecks(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return jsonHTTPResponse(200, `{"code":500,"data":"not-an-object"}`), nil
	})}
	tc := &fox.TestCase{
		Config: fox.NewConfig("multi-assert-fail").SetBaseURL("https://example.invalid"),
		TestSteps: []fox.IStep{
			fox.NewStep("check").
				GET("/check").
				Validate().
				AssertEqual("status_code", 200, "HTTP 200").
				AssertEqual("$.code", 0, "业务码为0").
				AssertTypeMatch("$.data", "object", "data为对象"),
		},
	}
	r := fox.NewRunner(t).AllowWithoutEnv().WithHTTPClient(client)
	if err := r.Run(tc); err == nil {
		t.Fatal("expected assertion failure")
	}
	rep := r.LastReport()
	if rep == nil || rep.Success || len(rep.Cases) != 1 || len(rep.Cases[0].Steps) != 1 {
		t.Fatalf("unexpected report: %+v", rep)
	}
	asserts := rep.Cases[0].Steps[0].Assertions
	if len(asserts) != 3 || !asserts[0].Passed || asserts[1].Passed || asserts[2].Passed {
		t.Fatalf("expected all 3 assertions recorded (1 pass, 2 fail): %+v", asserts)
	}
}

func TestFoxConfigFileAndDataFileSeparation(t *testing.T) {
	dir := t.TempDir()
	envDir := filepath.Join(dir, "sit")
	if err := os.MkdirAll(envDir, 0750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(envDir, "config.json"), []byte(`{
		"base_url": "https://sit-api.example.invalid",
		"headers": {"X-Device-ID": "dev-001", "X-App-Version": "2.0.0"},
		"timeout_ms": 15000
	}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(envDir, "data.json"), []byte(`{
		"accounts": {"positive": {"tel": "18900001111", "vcode": "111111"}}
	}`), 0600); err != nil {
		t.Fatal(err)
	}

	var gotHeaders http.Header
	var gotURL string
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		gotURL = req.URL.String()
		gotHeaders = req.Header.Clone()
		return jsonHTTPResponse(200, `{"code":0,"data":{"token":"t1"}}`), nil
	})}

	tc := &fox.TestCase{
		Config: fox.NewConfig("config-data-split").
			WithConfigFile(filepath.Join(dir, "{env}", "config.json")).
			WithDataFile(filepath.Join(dir, "{env}", "data.json")).
			WithVariables(map[string]any{
				"tel":   "${JSON($.accounts.positive.tel)}",
				"vcode": "${JSON($.accounts.positive.vcode)}",
			}),
		TestSteps: []fox.IStep{
			fox.NewStep("login").
				POST("/shop/app/login_by_tel").
				WithHeaders(map[string]string{"X-Auth-Token": ""}).
				WithJSON(map[string]any{"data": map[string]any{"tel": "$tel", "vcode": "$vcode"}}).
				Validate().
				AssertEqual("status_code", 200).
				AssertEqual("body.code", 0),
		},
	}

	if err := fox.NewRunner(t).WithEnv("sit").WithHTTPClient(client).Run(tc); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if gotURL != "https://sit-api.example.invalid/shop/app/login_by_tel" {
		t.Fatalf("base_url from config.json not applied: %s", gotURL)
	}
	if gotHeaders.Get("X-Device-ID") != "dev-001" || gotHeaders.Get("X-App-Version") != "2.0.0" {
		t.Fatalf("headers from config.json not applied: %+v", gotHeaders)
	}
}

func TestFoxParametersHTMLAndJUnitReports(t *testing.T) {
	dir := t.TempDir()
	rowsFile := filepath.Join(dir, "rows.json")
	if err := os.WriteFile(rowsFile, []byte(`{
		"empty_tel": {"tel": "", "expectCode": 1001},
		"bad_vcode": {"tel": "18900001111", "expectCode": 1002}
	}`), 0600); err != nil {
		t.Fatal(err)
	}
	csvFile := filepath.Join(dir, "rows.csv")
	if err := os.WriteFile(csvFile, []byte("name,tel,expectCode\nrowA,13800138000,1001\n"), 0600); err != nil {
		t.Fatal(err)
	}

	csvRows, err := fox.ParametersFromCSVFile(csvFile)
	if err != nil || len(csvRows) != 1 || csvRows[0].Name != "rowA" || csvRows[0].Vars["tel"] != "13800138000" {
		t.Fatalf("csv parameters failed: %+v %v", csvRows, err)
	}

	rows, err := fox.ParametersFromJSONFile(rowsFile)
	if err != nil || len(rows) != 2 {
		t.Fatalf("json parameters failed: %+v %v", rows, err)
	}

	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		raw, _ := io.ReadAll(req.Body)
		var body map[string]any
		_ = json.Unmarshal(raw, &body)
		if body["tel"] == "" {
			return jsonHTTPResponse(200, `{"code":1001,"msg":"empty tel"}`), nil
		}
		return jsonHTTPResponse(200, `{"code":1002,"msg":"bad vcode"}`), nil
	})}

	tc := &fox.TestCase{
		Config: fox.NewConfig("login-negative").SetBaseURL("https://sit.example.invalid"),
		TestSteps: []fox.IStep{
			fox.NewStep("login").
				POST("/login").
				WithJSON(map[string]any{"tel": "$tel"}).
				Validate().
				AssertEqual("status_code", 200, "HTTP 200").
				AssertEqual("$.code", "$expectCode", "负向业务码匹配"),
		},
	}

	reportDir := filepath.Join(dir, "reports")
	r := fox.NewRunner(t).AllowWithoutEnv().WithEnv("sit").WithHTTPClient(client).WithReportDir(reportDir)
	if err := r.RunWithParameters(tc, rows); err != nil {
		t.Fatalf("RunWithParameters failed: %v", err)
	}
	rep := r.LastReport()
	if rep == nil || !rep.Success || len(rep.Cases) != 2 {
		t.Fatalf("unexpected parameterized report: %+v", rep)
	}
	htmlRaw, err := os.ReadFile(rep.ArtifactPath(reportDir, ".html"))
	if err != nil || !strings.Contains(string(htmlRaw), "接口执行列表") || !strings.Contains(string(htmlRaw), "login-negative[empty_tel]") || !strings.Contains(string(htmlRaw), "总耗时") || !strings.Contains(string(htmlRaw), ">Request<") || !strings.Contains(string(htmlRaw), ">Response<") {
		t.Fatalf("html report invalid: %v", err)
	}
	junitRaw, err := os.ReadFile(rep.ArtifactPath(reportDir, ".junit.xml"))
	if err != nil || !strings.Contains(string(junitRaw), "<testsuites") || !strings.Contains(string(junitRaw), `tests="2"`) || !strings.Contains(string(junitRaw), `failures="0"`) {
		t.Fatalf("junit report invalid: %v %s", err, string(junitRaw))
	}
}
