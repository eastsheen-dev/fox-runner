package fox_test

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/eastsheen-dev/fox-runner/fox"
	"github.com/eastsheen-dev/fox-runner/fox/catalog"
)

func TestFoxSuiteFilterAndBatchExecutionPolicies(t *testing.T) {
	suite := fox.NewSuite()
	dir := t.TempDir()
	caseADir := filepath.Join(dir, "caseA")
	if err := os.MkdirAll(filepath.Join(caseADir, "data", "sit"), 0750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(caseADir, "data", "sit", "config.json"), []byte(`{"base_url":"https://batch.example.invalid"}`), 0600); err != nil {
		t.Fatal(err)
	}

	var calls []string
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		calls = append(calls, req.URL.Path)
		if req.URL.Path == "/fail" {
			return jsonHTTPResponse(200, `{"code":500}`), nil
		}
		return jsonHTTPResponse(200, `{"code":0}`), nil
	})}

	if err := suite.Register(fox.CaseEntry{
		ID:      "case_a_pass",
		Name:    "Case A Pass",
		Tags:    []string{"smoke", "shop"},
		Envs:    []string{"sit"},
		WorkDir: caseADir,
		Factory: func() fox.ITestCase {
			return &fox.TestCase{
				Config: fox.NewConfig("case_a_pass").WithConfigFile("data/{env}/config.json"),
				TestSteps: []fox.IStep{
					fox.NewStep("ok").GET("/ok").Validate().AssertEqual("$.code", 0),
				},
			}
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := suite.Register(fox.CaseEntry{
		ID:   "case_b_fail",
		Name: "Case B Fail",
		Tags: []string{"regression"},
		Envs: []string{"sit"},
		Factory: func() fox.ITestCase {
			return &fox.TestCase{
				Config: fox.NewConfig("case_b_fail").SetBaseURL("https://batch.example.invalid"),
				TestSteps: []fox.IStep{
					fox.NewStep("fail").GET("/fail").Validate().AssertEqual("$.code", 0),
				},
			}
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := suite.Register(fox.CaseEntry{
		ID:   "case_c_after",
		Name: "Case C After",
		Tags: []string{"smoke"},
		Envs: []string{"sit"},
		Factory: func() fox.ITestCase {
			return &fox.TestCase{
				Config: fox.NewConfig("case_c_after").SetBaseURL("https://batch.example.invalid"),
				TestSteps: []fox.IStep{
					fox.NewStep("after").GET("/after").Validate().AssertEqual("$.code", 0),
				},
			}
		},
	}); err != nil {
		t.Fatal(err)
	}

	// Filter by tag & unknown ID refusal.
	smoke, err := suite.Filter(fox.FilterOptions{Tags: []string{"smoke"}})
	if err != nil || len(smoke) != 2 || smoke[0].ID != "case_a_pass" || smoke[1].ID != "case_c_after" {
		t.Fatalf("unexpected tag filter result: %+v %v", smoke, err)
	}
	if _, err := suite.Filter(fox.FilterOptions{IDs: []string{"nonexistent"}}); err == nil {
		t.Fatal("expected error for unknown case id")
	}

	// Continue policy runs all 3 cases and aggregates them into one unified report.
	all, err := suite.Filter(fox.FilterOptions{})
	if err != nil || len(all) != 3 {
		t.Fatalf("unexpected full list: %d %v", len(all), err)
	}
	reportDir := filepath.Join(dir, "reports-continue")
	r := fox.NewRunner(t).WithEnv("sit").WithRunID("batch-run-001").WithReportDir(reportDir).WithHTTPClient(client)
	if err := r.RunSuite(all); err == nil {
		t.Fatal("expected failure from case_b_fail")
	}
	if strings.Join(calls, ",") != "/ok,/fail,/after" {
		t.Fatalf("continue policy did not run all cases: %v", calls)
	}
	rep := r.LastReport()
	if rep == nil || rep.RunID != "batch-run-001" || len(rep.Cases) != 3 || rep.Success {
		t.Fatalf("unexpected unified report: %+v", rep)
	}
	for _, ext := range []string{".fox-report.json", ".safe-report.json", ".html", ".junit.xml"} {
		if _, err := os.Stat(rep.ArtifactPath(reportDir, ext)); err != nil {
			t.Fatalf("missing unified report artifact %s: %v", ext, err)
		}
	}

	// StopOnFail policy stops right after case_b_fail without running case_c_after.
	calls = nil
	rStop := fox.NewRunner(t).WithEnv("sit").WithFailurePolicy(fox.FailurePolicyStopOnFail).WithHTTPClient(client)
	if err := rStop.RunSuite(all); err == nil {
		t.Fatal("expected failure under stop_on_fail")
	}
	if strings.Join(calls, ",") != "/ok,/fail" {
		t.Fatalf("stop_on_fail did not stop after failure: %v", calls)
	}
}

func TestFoxCatalogStaticScanNoInitAndDriftCheck(t *testing.T) {
	dir := t.TempDir()
	src := `package sample

import "github.com/eastsheen-dev/fox-runner/fox"

func init() {
	panic("STATIC_SCANNER_MUST_NEVER_EXECUTE_INIT")
}

func NewLoginCase() *fox.TestCase {
	return &fox.TestCase{
		Config: fox.NewConfig("Demo_login-用户登录").ExportVars("userToken"),
		TestSteps: []fox.IStep{
			fox.NewStep("login").
				POST("/api/v1/login").
				WithJSON(map[string]any{"phone": "$phone", "code": "$code"}).
				Extract().
				WithJSONPath("$.data.token", "userToken").
				Validate().
				AssertEqual("status_code", 200),
		},
	}
}
`
	if err := os.MkdirAll(filepath.Join(dir, "demo"), 0750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "demo", "login.go"), []byte(src), 0600); err != nil {
		t.Fatal(err)
	}
	// _test.go files must never enter fox.entrypoints.json (manifest consumers reject them).
	if err := os.WriteFile(filepath.Join(dir, "demo", "login_test.go"), []byte(src), 0600); err != nil {
		t.Fatal(err)
	}

	manifest, err := catalog.ScanEntrypoints(dir, catalog.CatalogOptions{DefaultEnvs: []string{"sit", "uat"}})
	if err != nil {
		t.Fatalf("ScanEntrypoints failed: %v", err)
	}
	if manifest.SchemaID != "fox.entrypoints/v1" || len(manifest.Interfaces) != 1 {
		t.Fatalf("unexpected manifest: %+v", manifest)
	}
	item := manifest.Interfaces[0]
	if item.InterfaceID != "Demo_login" || item.Method != "POST" || item.URLPath != "/api/v1/login" || item.ScriptEntry.Path != "demo/login.go" || item.ScriptEntry.Function != "NewLoginCase" {
		t.Fatalf("unexpected entrypoint fields: %+v", item)
	}
	if len(item.Inputs) != 2 || item.Inputs[0].Name != "code" || item.Inputs[1].Name != "phone" {
		t.Fatalf("unexpected inputs: %+v", item.Inputs)
	}
	if len(item.Outputs) != 1 || item.Outputs[0].Name != "userToken" || item.Outputs[0].Selector != "$.data.token" || !item.Outputs[0].Sensitive {
		t.Fatalf("unexpected outputs (token must be sensitive): %+v", item.Outputs)
	}

	// Verify exact JSON key whitelist required by the manifest format.
	raw, err := manifest.MarshalCanonical()
	if err != nil {
		t.Fatal(err)
	}
	var root map[string]any
	if err := json.Unmarshal(raw, &root); err != nil || len(root) != 2 {
		t.Fatalf("manifest root must have exactly 2 keys: %s", string(raw))
	}
	allowed := map[string]bool{
		"interfaceId": true, "name": true, "method": true, "url_path": true,
		"scriptEntry": true, "invocationProfile": true, "environments": true,
		"inputs": true, "outputs": true,
	}
	for k := range root["interfaces"].([]any)[0].(map[string]any) {
		if !allowed[k] {
			t.Fatalf("disallowed key %q for the entrypoints manifest", k)
		}
	}

	// WriteEntrypoints + CheckEntrypoints pass & drift detection.
	outPath := filepath.Join(dir, "fox.entrypoints.json")
	if err := manifest.WriteEntrypoints(outPath); err != nil {
		t.Fatal(err)
	}
	if err := manifest.CheckEntrypoints(outPath); err != nil {
		t.Fatalf("CheckEntrypoints failed right after write: %v", err)
	}
	if err := os.WriteFile(outPath, []byte(`{"schemaId":"fox.entrypoints/v1","interfaces":[]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := manifest.CheckEntrypoints(outPath); err == nil {
		t.Fatal("CheckEntrypoints failed to detect drift")
	}
}

func TestFoxPlatformRunAndSafeReportCallback(t *testing.T) {
	var callbackAuth, callbackRunID, callbackTenant string
	var callbackPayload []byte

	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host == "platform.example.invalid" {
			callbackAuth = req.Header.Get("Authorization")
			callbackRunID = req.Header.Get("X-Fox-Run-Id")
			callbackTenant = req.Header.Get("X-Fox-Tenant-Id")
			callbackPayload, _ = io.ReadAll(req.Body)
			return jsonHTTPResponse(200, `{"accepted":true}`), nil
		}
		if req.Header.Get("X-Platform-Secret") != "injected-secret" {
			return jsonHTTPResponse(401, `{"code":401}`), nil
		}
		return jsonHTTPResponse(200, `{"code":0,"data":{"ok":true}}`), nil
	})}

	entry := fox.CaseEntry{
		ID: "platform_case",
		Factory: func() fox.ITestCase {
			return &fox.TestCase{
				Config: fox.NewConfig("platform_case").
					SetBaseURL("https://sit.example.invalid").
					WithVariables(map[string]any{"secret": "lower-precedence"}),
				TestSteps: []fox.IStep{
					fox.NewStep("ping").
						GET("/ping").
						WithHeader("X-Platform-Secret", "$secret").
						Validate().
						AssertEqual("status_code", 200).
						AssertEqual("$.code", 0),
				},
			}
		},
	}

	// Missing projectId/moduleId when tenantId is provided must be refused.
	if _, err := fox.NewRunner(t).WithHTTPClient(client).RunPlatform(fox.PlatformRunConfig{
		Env:      "sit",
		TenantID: "tenant-1",
	}, []fox.CaseEntry{entry}); err == nil {
		t.Fatal("expected refusal when tenantId lacks projectId/businessModuleId")
	}

	safeOut := filepath.Join(t.TempDir(), "platform-safe-report.json")
	rep, err := fox.NewRunner(t).WithHTTPClient(client).RunPlatform(fox.PlatformRunConfig{
		RunID:            "plat-run-999",
		Env:              "sit",
		CollectionID:     "coll-shop",
		EnvironmentID:    "sit",
		RowID:            "row-1",
		TenantID:         "tenant-1",
		ProjectID:        "project-1",
		BusinessModuleID: "shop",
		Variables:        map[string]any{"secret": "injected-secret"},
		SafeReportOut:    safeOut,
		CallbackURL:      "https://platform.example.invalid/api/v1/reports/ingest",
		CallbackToken:    "cb-tok-123",
	}, []fox.CaseEntry{entry})
	if err != nil {
		t.Fatalf("RunPlatform failed: %v", err)
	}
	if rep == nil || !rep.Success || rep.RunID != "plat-run-999" {
		t.Fatalf("unexpected platform report: %+v", rep)
	}
	if callbackAuth != "Bearer cb-tok-123" || callbackRunID != "plat-run-999" || callbackTenant != "tenant-1" {
		t.Fatalf("unexpected callback headers: auth=%q runId=%q tenant=%q", callbackAuth, callbackRunID, callbackTenant)
	}

	diskRaw, err := os.ReadFile(safeOut)
	if err != nil {
		t.Fatalf("read safeReportOut: %v", err)
	}
	assertValidSafeReportV1(t, diskRaw)
	assertValidSafeReportV1(t, callbackPayload)
}

func TestFoxWithJSONFileOverrideAndConstCatalogScan(t *testing.T) {
	dir := t.TempDir()
	casesDir := filepath.Join(dir, "data", "sit", "cases")
	if err := os.MkdirAll(casesDir, 0750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(casesDir, "login.json"), []byte(`{
		"data": {"country_code": "86", "tel": "$tel", "vcode": "$vcode"},
		"echo": "Aliyun Service Inspection"
	}`), 0600); err != nil {
		t.Fatal(err)
	}

	var gotBody map[string]any
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		raw, _ := io.ReadAll(req.Body)
		_ = json.Unmarshal(raw, &gotBody)
		return jsonHTTPResponse(200, `{"code":0}`), nil
	})}

	tc := &fox.TestCase{
		Config: fox.NewConfig("json-file-case").
			SetBaseURL("https://sit.example.invalid").
			WithVariables(map[string]any{"tel": "18900001111", "vcode": "111111"}),
		TestSteps: []fox.IStep{
			fox.NewStep("login").
				POST("/shop/app/login_by_tel").
				WithJSONFile("data/{env}/cases/login.json").
				WithJSONField("data.vcode", "999999").
				Validate().
				AssertEqual("status_code", 200),
		},
	}

	if err := fox.NewRunner(t).WithEnv("sit").WithWorkDir(dir).WithHTTPClient(client).Run(tc); err != nil {
		t.Fatalf("WithJSONFile failed: %v", err)
	}
	dataObj, _ := gotBody["data"].(map[string]any)
	if dataObj["country_code"] != "86" || dataObj["tel"] != "18900001111" || dataObj["vcode"] != "999999" {
		t.Fatalf("WithJSONFile/WithJSONField mismatch: %#v", gotBody)
	}

	// Verify static AST scanner resolves package const paths from endpoints.go.
	appDir := filepath.Join(dir, "app")
	if err := os.MkdirAll(appDir, 0750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(appDir, "endpoints.go"), []byte("package app\nconst PathDemo = \"/demo/v1/ping\"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(appDir, "ping.go"), []byte(`package app
import "github.com/eastsheen-dev/fox-runner/fox"
func newAppConfig(name string) *fox.Config { return fox.NewConfig(name) }
func NewPingCase() *fox.TestCase {
	return &fox.TestCase{
		Config: newAppConfig("Demo_ping-探活"),
		TestSteps: []fox.IStep{
			fox.NewStep("ping").POST(PathDemo).Validate().AssertEqual("status_code", 200),
		},
	}
}
`), 0600); err != nil {
		t.Fatal(err)
	}
	m, err := catalog.ScanEntrypoints(dir, catalog.CatalogOptions{DefaultEnvs: []string{"sit"}})
	if err != nil || len(m.Interfaces) != 1 || m.Interfaces[0].URLPath != "/demo/v1/ping" || m.Interfaces[0].InterfaceID != "Demo_ping" {
		t.Fatalf("const path catalog scan failed: %+v %v", m, err)
	}
}

func TestFoxCatalogConfigMetadataAndAutoRegisterGen(t *testing.T) {
	dir := t.TempDir()
	appDir := filepath.Join(dir, "shop", "app")
	if err := os.MkdirAll(appDir, 0750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(appDir, "common.go"), []byte(`package app
import "github.com/eastsheen-dev/fox-runner/fox"
func newAppConfig(name string) *fox.Config {
	return fox.NewConfig(name).
		WithTags("shop", "app").
		WithEnvs("sit", "uat", "pro")
}
`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(appDir, "cases.go"), []byte(`package app
import "github.com/eastsheen-dev/fox-runner/fox"

func NewSubLogin() *fox.TestCase {
	return &fox.TestCase{
		Config: newAppConfig("登录子用例").
			WithID("SHOP_app_sub_login").
			AsSubCase(),
		TestSteps: []fox.IStep{
			fox.NewStep("login").POST("/shop/app/login").Validate().AssertEqual("status_code", 200),
		},
	}
}

func NewSmokeCase() *fox.TestCase {
	return &fox.TestCase{
		Config: newAppConfig("冒烟查询").
			WithID("SHOP_app_smoke_query").
			WithTags("positive", "smoke"),
		TestSteps: []fox.IStep{
			fox.NewStep("query").POST("/shop/app/query").Validate().AssertEqual("status_code", 200),
		},
	}
}

func NewSitOnlyWrite() *fox.TestCase {
	return &fox.TestCase{
		Config: newAppConfig("仅SIT写操作").
			WithID("SHOP_app_sit_write").
			WithTags("write").
			WithEnvs("sit"),
		TestSteps: []fox.IStep{
			fox.NewStep("write").POST("/shop/app/write").Validate().AssertEqual("status_code", 200),
		},
	}
}
`), 0600); err != nil {
		t.Fatal(err)
	}
	// Generated zz_*.go files in root must be ignored by ScanEntrypoints.
	if err := os.WriteFile(filepath.Join(dir, "zz_register_gen.go"), []byte("package testcase\n"), 0600); err != nil {
		t.Fatal(err)
	}

	m, err := catalog.ScanEntrypoints(dir, catalog.CatalogOptions{DefaultEnvs: []string{"sit"}})
	if err != nil {
		t.Fatalf("ScanEntrypoints failed: %v", err)
	}
	if len(m.Interfaces) != 3 {
		t.Fatalf("expected 3 interfaces, got %d: %+v", len(m.Interfaces), m.Interfaces)
	}

	byID := make(map[string]catalog.EntrypointInterface, len(m.Interfaces))
	for _, it := range m.Interfaces {
		byID[it.InterfaceID] = it
	}
	if !byID["SHOP_app_sub_login"].SubCase {
		t.Fatalf("expected SHOP_app_sub_login to be SubCase")
	}
	if strings.Join(byID["SHOP_app_smoke_query"].Tags, ",") != "app,positive,shop,smoke" {
		t.Fatalf("unexpected inherited+merged tags: %v", byID["SHOP_app_smoke_query"].Tags)
	}
	if strings.Join(byID["SHOP_app_smoke_query"].Environments, ",") != "pro,sit,uat" {
		t.Fatalf("unexpected inherited envs: %v", byID["SHOP_app_smoke_query"].Environments)
	}
	if strings.Join(byID["SHOP_app_sit_write"].Environments, ",") != "sit" {
		t.Fatalf("case WithEnvs must narrow helper defaults, got %v", byID["SHOP_app_sit_write"].Environments)
	}

	// Verify the 9-key manifest JSON whitelist is strictly preserved (Tags/SubCase/PkgRelDir omitted).
	rawJSON, err := m.MarshalCanonical()
	if err != nil {
		t.Fatal(err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(rawJSON, &parsed); err != nil {
		t.Fatal(err)
	}
	for _, rawIf := range parsed["interfaces"].([]any) {
		obj := rawIf.(map[string]any)
		if len(obj) != 9 {
			t.Fatalf("expected exactly 9 manifest keys in interface JSON, got %d: %v", len(obj), obj)
		}
	}

	// Verify zz_register_gen.go generation + drift check.
	regPath := filepath.Join(dir, "zz_register_gen.go")
	if err := m.WriteRegisterGo(regPath, "example.invalid/runner", "testcase"); err != nil {
		t.Fatalf("WriteRegisterGo failed: %v", err)
	}
	regBytes, err := os.ReadFile(regPath)
	if err != nil {
		t.Fatal(err)
	}
	regSrc := string(regBytes)
	if !strings.Contains(regSrc, `package testcase`) ||
		!strings.Contains(regSrc, `ID:      "SHOP_app_smoke_query"`) ||
		!strings.Contains(regSrc, `ID:      "SHOP_app_sit_write"`) ||
		!strings.Contains(regSrc, `WorkDir: "testcase/shop/app"`) ||
		!strings.Contains(regSrc, `shop_app "example.invalid/runner/testcase/shop/app"`) {
		t.Fatalf("unexpected generated register Go source:\n%s", regSrc)
	}
	if !strings.Contains(regSrc, `fox.RegisterSubCase("SHOP_app_sub_login"`) || strings.Contains(regSrc, `ID:      "SHOP_app_sub_login"`) {
		t.Fatalf("SubCase must use RegisterSubCase (and not top-level RegisterCase) in zz_register_gen.go:\n%s", regSrc)
	}
	if err := m.CheckRegisterGo(regPath, "example.invalid/runner", "testcase"); err != nil {
		t.Fatalf("CheckRegisterGo failed right after write: %v", err)
	}
	if err := os.WriteFile(regPath, []byte("package testcase\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := m.CheckRegisterGo(regPath, "example.invalid/runner", "testcase"); err == nil {
		t.Fatal("CheckRegisterGo failed to detect drift")
	}
}

func TestFoxBuiltinAndCustomTemplateFuncs(t *testing.T) {
	fox.RegisterFunc("test_prefix", func(args ...string) (any, error) {
		if len(args) != 1 {
			return nil, os.ErrInvalid
		}
		return "pref_" + args[0], nil
	})

	dir := t.TempDir()
	casesDir := filepath.Join(dir, "data", "sit", "cases")
	if err := os.MkdirAll(casesDir, 0750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(casesDir, "user.json"), []byte(`{
		"data": {"sex_tag": "2", "birthday": "2002-12-05", "height": "101.12", "weight": "201.1"}
	}`), 0600); err != nil {
		t.Fatal(err)
	}
	// Intentionally keep an unreferenced placeholder ${currentTimestamp} to verify
	// WithJSONField overrides replace fields BEFORE variable evaluation.
	if err := os.WriteFile(filepath.Join(casesDir, "order.json"), []byte(`{
		"data": {"created_at": "${currentTimestamp}", "channel_tag": 1}
	}`), 0600); err != nil {
		t.Fatal(err)
	}

	var bodies []map[string]any
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		raw, _ := io.ReadAll(req.Body)
		dec := json.NewDecoder(strings.NewReader(string(raw)))
		dec.UseNumber()
		var obj map[string]any
		if err := dec.Decode(&obj); err != nil {
			return nil, err
		}
		bodies = append(bodies, obj)
		return jsonHTTPResponse(200, `{"code":0}`), nil
	})}

	beforeSec := time.Now().Unix()
	tc := &fox.TestCase{
		Config: fox.NewConfig("dynamic-funcs-case").SetBaseURL("https://sit.example.invalid"),
		TestSteps: []fox.IStep{
			fox.NewStep("save-user").
				POST("/shop/app/save_user_detail_info").
				WithJSONFile("data/{env}/cases/user.json").
				WithJSONField("data.sex_tag", "${rand_int_str(0, 2)}").
				WithJSONField("data.birthday", "${rand_date(1990-01-01, 2026-12-02)}").
				WithJSONField("data.height", "${rand_float_str(0, 200, 2)}").
				WithJSONField("data.weight", "${rand_float_str(0, 200, 2)}").
				WithJSONField("data.req_id", "${uuid()}").
				WithJSONField("data.nonce", "${rand_str(10)}").
				WithJSONField("data.custom", "${test_prefix(ok)}").
				Validate().
				AssertEqual("status_code", 200),

			fox.NewStep("save-order").
				POST("/shop/app/save_user_order").
				WithJSONFile("data/{env}/cases/order.json").
				WithJSONField("data.created_at", "${timestamp()}").
				WithJSONField("data.created_at_ms", "${timestamp_ms()}").
				WithJSONField("data.today", "${today()}").
				Validate().
				AssertEqual("status_code", 200),
		},
	}

	if err := fox.NewRunner(t).WithEnv("sit").WithWorkDir(dir).WithHTTPClient(client).Run(tc); err != nil {
		t.Fatalf("dynamic funcs test failed: %v", err)
	}
	afterSec := time.Now().Unix()

	if len(bodies) != 2 {
		t.Fatalf("expected 2 requests, got %d", len(bodies))
	}

	userData := bodies[0]["data"].(map[string]any)
	sexTag, ok := userData["sex_tag"].(string)
	if !ok || (sexTag != "0" && sexTag != "1" && sexTag != "2") {
		t.Fatalf("unexpected sex_tag: %#v", userData["sex_tag"])
	}
	bday, ok := userData["birthday"].(string)
	if !ok {
		t.Fatalf("birthday must be string: %#v", userData["birthday"])
	}
	parsedBday, err := time.Parse("2006-01-02", bday)
	if err != nil {
		t.Fatalf("invalid birthday format %q: %v", bday, err)
	}
	minBday, _ := time.Parse("2006-01-02", "1990-01-01")
	maxBday, _ := time.Parse("2006-01-02", "2026-12-02")
	if parsedBday.Before(minBday) || parsedBday.After(maxBday) {
		t.Fatalf("birthday %q out of [1990-01-01, 2026-12-02]", bday)
	}
	for _, field := range []string{"height", "weight"} {
		s, ok := userData[field].(string)
		if !ok {
			t.Fatalf("%s must be string: %#v", field, userData[field])
		}
		f, err := strconv.ParseFloat(s, 64)
		if err != nil || f < 0 || f > 200 {
			t.Fatalf("%s %q out of [0, 200]", field, s)
		}
	}
	if uuidStr, _ := userData["req_id"].(string); len(uuidStr) != 36 {
		t.Fatalf("unexpected uuid: %q", uuidStr)
	}
	if nonceStr, _ := userData["nonce"].(string); len(nonceStr) != 10 {
		t.Fatalf("unexpected rand_str(10): %q", nonceStr)
	}
	if userData["custom"] != "pref_ok" {
		t.Fatalf("unexpected custom func output: %#v", userData["custom"])
	}

	orderData := bodies[1]["data"].(map[string]any)
	createdNum, ok := orderData["created_at"].(json.Number)
	if !ok {
		t.Fatalf("created_at must be JSON number (int64), got %T (%#v)", orderData["created_at"], orderData["created_at"])
	}
	createdSec, err := createdNum.Int64()
	if err != nil || createdSec < beforeSec || createdSec > afterSec {
		t.Fatalf("created_at %d out of [%d, %d]", createdSec, beforeSec, afterSec)
	}
	createdMsNum, ok := orderData["created_at_ms"].(json.Number)
	if !ok {
		t.Fatalf("created_at_ms must be JSON number, got %T", orderData["created_at_ms"])
	}
	if ms, err := createdMsNum.Int64(); err != nil || ms < beforeSec*1000 {
		t.Fatalf("unexpected created_at_ms: %v", createdMsNum)
	}
}

func TestFoxDynamicStepsContinueOnErrorAndAssertCustom(t *testing.T) {
	var seen []string
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		seen = append(seen, req.URL.Path)
		switch req.URL.Path {
		case "/list":
			return jsonHTTPResponse(200, `{"code":0,"data":{"items":"a,b,c"}}`), nil
		case "/item/b":
			return jsonHTTPResponse(200, `{"code":0,"data":{"val":"wrong"}}`), nil
		default:
			return jsonHTTPResponse(200, `{"code":0,"data":{"val":"ok"}}`), nil
		}
	})}

	tc := &fox.TestCase{
		Config: fox.NewConfig("dynamic-loop-case").SetBaseURL("https://sit.example.invalid"),
		TestSteps: []fox.IStep{
			fox.NewStep("fetch-list").
				GET("/list").
				Extract().
				WithJSONPath("$.data.items", "items").
				Validate().
				AssertEqual("status_code", 200),

			fox.NewStep("check-items").
				DynamicSteps(func(ctx *fox.DynamicContext) ([]fox.IStep, error) {
					parts := strings.Split(ctx.GetString("items"), ",")
					out := make([]fox.IStep, 0, len(parts))
					for _, name := range parts {
						item := name
						out = append(out, fox.NewStep("check_"+item).
							GET("/item/"+item).
							Validate().
							AssertEqual("status_code", 200).
							AssertCustom(func(resp *fox.HTTPResponse) []fox.AssertionRecord {
								passed := strings.Contains(string(resp.Body), `"ok"`)
								return []fox.AssertionRecord{{
									Description: "item " + item + " ok",
									Field:       "$.data.val",
									Kind:        "equal",
									Passed:      passed,
									Actual:      string(resp.Body),
									Expected:    "ok",
								}}
							}))
					}
					return out, nil
				}).
				ContinueOnError(),
		},
	}

	r := fox.NewRunner(t).WithEnv("sit").WithHTTPClient(client)
	err := r.Run(tc)
	if err == nil {
		t.Fatal("expected failure from item b")
	}
	// ContinueOnError must still execute item c after item b fails.
	if strings.Join(seen, ",") != "/list,/item/a,/item/b,/item/c" {
		t.Fatalf("ContinueOnError did not run all dynamic steps: %v", seen)
	}
	rep := r.LastReport()
	if rep == nil || len(rep.Cases) != 1 || len(rep.Cases[0].Steps) != 2 || rep.Cases[0].Steps[1].SubCase == nil || len(rep.Cases[0].Steps[1].SubCase.Steps) != 3 {
		t.Fatalf("unexpected dynamic subcase report: %+v", rep)
	}
	if _, err := rep.MarshalHTML(); err != nil {
		t.Fatalf("MarshalHTML failed on dynamic subcase report: %v", err)
	}
}

func TestFoxSharedCasesFallbackSubfolderLookupAndEnvsJSON(t *testing.T) {
	// Build a mini module tree:
	//   <root>/go.mod
	//   <root>/testcase/envs.json
	//   <root>/testcase/shop/app/{common.go,endpoints.go,cases/order.json,data/sit/{config.json,data.json},data/sit2/{config.json,data.json,cases/order.json}}
	//   <root>/testcase/shop/app/order/order_case.go
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("module example.invalid/demo\n\ngo 1.24\n"), 0600); err != nil {
		t.Fatal(err)
	}
	tcRoot := filepath.Join(root, "testcase")
	appDir := filepath.Join(tcRoot, "shop", "app")
	orderDir := filepath.Join(appDir, "order")
	for _, d := range []string{
		filepath.Join(appDir, "cases"),
		filepath.Join(appDir, "data", "sit"),
		filepath.Join(appDir, "data", "sit2", "cases"),
		orderDir,
	} {
		if err := os.MkdirAll(d, 0750); err != nil {
			t.Fatal(err)
		}
	}

	if err := os.WriteFile(filepath.Join(tcRoot, "envs.json"), []byte(`{
		"defaultEnvs": ["sit", "pro"],
		"overrides": {
			"shop/app": ["sit", "sit2", "pro"]
		}
	}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(appDir, "cases", "order.json"), []byte(`{"source":"shared","user":"$user"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(appDir, "data", "sit", "config.json"), []byte(`{"base_url":"https://sit.example.invalid"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(appDir, "data", "sit", "data.json"), []byte(`{"user":"sit-user"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(appDir, "data", "sit2", "config.json"), []byte(`{"base_url":"https://sit2.example.invalid"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(appDir, "data", "sit2", "data.json"), []byte(`{"user":"sit2-user"}`), 0600); err != nil {
		t.Fatal(err)
	}
	// Env-specific template override for sit2 only.
	if err := os.WriteFile(filepath.Join(appDir, "data", "sit2", "cases", "order.json"), []byte(`{"source":"sit2-override","user":"$user"}`), 0600); err != nil {
		t.Fatal(err)
	}

	var gotHost, gotSource, gotUser string
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		gotHost = req.URL.Host
		raw, _ := io.ReadAll(req.Body)
		var body map[string]string
		_ = json.Unmarshal(raw, &body)
		gotSource = body["source"]
		gotUser = body["user"]
		return jsonHTTPResponse(200, `{"code":0}`), nil
	})}

	makeOrderCase := func() *fox.TestCase {
		return &fox.TestCase{
			Config: fox.NewConfig("order-case").
				WithConfigFile("data/{env}/config.json").
				WithDataFile("data/{env}/data.json").
				WithVariables(map[string]any{"user": "${JSON($.user)}"}),
			TestSteps: []fox.IStep{
				fox.NewStep("save-order").
					POST("/shop/app/order").
					WithJSONFile("cases/order.json").
					Validate().
					AssertEqual("status_code", 200),
			},
		}
	}

	// 1. Running from nested subfolder orderDir in env=sit resolves ancestor data/sit/{config,data}.json
	//    and falls back to shared ancestor cases/order.json.
	if err := fox.NewRunner(t).WithEnv("sit").WithWorkDir(orderDir).WithHTTPClient(client).Run(makeOrderCase()); err != nil {
		t.Fatalf("sit subfolder run failed: %v", err)
	}
	if gotHost != "sit.example.invalid" || gotSource != "shared" || gotUser != "sit-user" {
		t.Fatalf("unexpected sit result: host=%q source=%q user=%q", gotHost, gotSource, gotUser)
	}

	// 2. Running from nested subfolder orderDir in env=sit2 prefers data/sit2/cases/order.json override!
	if err := fox.NewRunner(t).WithEnv("sit2").WithWorkDir(orderDir).WithHTTPClient(client).Run(makeOrderCase()); err != nil {
		t.Fatalf("sit2 subfolder override run failed: %v", err)
	}
	if gotHost != "sit2.example.invalid" || gotSource != "sit2-override" || gotUser != "sit2-user" {
		t.Fatalf("unexpected sit2 override result: host=%q source=%q user=%q", gotHost, gotSource, gotUser)
	}

	// 3. Missing env (pro) must fail strictly on data/pro/config.json (never fall back across envs).
	if err := fox.NewRunner(t).WithEnv("pro").WithWorkDir(orderDir).WithHTTPClient(client).Run(makeOrderCase()); err == nil {
		t.Fatal("expected strict failure when data/pro/config.json is missing")
	}

	// 4. Verify ScanEntrypoints reads testcase/envs.json (longest prefix override) and resolves
	//    cross-package app.NewConfig + app.PathOrder from a nested subfolder package.
	if err := os.WriteFile(filepath.Join(appDir, "common.go"), []byte(`package app
import "github.com/eastsheen-dev/fox-runner/fox"
func NewConfig(name string) *fox.Config {
	return fox.NewConfig(name).WithTags("shop", "app")
}
`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(appDir, "endpoints.go"), []byte(`package app
const PathOrder = "/shop/app/save_order"
`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(orderDir, "order_case.go"), []byte(`package order
import (
	"github.com/eastsheen-dev/fox-runner/fox"
	app "example.invalid/demo/testcase/shop/app"
)
func NewOrderCase() *fox.TestCase {
	return &fox.TestCase{
		Config: app.NewConfig("SHOP_app_order_save-订单保存").
			WithID("SHOP_app_order_save").
			WithTags("order"),
		TestSteps: []fox.IStep{
			fox.NewStep("save").POST(app.PathOrder).Validate().AssertEqual("status_code", 200),
		},
	}
}
`), 0600); err != nil {
		t.Fatal(err)
	}

	m, err := catalog.ScanEntrypoints(tcRoot, catalog.CatalogOptions{})
	if err != nil {
		t.Fatalf("ScanEntrypoints with envs.json & subfolder failed: %v", err)
	}
	if len(m.Interfaces) != 1 {
		t.Fatalf("expected 1 interface, got %d: %+v", len(m.Interfaces), m.Interfaces)
	}
	it := m.Interfaces[0]
	if it.InterfaceID != "SHOP_app_order_save" || it.URLPath != "/shop/app/save_order" {
		t.Fatalf("cross-package const/config resolution failed: %+v", it)
	}
	if strings.Join(it.Tags, ",") != "app,order,shop" {
		t.Fatalf("subfolder did not inherit parent app.NewConfig tags: %v", it.Tags)
	}
	if strings.Join(it.Environments, ",") != "pro,sit,sit2" {
		t.Fatalf("subfolder did not inherit shop/app override from envs.json: %v", it.Environments)
	}
}

func TestFoxSchemeALayoutConfigDataAndSubfolder(t *testing.T) {
	// Scheme A layout:
	//   <root>/go.mod
	//   <root>/testcase/shop/app/config/{sit,sit2}/{config.json,data.json}
	//   <root>/testcase/shop/app/data/order.json
	//   <root>/testcase/shop/app/config/sit2/data/order.json (env override)
	//   <root>/testcase/shop/app/login/ (module subfolder running WithJSONFile("data/order.json"))
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("module example.invalid/schemea\n\ngo 1.24\n"), 0600); err != nil {
		t.Fatal(err)
	}
	appDir := filepath.Join(root, "testcase", "shop", "app")
	loginDir := filepath.Join(appDir, "login")
	for _, d := range []string{
		filepath.Join(appDir, "data"),
		filepath.Join(appDir, "config", "sit"),
		filepath.Join(appDir, "config", "sit2", "data"),
		loginDir,
	} {
		if err := os.MkdirAll(d, 0750); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(appDir, "data", "order.json"), []byte(`{"source":"shared-data","user":"$user"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(appDir, "config", "sit", "config.json"), []byte(`{"base_url":"https://sit.schemea.invalid"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(appDir, "config", "sit", "data.json"), []byte(`{"user":"sit-user"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(appDir, "config", "sit2", "config.json"), []byte(`{"base_url":"https://sit2.schemea.invalid"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(appDir, "config", "sit2", "data.json"), []byte(`{"user":"sit2-user"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(appDir, "config", "sit2", "data", "order.json"), []byte(`{"source":"sit2-config-override","user":"$user"}`), 0600); err != nil {
		t.Fatal(err)
	}

	var gotHost, gotSource, gotUser string
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		gotHost = req.URL.Host
		raw, _ := io.ReadAll(req.Body)
		var body map[string]string
		_ = json.Unmarshal(raw, &body)
		gotSource = body["source"]
		gotUser = body["user"]
		return jsonHTTPResponse(200, `{"code":0}`), nil
	})}

	makeCase := func() *fox.TestCase {
		return &fox.TestCase{
			Config: fox.NewConfig("scheme-a").
				WithConfigFile("config/{env}/config.json").
				WithDataFile("config/{env}/data.json").
				WithVariables(map[string]any{"user": "${JSON($.user)}"}),
			TestSteps: []fox.IStep{
				fox.NewStep("save-order").
					POST("/shop/app/order").
					WithJSONFile("data/order.json").
					Validate().
					AssertEqual("status_code", 200),
			},
		}
	}

	if err := fox.NewRunner(t).WithEnv("sit").WithWorkDir(loginDir).WithHTTPClient(client).Run(makeCase()); err != nil {
		t.Fatalf("Scheme A sit run failed: %v", err)
	}
	if gotHost != "sit.schemea.invalid" || gotSource != "shared-data" || gotUser != "sit-user" {
		t.Fatalf("unexpected Scheme A sit result: host=%q source=%q user=%q", gotHost, gotSource, gotUser)
	}

	if err := fox.NewRunner(t).WithEnv("sit2").WithWorkDir(loginDir).WithHTTPClient(client).Run(makeCase()); err != nil {
		t.Fatalf("Scheme A sit2 run failed: %v", err)
	}
	if gotHost != "sit2.schemea.invalid" || gotSource != "sit2-config-override" || gotUser != "sit2-user" {
		t.Fatalf("unexpected Scheme A sit2 result: host=%q source=%q user=%q", gotHost, gotSource, gotUser)
	}

	// Missing pro config must fail strictly without falling back.
	if err := fox.NewRunner(t).WithEnv("pro").WithWorkDir(loginDir).WithHTTPClient(client).Run(makeCase()); err == nil {
		t.Fatal("expected strict failure when config/pro/config.json is missing")
	}
}

func TestFoxHTMLReportMatchesPlatformDetail(t *testing.T) {
	now := time.Now().UTC()
	respHeaders := make(http.Header)
	respHeaders.Add("Content-Type", "application/json; charset=utf-8")
	respHeaders.Add("Set-Cookie", "sid=abc; Path=/")
	respHeaders.Add("Set-Cookie", "csrf=xyz; Path=/")
	respHeaders.Add("X-Request-Id", "req-trace-001")

	xssPayload := `{"msg":"</script><img src=x onerror=alert(1)>"}`
	rep := &fox.RunReport{
		RunID:      "fox-html-align-001",
		Env:        "sit",
		StartedAt:  now,
		EndedAt:    now.Add(150 * time.Millisecond),
		DurationMs: 150,
		Success:    false,
		Cases: []fox.CaseReport{
			{
				Name:        "用户登录与详情",
				State:       "failed",
				StartedAtMs: now.UnixMilli(),
				EndedAtMs:   now.Add(150 * time.Millisecond).UnixMilli(),
				DurationMs:  150,
				Error:       "step assertion failed",
				Steps: []fox.StepReport{
					{
						StepID:     "sub_login",
						Name:       "前置登录",
						Type:       fox.StepTypeTestCase,
						State:      "passed",
						DurationMs: 50,
						SubCase: &fox.CaseReport{
							Name:  "SHOP_app_login_by_tel",
							State: "passed",
							Steps: []fox.StepReport{
								{
									StepID:     "login",
									Name:       "手机号登录",
									Type:       fox.StepTypeRequest,
									State:      "passed",
									DurationMs: 50,
									Request: &fox.RequestRecord{
										Method:   "POST",
										URL:      "https://sit.example.invalid/login",
										Headers:  map[string]string{"Content-Type": "application/json"},
										Body:     `{"tel":"13800000000"}`,
										Protocol: "HTTP/1.1",
									},
									Response: &fox.ResponseRecord{
										StatusCode: 200,
										Proto:      "HTTP/1.1",
										Headers:    respHeaders,
										Body:       xssPayload,
										DurationMs: 48,
									},
									Extractions: []fox.ExtractionRecord{
										{Name: "token", Expr: "$.data.token", Type: "string", Value: "tok-123"},
									},
									Assertions: []fox.AssertionRecord{
										{Description: "HTTP 200", Field: "status_code", Kind: "eq", Passed: true, Expected: 200, Actual: 200},
									},
								},
							},
						},
					},
					{
						StepID:     "profile",
						Name:       "查询个人信息",
						Type:       fox.StepTypeRequest,
						State:      "failed",
						DurationMs: 100,
						Request: &fox.RequestRecord{
							Method:  "GET",
							URL:     "https://sit.example.invalid/user/info",
							Headers: map[string]string{"Authorization": "Bearer tok-123"},
						},
						Response: &fox.ResponseRecord{
							StatusCode: 500,
							Proto:      "HTTP/2.0",
							Headers:    http.Header{"Content-Type": []string{"application/json"}},
							Body:       `{"code":500,"msg":"internal error"}`,
							DurationMs: 95,
						},
						Assertions: []fox.AssertionRecord{
							{Description: "状态码校验", Field: "status_code", Kind: "eq", Passed: false, Expected: 200, Actual: 500, Message: "got 500"},
						},
						Error: "status_code expected 200 got 500",
					},
				},
			},
		},
	}

	outPath := filepath.Join(t.TempDir(), "reports", "2026-12-04_10-46-32.000.html")
	if err := rep.WriteHTMLWithOptions(outPath, fox.SafeReportOptions{
		CollectionID:     "coll-1",
		EnvironmentID:    "sit",
		RowID:            "row-1",
		TenantID:         "tenant-1",
		ProjectID:        "proj-1",
		BusinessModuleID: "shop",
	}); err != nil {
		t.Fatalf("WriteHTMLWithOptions failed: %v", err)
	}
	info, err := os.Stat(outPath)
	if err != nil {
		t.Fatalf("stat html report: %v", err)
	}
	if info.Mode().Perm()&0044 == 0 {
		t.Fatalf("expected browser-readable file permissions, got %v", info.Mode().Perm())
	}
	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read html report: %v", err)
	}
	html := string(raw)

	// Verify design mockup CSS classes, verbatim Lucide SVGs, 6 KPI cards, master-detail tree, and Postman-style tabs.
	requiredLabels := []string{
		`id="af-design"`,
		`af-icon-button`,
		`af-seg-btn icon`,
		`af-pm-timing-pop`,
		`af-findbar`,
		`m15 18-6-6 6-6`,
		`<line x1="3" y1="12" x2="21" y2="12"></line>`,
		`<line x1="12" y1="3" x2="12" y2="21"></line>`,
		`<circle cx="11" cy="11" r="8"></circle>`,
		`<rect x="9" y="9" width="13" height="13" rx="2"></rect>`,
		"接口测试 / 报告详情",
		"用户登录与详情",
		"测试环境",
		"开始时间",
		"结束时间",
		"总耗时",
		"平均耗时",
		"总请求数",
		"成功请求数",
		"失败请求数",
		"失败断言数",
		"接口执行列表（2）",
		"前置登录",
		"查询个人信息",
		"上下分栏",
		"左右并排",
		"复制 cURL",
		">Request<",
		">Response<",
		"入参绑定",
		"Body",
		"Pretty",
		"Raw",
		"Preview",
		"Timing",
		"日志",
		"错误",
		"完整 JSON",
		"下载 JSON",
	}
	for _, want := range requiredLabels {
		if !strings.Contains(html, want) {
			t.Errorf("HTML report missing expected label %q", want)
		}
	}
	if strings.Contains(html, "前置登录 / 手机号登录") {
		t.Errorf("HTML report should not concatenate single-step subcase title as \"前置登录 / 手机号登录\"")
	}

	// Ensure embedded JSON prevents </script> injection and parses cleanly back into original values.
	if strings.Contains(html, `</script><img src=x`) {
		t.Fatal("HTML report contains unescaped </script> payload injection")
	}
	const marker = `<script id="fox-report-data" type="application/json">`
	start := strings.Index(html, marker)
	if start < 0 {
		t.Fatal("missing #fox-report-data script block")
	}
	rest := html[start+len(marker):]
	end := strings.Index(rest, `</script>`)
	if end < 0 {
		t.Fatal("unterminated #fox-report-data script block")
	}
	var decoded struct {
		EnvUpper string `json:"envUpper"`
		KPI      struct {
			TotalRequests    int `json:"totalRequests"`
			PassedRequests   int `json:"passedRequests"`
			FailedRequests   int `json:"failedRequests"`
			FailedAssertions int `json:"failedAssertions"`
		} `json:"kpi"`
		Steps []struct {
			TraceID         string `json:"traceId"`
			ResponseHdrText string `json:"responseHeaderText"`
			ResponseBodyRaw string `json:"responseBodyRaw"`
		} `json:"steps"`
	}
	if err := json.Unmarshal([]byte(rest[:end]), &decoded); err != nil {
		t.Fatalf("embedded #fox-report-data is not valid JSON: %v", err)
	}
	if decoded.EnvUpper != "SIT" || len(decoded.Steps) != 2 || decoded.KPI.TotalRequests != 2 || decoded.KPI.PassedRequests != 1 || decoded.KPI.FailedRequests != 1 || decoded.KPI.FailedAssertions != 1 {
		t.Fatalf("unexpected decoded HTML payload: %+v", decoded)
	}
	st0 := decoded.Steps[0]
	if st0.TraceID != "req-trace-001" {
		t.Fatalf("expected X-Request-Id traceId req-trace-001, got %q", st0.TraceID)
	}
	if st0.ResponseBodyRaw != xssPayload {
		t.Fatalf("expected exact payload roundtrip, got %q", st0.ResponseBodyRaw)
	}
	if !strings.Contains(st0.ResponseHdrText, "Set-Cookie: sid=abc; Path=/") || !strings.Contains(st0.ResponseHdrText, "Set-Cookie: csrf=xyz; Path=/") {
		t.Fatalf("expected repeated Set-Cookie headers preserved, got %q", st0.ResponseHdrText)
	}
}

func TestFoxDefaultRunIDTimestampFormatAndMonotonic(t *testing.T) {
	tsRe := regexp.MustCompile(`^\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}\.\d{3}$`)
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return jsonHTTPResponse(200, `{"code":0}`), nil
	})}
	dir := t.TempDir()
	tc := &fox.TestCase{
		Config: fox.NewConfig("ts-case").SetBaseURL("https://sit.example.invalid"),
		TestSteps: []fox.IStep{
			fox.NewStep("ok").GET("/ok").Validate().AssertEqual("status_code", 200),
		},
	}

	r1 := fox.NewRunner(t).AllowWithoutEnv().WithEnv("sit").WithHTTPClient(client).WithReportDir(dir)
	if err := r1.Run(tc); err != nil {
		t.Fatalf("run 1 failed: %v", err)
	}
	r2 := fox.NewRunner(t).AllowWithoutEnv().WithEnv("sit").WithHTTPClient(client).WithReportDir(dir)
	if err := r2.Run(tc); err != nil {
		t.Fatalf("run 2 failed: %v", err)
	}

	rep1, rep2 := r1.LastReport(), r2.LastReport()
	if !tsRe.MatchString(rep1.RunID) || !tsRe.MatchString(rep2.RunID) {
		t.Fatalf("expected timestamp runId YYYY-MM-DD_HH-mm-ss.SSS, got %q and %q", rep1.RunID, rep2.RunID)
	}
	if rep1.RunID == rep2.RunID || rep2.RunID < rep1.RunID {
		t.Fatalf("expected strictly monotonic runId across consecutive runs: %q -> %q", rep1.RunID, rep2.RunID)
	}
	for _, rp := range []*fox.RunReport{rep1, rep2} {
		for _, suffix := range []string{".html", ".fox-report.json", ".safe-report.json", ".junit.xml"} {
			if _, err := os.Stat(rp.ArtifactPath(dir, suffix)); err != nil {
				t.Fatalf("missing timestamped artifact %s%s: %v", rp.RunID, suffix, err)
			}
		}
	}
	// Default timestamp RunID must also satisfy fox.safe-report/v1 schema validation.
	safeRaw, err := os.ReadFile(rep1.ArtifactPath(dir, ".safe-report.json"))
	if err != nil {
		t.Fatal(err)
	}
	assertValidSafeReportV1(t, safeRaw)
}

func TestFoxReportTimingEndReqGUIDTokensLayoutAndUnits(t *testing.T) {
	guid32Re := regexp.MustCompile(`^[0-9a-f]{32}$`)
	rawToken := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.plain-token-no-redaction"
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.Header.Get("X-Auth-Token") != rawToken {
			return jsonHTTPResponse(401, `{"code":401}`), nil
		}
		return jsonHTTPResponse(200, `{"code":0}`), nil
	})}

	dir := t.TempDir()
	tc := &fox.TestCase{
		Config: fox.NewConfig("accept-5-fixes").SetBaseURL("https://sit.example.invalid"),
		TestSteps: []fox.IStep{
			fox.NewStep("verify-token-and-timing").
				POST("/api/v1/check").
				WithHeader("X-Auth-Token", rawToken).
				WithJSON(map[string]any{"ok": true}).
				Validate().
				AssertEqual("status_code", 200),
		},
	}

	r := fox.NewRunner(t).AllowWithoutEnv().WithEnv("sit").WithHTTPClient(client).WithReportDir(dir)
	if err := r.Run(tc); err != nil {
		t.Fatalf("Runner.Run failed: %v", err)
	}
	rep := r.LastReport()
	if len(rep.Cases) != 1 || len(rep.Cases[0].Steps) != 1 {
		t.Fatalf("unexpected report cases/steps: %+v", rep)
	}
	st := rep.Cases[0].Steps[0]
	// Fix #3: EndedAtMs & DurationMs must be populated on the returned StepReport.
	if st.StartedAtMs <= 0 || st.EndedAtMs < st.StartedAtMs {
		t.Fatalf("expected non-zero EndedAtMs >= StartedAtMs on StepReport, got start=%d end=%d", st.StartedAtMs, st.EndedAtMs)
	}
	// Fix #4: RequestRecord.ReqID must be a 32-char lowercase hex GUID.
	if st.Request == nil || !guid32Re.MatchString(st.Request.ReqID) {
		t.Fatalf("expected 32-char hex ReqID on RequestRecord, got %+v", st.Request)
	}

	htmlBytes, err := os.ReadFile(rep.ArtifactPath(dir, ".html"))
	if err != nil {
		t.Fatal(err)
	}
	html := string(htmlBytes)

	// Fix #1: Grid align-items: start & align-content: start prevent vertical white-space stretching below URL bar.
	for _, want := range []string{`align-items: start;`, `align-content:start`, `align-self:start`} {
		if !strings.Contains(html, want) {
			t.Errorf("HTML CSS missing anti-stretch rule %q", want)
		}
	}
	// Fix #2: X-Auth-Token must NOT be redacted.
	if !strings.Contains(html, rawToken) || strings.Contains(html, "REDACTED") {
		t.Fatalf("expected raw X-Auth-Token in HTML without REDACTED masking")
	}

	// Verify Fix #4 (32-char GUID req on step & logs) and Fix #5 (unit conversion >=1000ms -> s/m/h)
	// including fallback on historical report where EndedAtMs=0 and DurationMs=1001..38079.
	now := time.Now()
	synthetic := &fox.RunReport{
		RunID:      "2026-12-04_15-33-50.791",
		Env:        "sit",
		StartedAt:  now,
		EndedAt:    now.Add(38079 * time.Millisecond),
		DurationMs: 38079,
		Success:    true,
		Cases: []fox.CaseReport{
			{
				Name:        "duration-and-guid-fallback",
				State:       "passed",
				StartedAtMs: now.UnixMilli(),
				EndedAtMs:   now.Add(38079 * time.Millisecond).UnixMilli(),
				DurationMs:  38079,
				Steps: []fox.StepReport{
					{
						StepID:      "step-1",
						Name:        "step-1001ms",
						Type:        fox.StepTypeRequest,
						State:       "passed",
						StartedAtMs: now.UnixMilli(),
						EndedAtMs:   0, // legacy JSON missing endedAtMs
						DurationMs:  1001,
						Request: &fox.RequestRecord{
							Method:  "POST",
							URL:     "https://sit.example.invalid/a",
							Headers: map[string]string{"X-Auth-Token": rawToken},
						},
						Response: &fox.ResponseRecord{
							StatusCode: 200,
							Body:       `{"code":0}`,
							DurationMs: 1001,
						},
					},
					{
						StepID:      "step-2",
						Name:        "step-hours",
						Type:        fox.StepTypeRequest,
						State:       "passed",
						StartedAtMs: now.UnixMilli(),
						EndedAtMs:   now.Add(3661500 * time.Millisecond).UnixMilli(),
						DurationMs:  3661500,
						Request:     &fox.RequestRecord{Method: "GET", URL: "https://sit.example.invalid/b"},
						Response:    &fox.ResponseRecord{StatusCode: 200, Body: `{}`, DurationMs: 93},
					},
				},
			},
		},
	}
	synBytes, err := synthetic.MarshalHTML()
	if err != nil {
		t.Fatal(err)
	}
	synHTML := string(synBytes)
	for _, wantDur := range []string{"38.079 s", "1.001 s", "1 h 1 m 1.5 s"} {
		if !strings.Contains(synHTML, wantDur) {
			t.Errorf("expected converted duration %q in HTML output", wantDur)
		}
	}

	const marker = `<script id="fox-report-data" type="application/json">`
	start := strings.Index(synHTML, marker)
	if start < 0 {
		t.Fatal("missing #fox-report-data")
	}
	rest := synHTML[start+len(marker):]
	end := strings.Index(rest, `</script>`)
	var decoded struct {
		Steps []struct {
			ReqID   string `json:"reqid"`
			TraceID string `json:"traceId"`
			EndedAt string `json:"endedAt"`
			Logs    []struct {
				Req string `json:"req"`
			} `json:"logs"`
		} `json:"steps"`
	}
	if err := json.Unmarshal([]byte(rest[:end]), &decoded); err != nil {
		t.Fatal(err)
	}
	for i, s := range decoded.Steps {
		if !guid32Re.MatchString(s.ReqID) {
			t.Errorf("step[%d] reqid=%q is not 32-char hex GUID", i, s.ReqID)
		}
		if !guid32Re.MatchString(s.TraceID) {
			t.Errorf("step[%d] traceId=%q is not 32-char hex GUID when response header absent", i, s.TraceID)
		}
		if s.EndedAt == "" || s.EndedAt == "—" {
			t.Errorf("step[%d] endedAt should be populated, got %q", i, s.EndedAt)
		}
		for j, lg := range s.Logs {
			if !guid32Re.MatchString(lg.Req) {
				t.Errorf("step[%d].logs[%d].req=%q is not 32-char hex GUID", i, j, lg.Req)
			}
		}
	}
}
