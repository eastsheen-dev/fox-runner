package fox_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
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
	"gopkg.in/yaml.v3"
)

func TestBatch3_CachedJSONExtractAndValidate(t *testing.T) {
	client := &http.Client{
		Transport: rtFunc(func(_ *http.Request) (*http.Response, error) {
			return memResp(http.StatusOK, `{"code":0,"data":{"items":[10,20,30],"name":"shop"}}`, nil), nil
		}),
	}
	tc := &fox.TestCase{
		Config: fox.NewConfig("cached-json").SetBaseURL("https://example.test").ExportVars("name", "second"),
		TestSteps: []fox.IStep{
			fox.NewStep("fetch").
				GET("/items").
				Extract().
				WithJmesPath("$.code", "code").
				WithJmesPath("$.data.name", "name").
				WithJmesPath("$.data.items.1", "second").
				Validate().
				AssertEqual("$.code", 0).
				AssertEqual("$.data.name", "shop").
				AssertLengthEqual("$.data.items", 3),
		},
	}
	r := fox.NewRunner(nil).WithEnv("sit").WithOutput(io.Discard).WithHTTPClient(client)
	if err := r.Run(tc); err != nil {
		t.Fatalf("expected success, got err=%v", err)
	}
	exports := r.LastReport().Cases[0].Exports
	if exports["name"] != "shop" || exports["second"] != json.Number("20") {
		t.Fatalf("unexpected exports: %#v", exports)
	}
}

func TestBatch3_JSONFieldArrayGrowthCap(t *testing.T) {
	var gotBody string
	client := &http.Client{
		Transport: rtFunc(func(req *http.Request) (*http.Response, error) {
			raw, _ := io.ReadAll(req.Body)
			gotBody = string(raw)
			return memResp(http.StatusOK, `{"ok":true}`, nil), nil
		}),
	}

	okCase := &fox.TestCase{
		Config: fox.NewConfig("json-field-ok").SetBaseURL("https://example.test"),
		TestSteps: []fox.IStep{
			fox.NewStep("patch").
				POST("/submit").
				WithJSON(map[string]any{"items": []any{"first"}}).
				WithJSONField("$.items[2]", "third").
				Validate().AssertEqual("status_code", 200),
		},
	}
	r := fox.NewRunner(nil).WithEnv("sit").WithOutput(io.Discard).WithHTTPClient(client)
	if err := r.Run(okCase); err != nil {
		t.Fatalf("expected index <= 1024 to succeed, got %v", err)
	}
	if !strings.Contains(gotBody, `"third"`) {
		t.Fatalf("expected patched array body, got %s", gotBody)
	}

	oomCase := &fox.TestCase{
		Config: fox.NewConfig("json-field-cap").SetBaseURL("https://example.test"),
		TestSteps: []fox.IStep{
			fox.NewStep("patch-oom").
				POST("/submit").
				WithJSON(map[string]any{"items": []any{}}).
				WithJSONField("$.items[1025]", "too-big"),
		},
	}
	r2 := fox.NewRunner(nil).WithEnv("sit").WithOutput(io.Discard).WithHTTPClient(client)
	err := r2.Run(oomCase)
	if err == nil || r2.LastReport().Cases[0].ErrorKind != fox.ErrConfig {
		t.Fatalf("expected ErrConfig on index > 1024, got err=%v case=%+v", err, r2.LastReport().Cases[0])
	}
}

func TestBatch3_MultiValueQueryParamsAndPathEncode(t *testing.T) {
	var seenURL string
	client := &http.Client{
		Transport: rtFunc(func(req *http.Request) (*http.Response, error) {
			seenURL = req.URL.String()
			return memResp(http.StatusOK, `{"ok":true}`, nil), nil
		}),
	}

	tc := &fox.TestCase{
		Config: fox.NewConfig("query-and-path").
			WithVariables(map[string]any{
				"base":    "https://example.test/api",
				"segment": "a/b space",
			}),
		TestSteps: []fox.IStep{
			fox.NewStep("get").
				GET("$base/items/${path_encode($segment)}").
				WithParams(map[string]any{
					"tag": []string{"alpha", "beta"},
					"ids": []any{1, 2},
				}).
				Validate().AssertEqual("status_code", 200),
		},
	}
	r := fox.NewRunner(nil).WithEnv("sit").WithOutput(io.Discard).WithHTTPClient(client)
	if err := r.Run(tc); err != nil {
		t.Fatalf("expected success, got %v", err)
	}
	if !strings.HasPrefix(seenURL, "https://example.test/api/items/a%2Fb%20space?") {
		t.Fatalf("unexpected encoded URL (base URL must stay unescaped, segment escaped): %s", seenURL)
	}
	if !strings.Contains(seenURL, "tag=alpha") || !strings.Contains(seenURL, "tag=beta") ||
		!strings.Contains(seenURL, "ids=1") || !strings.Contains(seenURL, "ids=2") {
		t.Fatalf("expected multi-value query params in URL, got %s", seenURL)
	}
}

func TestBatch3_ParametersBOMDuplicatesStopOnFailAndProduct(t *testing.T) {
	tmp := t.TempDir()
	csvPath := filepath.Join(tmp, "rows.csv")
	// Prepend UTF-8 BOM (\xEF\xBB\xBF) before first header column "user"
	csvData := "\xef\xbb\xbfuser,code\nalice,200\nbob,500\ncharlie,200\n"
	if err := os.WriteFile(csvPath, []byte(csvData), 0o644); err != nil {
		t.Fatal(err)
	}
	rows, err := fox.ParametersFromCSVFile(csvPath)
	if err != nil {
		t.Fatalf("ParametersFromCSVFile: %v", err)
	}
	if len(rows) != 3 || rows[0].Vars["user"] != "alice" {
		t.Fatalf("BOM header not stripped cleanly: %#v", rows[0].Vars)
	}

	// StopOnFail stops after bob fails, skipping charlie
	calls := 0
	client := &http.Client{
		Transport: rtFunc(func(req *http.Request) (*http.Response, error) {
			calls++
			status := http.StatusOK
			if strings.Contains(req.URL.RawQuery, "user=bob") {
				status = http.StatusInternalServerError
			}
			return memResp(status, `{}`, nil), nil
		}),
	}
	tc := &fox.TestCase{
		Config: fox.NewConfig("param-case").SetBaseURL("https://example.test"),
		TestSteps: []fox.IStep{
			fox.NewStep("call").GET("/check").WithParams(map[string]any{"user": "$user"}).Validate().AssertEqual("status_code", 200),
		},
	}
	r := fox.NewRunner(nil).WithEnv("sit").WithOutput(io.Discard).WithHTTPClient(client).WithFailurePolicy(fox.FailurePolicyStopOnFail)
	err = r.RunWithParameters(tc, rows)
	if err == nil || calls != 2 || len(r.LastReport().Cases) != 2 {
		t.Fatalf("expected StopOnFail after 2nd row, got err=%v calls=%d cases=%d", err, calls, len(r.LastReport().Cases))
	}

	// Duplicate row names fail with ErrConfig
	dupRows := []fox.ParameterRow{
		{Name: "same", Vars: map[string]any{"user": "a"}},
		{Name: "same", Vars: map[string]any{"user": "b"}},
	}
	rDup := fox.NewRunner(nil).WithEnv("sit").WithOutput(io.Discard).WithHTTPClient(client)
	errDup := rDup.RunWithParameters(tc, dupRows)
	if errDup == nil || rDup.LastReport().Cases[0].ErrorKind != fox.ErrConfig {
		t.Fatalf("expected ErrConfig on duplicate parameter row names, got err=%v cases=%+v", errDup, rDup.LastReport().Cases)
	}

	// Cartesian product in Go DSL & YAML parameters.product
	prodRows, err := fox.ParametersProduct(
		fox.ParameterAxis{Name: "locale", Values: []any{"zh-CN", "en-US"}},
		fox.ParameterAxis{Name: "role", Values: []any{"guest", "member"}},
	)
	if err != nil || len(prodRows) != 4 {
		t.Fatalf("ParametersProduct failed: len=%d err=%v", len(prodRows), err)
	}
	if prodRows[0].Name != "locale=zh-CN_role=guest" {
		t.Fatalf("unexpected product row name: %q", prodRows[0].Name)
	}

	yamlSpec := `
config:
  id: yaml_product
  name: YAML Product
  base_url: https://example.test
parameters:
  product:
    channel: [app, web]
    tier: [1, 2]
teststeps:
  - name: check
    request:
      method: GET
      url: /matrix
      params:
        c: $channel
        t: $tier
    validate:
      - eq: [status_code, 200]
`
	yamlTC, err := fox.LoadTestCaseBytes([]byte(yamlSpec), "yaml", filepath.Join(tmp, "matrix.yaml"))
	if err != nil {
		t.Fatalf("LoadTestCaseBytes product: %v", err)
	}
	calls = 0
	rProd := fox.NewRunner(nil).WithEnv("sit").WithOutput(io.Discard).WithHTTPClient(client)
	if err := rProd.Run(yamlTC); err != nil || calls != 4 {
		t.Fatalf("expected 4 requests for 2x2 product, got calls=%d err=%v cases=%+v", calls, err, rProd.LastReport().Cases)
	}
}

func TestBatch3_DotEnvBaseDirResolution(t *testing.T) {
	tmp := t.TempDir()
	if err := os.WriteFile(filepath.Join(tmp, ".env"), []byte("CUSTOM_DOTENV_TOKEN=from_workdir_dotenv\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var gotHeader string
	client := &http.Client{
		Transport: rtFunc(func(req *http.Request) (*http.Response, error) {
			gotHeader = req.Header.Get("X-Dot-Token")
			return memResp(http.StatusOK, `{}`, nil), nil
		}),
	}
	tc := &fox.TestCase{
		Config: fox.NewConfig("dotenv-case").SetBaseURL("https://example.test"),
		TestSteps: []fox.IStep{
			fox.NewStep("ping").GET("/ping").WithHeader("X-Dot-Token", "${ENV(CUSTOM_DOTENV_TOKEN)}").Validate().AssertEqual("status_code", 200),
		},
	}
	r := fox.NewRunner(nil).WithEnv("sit").WithOutput(io.Discard).WithWorkDir(tmp).WithHTTPClient(client)
	if err := r.Run(tc); err != nil || gotHeader != "from_workdir_dotenv" {
		t.Fatalf("expected .env from WorkDir, got err=%v header=%q", err, gotHeader)
	}
}

func TestBatch3_BooleanTagExpressionsAndRunSuiteT(t *testing.T) {
	s := fox.NewSuite()
	mk := func(id string, tags ...string) fox.CaseEntry {
		return fox.CaseEntry{
			ID:   id,
			Name: id,
			Tags: tags,
			Factory: func() fox.ITestCase {
				return &fox.TestCase{
					Config: fox.NewConfig(id).WithID(id).SetBaseURL("https://example.test"),
					TestSteps: []fox.IStep{
						fox.NewStep("ok").GET("/ok").Validate().AssertEqual("status_code", 200),
					},
				}
			},
		}
	}
	for _, entry := range []fox.CaseEntry{
		mk("c1", "shop", "positive", "smoke"),
		mk("c2", "shop", "negative"),
		mk("c3", "hearing", "positive", "slow"),
	} {
		if err := s.Register(entry); err != nil {
			t.Fatal(err)
		}
	}

	// AND + NOT: shop+positive and !slow => only c1
	matched, err := s.Filter(fox.FilterOptions{Tags: []string{"shop+positive", "!slow"}})
	if err != nil || len(matched) != 1 || matched[0].ID != "c1" {
		t.Fatalf("expected only c1 for shop+positive & !slow, got err=%v matched=%+v", err, matched)
	}
	// OR within one item: negative,hearing => c2 and c3
	matchedOr, err := s.Filter(fox.FilterOptions{Tags: []string{"negative,hearing"}})
	if err != nil || len(matchedOr) != 2 || matchedOr[0].ID != "c2" || matchedOr[1].ID != "c3" {
		t.Fatalf("expected c2 and c3 for OR expression, got err=%v matched=%+v", err, matchedOr)
	}

	// Suite.RunT subtests with FOX_ENV set: empty filter match skips cleanly without failing outer test
	t.Setenv("FOX_ENV", "sit")
	t.Run("empty-match-skips", func(t *testing.T) {
		s.RunT(t, fox.FilterOptions{Tags: []string{"nonexistent_tag_xyz"}})
	})
}

func TestBatch3_ZeroStepCaseFailsEverywhere(t *testing.T) {
	emptyTC := &fox.TestCase{
		Config:    fox.NewConfig("zero-steps").WithID("zero_steps"),
		TestSteps: nil,
	}
	r := fox.NewRunner(nil).WithEnv("sit").WithOutput(io.Discard)
	err := r.Run(emptyTC)
	rep := r.LastReport()
	if err == nil || rep.Success || len(rep.Cases) != 1 {
		t.Fatalf("expected 0-step case to fail, got err=%v rep=%+v", err, rep)
	}
	cr := rep.Cases[0]
	if cr.State != "failed" || cr.ErrorKind != fox.ErrConfig {
		t.Fatalf("expected state=failed kind=config, got state=%q kind=%q err=%q", cr.State, cr.ErrorKind, cr.Error)
	}

	junitBytes, err := rep.MarshalJUnitXML()
	if err != nil {
		t.Fatalf("MarshalJUnitXML: %v", err)
	}
	if !strings.Contains(string(junitBytes), "<failure") {
		t.Fatalf("expected <failure> in JUnit XML for 0-step case, got %s", string(junitBytes))
	}

	safeBytes, err := rep.MarshalSafeReportV1(fox.SafeReportOptions{})
	if err != nil {
		t.Fatalf("MarshalSafeReportV1: %v", err)
	}
	if !strings.Contains(string(safeBytes), `"state": "failed"`) {
		t.Fatalf("expected failed state in safe-report v1, got %s", string(safeBytes))
	}
}

func TestBatch3_DeclarativeValidationAndRepoSchemaCheck(t *testing.T) {
	invalidCases := []struct {
		name string
		yaml string
		want string
	}{
		{
			name: "zero-config-timeout",
			yaml: "config:\n  name: bad\n  timeout_ms: 0\nteststeps:\n  - name: s\n    request:\n      method: GET\n      url: https://example.test\n",
			want: "config.timeout_ms must be > 0",
		},
		{
			name: "negative-step-timeout",
			yaml: "config:\n  name: bad\nteststeps:\n  - name: s\n    request:\n      method: GET\n      url: https://example.test\n      timeout_ms: -10\n",
			want: "request.timeout_ms must be > 0",
		},
		{
			name: "json-and-json-file-conflict",
			yaml: "config:\n  name: bad\nteststeps:\n  - name: s\n    request:\n      method: POST\n      url: https://example.test\n      json: {a: 1}\n      json_file: data/body.json\n",
			want: "cannot combine `request.json` and `request.json_file`",
		},
		{
			name: "json-and-form-conflict",
			yaml: "config:\n  name: bad\nteststeps:\n  - name: s\n    request:\n      method: POST\n      url: https://example.test\n      json: {a: 1}\n      form: {b: 2}\n",
			want: "cannot combine multiple body encodings",
		},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := fox.LoadTestCaseBytes([]byte(tc.yaml), "yaml", "bad.yaml")
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected error containing %q, got %v", tc.want, err)
			}
			if fox.KindOf(err) != fox.ErrConfig {
				t.Fatalf("expected ErrConfig, got %s (%v)", fox.KindOf(err), err)
			}
		})
	}

	// Validate every declarative .yaml/.yml/.json case file under ../testcase against ../docs/fox-case.schema.json
	schemaPath := filepath.Join("..", "docs", "fox-case.schema.json")
	schemaSet, schemaName, err := contracttest.LoadSingleSchema(schemaPath)
	if err != nil {
		t.Fatalf("LoadSingleSchema(%s): %v", schemaPath, err)
	}
	testcaseDir := filepath.Join("..", "testcase")
	if st, statErr := os.Stat(testcaseDir); statErr != nil || !st.IsDir() {
		examplesDir := filepath.Join("..", "examples")
		if exSt, exErr := os.Stat(examplesDir); exErr == nil && exSt.IsDir() {
			testcaseDir = examplesDir
		} else {
			testcaseDir = t.TempDir()
			synthYAML := `config:
  id: synth_schema_check
  name: Standalone framework schema validation fixture
  tags: [smoke, readonly]
teststeps:
  - name: ping
    request:
      method: GET
      url: /ping
    validate:
      - eq: ["status_code", 200]
`
			if wErr := os.WriteFile(filepath.Join(testcaseDir, "synth.yaml"), []byte(synthYAML), 0o644); wErr != nil {
				t.Fatal(wErr)
			}
		}
	}
	checked := 0
	err = filepath.WalkDir(testcaseDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			base := d.Name()
			if base == "config" || base == "data" || strings.HasPrefix(base, ".") {
				return filepath.SkipDir
			}
			return nil
		}
		isCase, err := fox.IsDeclarativeCaseFile(path)
		if err != nil {
			return err
		}
		if !isCase {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		var doc any
		ext := strings.ToLower(filepath.Ext(path))
		if ext == ".json" {
			dec := json.NewDecoder(bytes.NewReader(raw))
			dec.UseNumber()
			if err := dec.Decode(&doc); err != nil {
				return err
			}
		} else {
			if err := yaml.Unmarshal(raw, &doc); err != nil {
				return err
			}
		}
		if err := schemaSet.ValidateValue(schemaName, doc); err != nil {
			t.Errorf("declarative case %s failed docs/fox-case.schema.json validation: %v", path, err)
		}
		checked++
		return nil
	})
	if err != nil {
		t.Fatalf("walk testcase dir: %v", err)
	}
	if checked == 0 {
		t.Fatalf("expected at least 1 declarative case in ../testcase to be validated against fox-case.schema.json")
	}
}

func TestReviewFixes_PlatformRedactionBoundaryEnvAndReports(t *testing.T) {
	// 1. Platform mode auto-upgrades RedactOff -> RedactMask acrossfox-report/HTML/safe-report and preserves SensitiveVars.
	client := &http.Client{
		Transport: rtFunc(func(_ *http.Request) (*http.Response, error) {
			return memResp(http.StatusOK, `{"code":0,"customSecretField":"super_secret_custom_value_999"}`, nil), nil
		}),
	}
	pSuite := fox.NewSuite()
	_ = pSuite.Register(fox.CaseEntry{
		ID: "plat_redact_auto",
		Factory: func() fox.ITestCase {
			return &fox.TestCase{
				Config: fox.NewConfig("plat_redact_auto").
					SetBaseURL("https://mock.invalid").
					SensitiveVars("customSecretField").
					ExportVars("customSecretField"),
				TestSteps: []fox.IStep{
					fox.NewStep("fetch").
						GET("/secret").
						WithHeader("X-Auth-Token", "raw_client_token_abcdef123456").
						Extract().WithJmesPath("$.customSecretField", "customSecretField").
						Validate().AssertEqual("status_code", 200),
				},
			}
		},
	})
	repDir := t.TempDir()
	platRep, platErr := fox.NewRunner(nil).WithOutput(io.Discard).WithHTTPClient(client).RunPlatform(fox.PlatformRunConfig{
		Env:              "sit",
		TenantID:         "t-1",
		ProjectID:        "p-1",
		BusinessModuleID: "m-1",
		ReportDir:        repDir,
	}, pSuite.List())
	if platErr != nil {
		t.Fatalf("RunPlatform failed: %v", platErr)
	}
	if platRep.RedactMode != string(fox.RedactMask) {
		t.Fatalf("expected platform mode to auto-upgrade RedactMode to mask, got %q", platRep.RedactMode)
	}
	foxJSON, _ := json.Marshal(platRep)
	htmlOut, _ := platRep.MarshalHTML()
	safeOut, _ := platRep.MarshalSafeReportV1(fox.SafeReportOptions{
		TenantID:         "t-1",
		ProjectID:        "p-1",
		BusinessModuleID: "m-1",
	})
	for name, blob := range map[string][]byte{"fox-report": foxJSON, "html": htmlOut, "safe-report": safeOut} {
		if bytes.Contains(blob, []byte("raw_client_token_abcdef123456")) || bytes.Contains(blob, []byte("super_secret_custom_value_999")) {
			t.Fatalf("%s leaked raw token or SensitiveVars secret in platform mode", name)
		}
	}

	// 2. Declarative parameters:<file> & testcase:<file> enforce workspace boundary in platform mode.
	wsDir := filepath.Join(t.TempDir(), "ws")
	outsideDir := t.TempDir()
	_ = os.MkdirAll(wsDir, 0o755)
	outsideCSV := filepath.Join(outsideDir, "secret.csv")
	_ = os.WriteFile(outsideCSV, []byte("user\nalice\n"), 0o600)
	caseYAML := filepath.Join(wsDir, "escape.yaml")
	_ = os.WriteFile(caseYAML, []byte("config:\n  id: esc_csv\n  name: esc_csv\n  base_url: https://mock.invalid\nparameters: ../secret.csv\nteststeps:\n  - name: s\n    request:\n      method: GET\n      url: /ok\n"), 0o600)
	// Relative ../secret.csv resolves outside wsDir
	escapeSpec := "config:\n  id: esc_csv\n  name: esc_csv\n  base_url: https://mock.invalid\nparameters: " + outsideCSV + "\nteststeps:\n  - name: s\n    request:\n      method: GET\n      url: /ok\n"
	_ = os.WriteFile(caseYAML, []byte(escapeSpec), 0o600)

	escSuite := fox.NewSuite()
	_ = escSuite.Register(fox.CaseEntry{
		ID:      "esc_csv",
		WorkDir: wsDir,
		File:    caseYAML,
	})
	_, escErr := fox.NewRunner(nil).WithOutput(io.Discard).WithHTTPClient(client).RunPlatform(fox.PlatformRunConfig{
		Env:              "sit",
		TenantID:         "t-1",
		ProjectID:        "p-1",
		BusinessModuleID: "m-1",
		WorkDir:          wsDir,
	}, escSuite.List())
	if escErr == nil || !strings.Contains(escErr.Error(), "outside workspace boundary") {
		t.Fatalf("expected declarative parameters file outside workspace boundary to be blocked, got: %v", escErr)
	}

	// 3. Ancestor envs.json protectedEnvs gate blocks unconfirmed protected env when WorkDir is inside a nested subpackage.
	gateRoot := t.TempDir()
	subPkgDir := filepath.Join(gateRoot, "testcase", "shop", "app", "login")
	if mkErr := os.MkdirAll(subPkgDir, 0o755); mkErr != nil {
		t.Fatal(mkErr)
	}
	if wErr := os.WriteFile(filepath.Join(gateRoot, "go.mod"), []byte("module example.invalid/cases\n\ngo 1.24\n"), 0o644); wErr != nil {
		t.Fatal(wErr)
	}
	if wErr := os.WriteFile(filepath.Join(gateRoot, "testcase", "envs.json"), []byte(`{"defaultEnvs":["sit","uat-protected"],"protectedEnvs":["uat-protected"]}`), 0o644); wErr != nil {
		t.Fatal(wErr)
	}
	gateErr := fox.NewRunner(nil).WithEnv("uat-protected").WithWorkDir(subPkgDir).WithOutput(io.Discard).Run(&fox.TestCase{
		Config:    fox.NewConfig("pro_gate").SetBaseURL("https://mock.invalid"),
		TestSteps: []fox.IStep{fox.NewStep("s").GET("/ok")},
	})
	if gateErr == nil || fox.KindOf(gateErr) != fox.ErrGate {
		t.Fatalf("expected ErrGate for unconfirmed protected env in nested subpackage, got %v", gateErr)
	}

	// 4. Failed CallRefCase Export("missing") wrapper step preserved in safe-report/v1 & HTML,
	//    and failed 0-step case is NOT marked skipped in HTML.
	subOK := &fox.TestCase{
		Config:    fox.NewConfig("sub_ok").WithID("sub_ok").AsSubCase().SetBaseURL("https://mock.invalid"),
		TestSteps: []fox.IStep{fox.NewStep("ping").GET("/ping").Validate().AssertEqual("status_code", 200)},
	}
	parentFailExport := &fox.TestCase{
		Config: fox.NewConfig("parent_fail_export").WithID("parent_fail_export"),
		TestSteps: []fox.IStep{
			fox.NewStep("call_sub").CallRefCase(subOK).Export("nonexistentVar"),
		},
	}
	rSub := fox.NewRunner(nil).WithEnv("sit").WithOutput(io.Discard).WithHTTPClient(client)
	if err := rSub.Run(parentFailExport); err == nil {
		t.Fatal("expected missing Export var to fail")
	}
	subSafe, err := rSub.LastReport().MarshalSafeReportV1(fox.SafeReportOptions{EnvironmentID: "sit"})
	if err != nil {
		t.Fatalf("MarshalSafeReportV1 on failed wrapper step: %v", err)
	}
	if !strings.Contains(string(subSafe), `"state": "failed"`) || !strings.Contains(string(subSafe), "nonexistentVar") {
		t.Fatalf("expected failed wrapper step in safe-report, got: %s", string(subSafe))
	}
	zeroRunner := fox.NewRunner(nil).WithEnv("sit").WithOutput(io.Discard)
	_ = zeroRunner.Run(&fox.TestCase{Config: fox.NewConfig("empty_0").WithID("empty_0")})
	zeroHTML, err := zeroRunner.LastReport().MarshalHTML()
	if err != nil {
		t.Fatalf("MarshalHTML on 0-step case: %v", err)
	}
	if strings.Contains(string(zeroHTML), `"skipped":true`) {
		t.Fatalf("0-step failed case must have skipped:false in HTML payload")
	}

	// 5. Standalone WithJSONField without WithJSON/WithJSONFile fails with ErrConfig (pre-request).
	rStandalone := fox.NewRunner(nil).WithEnv("sit").WithOutput(io.Discard).WithHTTPClient(client)
	sErr := rStandalone.Run(&fox.TestCase{
		Config: fox.NewConfig("standalone_json_field").SetBaseURL("https://mock.invalid"),
		TestSteps: []fox.IStep{
			fox.NewStep("bad").POST("/x").WithJSONField("$.a", 1),
		},
	})
	if sErr == nil || fox.KindOf(sErr) != fox.ErrConfig {
		t.Fatalf("expected ErrConfig for standalone WithJSONField, got %v (kind=%s)", sErr, fox.KindOf(sErr))
	}
}

func TestDirectJSONPathDataStringAndNestedReportsDir(t *testing.T) {
	tmp := t.TempDir()
	dataPath := filepath.Join(tmp, "data.json")
	if err := os.WriteFile(dataPath, []byte(`{
		"accounts": {"positive": {"tel": "18912345678", "vcode": "888888", "quota": 42, "vip": true}},
		"special.key": {"label": "bracket-ok"}
	}`), 0o600); err != nil {
		t.Fatal(err)
	}

	var gotPayload map[string]any
	client := &http.Client{
		Transport: rtFunc(func(req *http.Request) (*http.Response, error) {
			raw, _ := io.ReadAll(req.Body)
			dec := json.NewDecoder(bytes.NewReader(raw))
			dec.UseNumber()
			_ = dec.Decode(&gotPayload)
			return memResp(http.StatusOK, `{"code":0,"data":{"tel":"18912345678"}}`, nil), nil
		}),
	}

	tc := &fox.TestCase{
		Config: fox.NewConfig("direct-jsonpath").
			SetBaseURL("https://mock.invalid").
			WithDataFile("data.json").
			WithVariables(map[string]any{
				"tel":     "$.accounts.positive.tel",
				"quota":   "$.accounts.positive.quota",
				"vip":     "$.accounts.positive.vip",
				"bracket": "$['special.key'].label",
				"escaped": "$$.literal.not_jsonpath",
			}),
		TestSteps: []fox.IStep{
			fox.NewStep("login_by_tel-登录").
				POST("/login").
				WithJSON(map[string]any{
					"tel":     "$tel",
					"vcode":   "$.accounts.positive.vcode",
					"quota":   "$quota",
					"vip":     "$vip",
					"bracket": "$bracket",
					"escaped": "$escaped",
				}).
				Validate().
				AssertEqual("status_code", 200).
				AssertEqual("$.code", 0).
				AssertEqual("$.data.tel", "$tel"),
		},
	}

	repRoot := filepath.Join(tmp, fox.DefaultReportDir)
	r := fox.NewRunner(nil).WithEnv("sit").WithWorkDir(tmp).WithReportDir(repRoot).WithOutput(io.Discard).WithHTTPClient(client)
	if err := r.Run(tc); err != nil {
		t.Fatalf("direct JSONPath run failed: %v", err)
	}
	if gotPayload["tel"] != "18912345678" ||
		gotPayload["vcode"] != "888888" ||
		gotPayload["quota"] != json.Number("42") ||
		gotPayload["vip"] != true ||
		gotPayload["bracket"] != "bracket-ok" ||
		gotPayload["escaped"] != "$.literal.not_jsonpath" {
		t.Fatalf("unexpected resolved JSON payload: %#v", gotPayload)
	}

	rep := r.LastReport()
	wantHTML := filepath.Join(repRoot, rep.ReportDateDir(), rep.ReportBaseName(), rep.ReportBaseName()+".html")
	if rep.ArtifactPath(repRoot, ".html") != wantHTML {
		t.Fatalf("ArtifactPath mismatch: got %q, want %q", rep.ArtifactPath(repRoot, ".html"), wantHTML)
	}
	if _, err := os.Stat(wantHTML); err != nil {
		t.Fatalf("expected nested report file at %s: %v", wantHTML, err)
	}

	// Missing JSONPath must return ErrConfig cleanly before HTTP execution.
	badTC := &fox.TestCase{
		Config: fox.NewConfig("missing-jsonpath").
			SetBaseURL("https://mock.invalid").
			WithDataFile("data.json").
			WithVariables(map[string]any{"missing": "$.accounts.nonexistent.tel"}),
		TestSteps: []fox.IStep{fox.NewStep("s").GET("/ok")},
	}
	badErr := fox.NewRunner(nil).WithEnv("sit").WithWorkDir(tmp).WithOutput(io.Discard).WithHTTPClient(client).Run(badTC)
	if badErr == nil || fox.KindOf(badErr) != fox.ErrConfig {
		t.Fatalf("expected ErrConfig on missing direct JSONPath, got %v", badErr)
	}
}

func TestHardening_AllRegressionChecks(t *testing.T) {
	// H01: chained WithEnvs in catalog + runtime entryEnvs/cfgEnvs intersection
	catRoot := t.TempDir()
	_ = os.WriteFile(filepath.Join(catRoot, "go.mod"), []byte("module example.invalid/h01\n\ngo 1.24\n"), 0o600)
	_ = os.MkdirAll(filepath.Join(catRoot, "testcase", "demo"), 0o755)
	_ = os.WriteFile(filepath.Join(catRoot, "testcase", "demo", "c_case.go"), []byte(`package demo
import "github.com/eastsheen-dev/fox-runner/fox"
func NewChainedEnvCase() *fox.TestCase {
	return &fox.TestCase{
		Config: fox.NewConfig("chain").WithID("chain_id").WithEnvs("sit", "pro").WithEnvs("sit"),
		TestSteps: []fox.IStep{fox.NewStep("s").GET("https://mock.invalid/ok")},
	}
}
`), 0o600)
	manifest, err := catalog.ScanEntrypoints(filepath.Join(catRoot, "testcase"), catalog.CatalogOptions{})
	if err != nil || len(manifest.Interfaces) != 1 {
		t.Fatalf("ScanCatalog failed: %v", err)
	}
	if gotEnvs := strings.Join(manifest.Interfaces[0].Environments, ","); gotEnvs != "sit" {
		t.Fatalf("H01 chained WithEnvs expected [sit], got %v", manifest.Interfaces[0].Environments)
	}

	var calls atomic.Int32
	client := &http.Client{Transport: rtFunc(func(req *http.Request) (*http.Response, error) {
		calls.Add(1)
		return memResp(200, `{"code":0}`, nil), nil
	})}
	disjointSuite := fox.NewSuite()
	_ = disjointSuite.Register(fox.CaseEntry{
		ID:   "disjoint_env",
		Envs: []string{"sit"},
		Factory: func() fox.ITestCase {
			return &fox.TestCase{
				Config:    fox.NewConfig("disjoint").WithEnvs("uat"),
				TestSteps: []fox.IStep{fox.NewStep("s").GET("https://mock.invalid/ok")},
			}
		},
	})
	if err := fox.NewRunner(nil).WithEnv("sit").WithOutput(io.Discard).WithHTTPClient(client).RunSuite(disjointSuite.List()); err != nil || calls.Load() != 0 {
		t.Fatalf("H01 disjoint entryEnvs/cfgEnvs must skip with 0 calls: err=%v calls=%d", err, calls.Load())
	}

	// H02: Empty parameters fail with ErrConfig in both YAML and Go RunWithParameters
	if _, err := fox.LoadTestCaseBytes([]byte("config:\n  name: empty_params\nparameters: []\nteststeps:\n  - name: s\n    request:\n      method: GET\n      url: https://mock.invalid/ok\n"), "yaml", "e.yaml"); err == nil || fox.KindOf(err) != fox.ErrConfig {
		t.Fatalf("H02 expected ErrConfig for empty YAML parameters, got %v", err)
	}
	paramRunner := fox.NewRunner(nil).WithEnv("sit").WithOutput(io.Discard).WithHTTPClient(client)
	emptyParamErr := paramRunner.RunWithParameters(&fox.TestCase{
		Config:    fox.NewConfig("empty_go_params").SetBaseURL("https://mock.invalid"),
		TestSteps: []fox.IStep{fox.NewStep("s").GET("/ok")},
	}, nil)
	if emptyParamErr == nil || fox.KindOf(emptyParamErr) != fox.ErrConfig || paramRunner.LastReport().Success {
		t.Fatalf("H02 expected ErrConfig on nil RunWithParameters, got err=%v rep=%+v", emptyParamErr, paramRunner.LastReport())
	}

	// H04: Reused Runner clears LastReport & LastHTMLReportPath before early failure (0 callbacks)
	var cbCount atomic.Int32
	reusedClient := &http.Client{Transport: rtFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host == "cb.mock.invalid" {
			cbCount.Add(1)
		}
		return memResp(200, `{"code":0}`, nil), nil
	})}
	reuseRunner := fox.NewRunner(nil).WithEnv("sit").WithOutput(io.Discard).WithHTTPClient(reusedClient)
	if err := reuseRunner.Run(&fox.TestCase{
		Config:    fox.NewConfig("first_pass").SetBaseURL("https://mock.invalid"),
		TestSteps: []fox.IStep{fox.NewStep("s").GET("/ok")},
	}); err != nil || reuseRunner.LastReport() == nil {
		t.Fatalf("first run on reuseRunner failed: %v", err)
	}
	rep2, err2 := reuseRunner.RunPlatform(fox.PlatformRunConfig{
		Env:         "sit",
		CallbackURL: "http://cb.mock.invalid/hook",
	}, nil)
	if err2 == nil || rep2 != nil || reuseRunner.LastReport() != nil || cbCount.Load() != 0 {
		t.Fatalf("H04 reused runner leaked previous report or fired callback: rep2=%v cb=%d err=%v", rep2, cbCount.Load(), err2)
	}

	// H05: Custom RoundTripper consuming req.Body without httptrace blocks non-idempotent retry
	var postAttempts atomic.Int32
	bodyReadClient := &http.Client{Transport: rtFunc(func(req *http.Request) (*http.Response, error) {
		postAttempts.Add(1)
		_, _ = io.ReadAll(req.Body)
		return nil, errors.New("connection reset after reading body")
	})}
	noReplayTC := &fox.TestCase{
		Config: fox.NewConfig("body_read_no_replay").
			SetBaseURL("https://mock.invalid").
			WithRetryPolicy(fox.RetryPolicy{Max: 2, Backoff: time.Millisecond}),
		TestSteps: []fox.IStep{
			fox.NewStep("create").POST("/orders").WithJSON(map[string]any{"x": 1}),
		},
	}
	if err := fox.NewRunner(nil).WithEnv("sit").WithOutput(io.Discard).WithHTTPClient(bodyReadClient).Run(noReplayTC); err == nil || postAttempts.Load() != 1 {
		t.Fatalf("H05 expected 1 attempt when body read without trace, got attempts=%d err=%v", postAttempts.Load(), err)
	}

	// M01: Atomic CallRefCase Export prevents partial writes on missing export
	subPartial := &fox.TestCase{
		Config:    fox.NewConfig("sub_partial").AsSubCase().SetBaseURL("https://mock.invalid"),
		TestSteps: []fox.IStep{fox.NewStep("s").GET("/ok").Extract().WithJSONPath("$.code", "onlyPresent")},
	}
	parentPartial := &fox.TestCase{
		Config: fox.NewConfig("parent_atomic_export").SetBaseURL("https://mock.invalid"),
		TestSteps: []fox.IStep{
			fox.NewStep("call_wrapper").DynamicSteps(func(_ *fox.DynamicContext) ([]fox.IStep, error) {
				return []fox.IStep{
					fox.NewStep("call").CallRefCase(subPartial).Export("onlyPresent", "missingLater"),
					fox.NewStep("check_leaked").GET("/check").WithHeader("X-Leaked", "$onlyPresent"),
				}, nil
			}).ContinueOnError(),
		},
	}
	rAtomic := fox.NewRunner(nil).WithEnv("sit").WithOutput(io.Discard).WithHTTPClient(client)
	atomicErr := rAtomic.Run(parentPartial)
	rep := rAtomic.LastReport()
	if atomicErr == nil || rep == nil || len(rep.Cases) != 1 || len(rep.Cases[0].Steps) != 1 || rep.Cases[0].Steps[0].SubCase == nil || len(rep.Cases[0].Steps[0].SubCase.Steps) != 2 {
		t.Fatalf("M01 expected 2 sub-steps in report, got err=%v rep=%+v", atomicErr, rep)
	}
	if checkErr := rep.Cases[0].Steps[0].SubCase.Steps[1].Error; !strings.Contains(checkErr, `undefined variable "onlyPresent"`) {
		t.Fatalf("M01 expected onlyPresent NOT to be committed when missingLater fails, got subSteps[1].Error=%q (top=%v)", checkErr, atomicErr)
	}

	// M03 & M04: Case-insensitive header override + 303 redirect updates landed Method/URL & runs custom CheckRedirect
	var customRedirectSaw bool
	var seenHdr []string
	redirClient := &http.Client{
		Transport: rtFunc(func(req *http.Request) (*http.Response, error) {
			if req.URL.Path == "/start" {
				seenHdr = req.Header.Values("X-Region")
				return memResp(303, "", map[string]string{"Location": "https://mock.invalid/landed"}), nil
			}
			return memResp(200, `{"landed":true}`, nil), nil
		}),
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			customRedirectSaw = true
			return nil
		},
	}
	m34TC := &fox.TestCase{
		Config: fox.NewConfig("ci_headers_and_redir").SetBaseURL("https://mock.invalid").WithHeaders(map[string]string{"X-Region": "cn-old"}),
		TestSteps: []fox.IStep{
			fox.NewStep("go").POST("/start").WithHeader("x-region", "cn-new").WithJSON(map[string]any{"a": 1}).Validate().AssertEqual("status_code", 200),
		},
	}
	m34Runner := fox.NewRunner(nil).WithEnv("sit").WithOutput(io.Discard).WithHTTPClient(redirClient)
	if err := m34Runner.Run(m34TC); err != nil {
		t.Fatalf("M03/M04 run failed: %v", err)
	}
	if len(seenHdr) != 1 || seenHdr[0] != "cn-new" {
		t.Fatalf("M03 expected single deterministic header cn-new, got %v", seenHdr)
	}
	if !customRedirectSaw {
		t.Fatal("M04 custom CheckRedirect callback was not invoked")
	}
	stReq := m34Runner.LastReport().Cases[0].Steps[0].Request
	if stReq.Method != "GET" || stReq.URL != "https://mock.invalid/landed" {
		t.Fatalf("M04 expected landed GET https://mock.invalid/landed, got %s %s", stReq.Method, stReq.URL)
	}

	// M06: Unclosed journal marks Success=false alongside Complete=false
	jDir := t.TempDir()
	_ = fox.NewRunner(nil).WithEnv("sit").WithReportDir(jDir).WithOutput(io.Discard).WithHTTPClient(client).Run(&fox.TestCase{
		Config:    fox.NewConfig("j_case").SetBaseURL("https://mock.invalid"),
		TestSteps: []fox.IStep{fox.NewStep("s").GET("/ok")},
	})
	var jPath string
	_ = filepath.WalkDir(jDir, func(p string, d fs.DirEntry, err error) error {
		if !d.IsDir() && strings.HasSuffix(p, ".journal.ndjson") {
			jPath = p
		}
		return nil
	})
	jRaw, _ := os.ReadFile(jPath)
	jLines := strings.Split(strings.TrimSpace(string(jRaw)), "\n")
	unclosedJ := filepath.Join(jDir, "unclosed.journal.ndjson")
	_ = os.WriteFile(unclosedJ, []byte(strings.Join(jLines[:len(jLines)-1], "\n")+"\n"), 0o600)
	loadedUnclosed, err := fox.LoadRunReportFile(unclosedJ)
	if err != nil || loadedUnclosed.Success || loadedUnclosed.IsComplete() {
		t.Fatalf("M06 unclosed journal must have Success=false and Complete=false, got rep=%+v err=%v", loadedUnclosed, err)
	}

	// M08: Business failure + unwritable report dir preserves both errors and keeps LastHTMLReportPath empty
	badReportFile := filepath.Join(t.TempDir(), "not-a-dir")
	_ = os.WriteFile(badReportFile, []byte("x"), 0o600)
	m08Runner := fox.NewRunner(nil).WithEnv("sit").WithReportDir(badReportFile).WithOutput(io.Discard).WithHTTPClient(client)
	m08Err := m08Runner.Run(&fox.TestCase{
		Config:    fox.NewConfig("m08").SetBaseURL("https://mock.invalid"),
		TestSteps: []fox.IStep{fox.NewStep("fail").GET("/ok").Validate().AssertEqual("status_code", 500)},
	})
	if m08Err == nil || !strings.Contains(m08Err.Error(), "write reports") || m08Runner.LastHTMLReportPath() != "" {
		t.Fatalf("M08 expected joined report write error and empty LastHTMLReportPath, got err=%v html=%q", m08Err, m08Runner.LastHTMLReportPath())
	}

	// M14 + WithJSONFieldsAt + AssertResponseTimeLTE
	bigVal := strings.Repeat("Z", 12*1024)
	var gotBatch map[string]any
	slaClient := &http.Client{Transport: rtFunc(func(req *http.Request) (*http.Response, error) {
		raw, _ := io.ReadAll(req.Body)
		_ = json.Unmarshal(raw, &gotBatch)
		return memResp(200, `{"code":0}`, nil), nil
	})}
	dslTC := &fox.TestCase{
		Config: fox.NewConfig("dsl_helpers").SetBaseURL("https://mock.invalid"),
		TestSteps: []fox.IStep{
			fox.NewStep("submit").
				POST("/batch").
				WithJSON(map[string]any{"data": map[string]any{"items": []any{map[string]any{}}, "pad": bigVal}}).
				WithJSONFieldsAt("$.data.items[0]", map[string]any{"id": "i-1", "name": "汉堡"}).
				Validate().
				AssertEqual("status_code", 200).
				AssertResponseTimeLTE(5*time.Second, "SLA <= 5s"),
		},
	}
	dslRunner := fox.NewRunner(nil).WithEnv("sit").WithReportLimits(fox.ReportLimits{BodyKB: 1, HTMLBodyKB: 1}).WithOutput(io.Discard).WithHTTPClient(slaClient)
	if err := dslRunner.Run(dslTC); err != nil {
		t.Fatalf("WithJSONFieldsAt / AssertResponseTimeLTE failed: %v", err)
	}
	itemsArr := gotBatch["data"].(map[string]any)["items"].([]any)
	item0 := itemsArr[0].(map[string]any)
	if item0["id"] != "i-1" || item0["name"] != "汉堡" {
		t.Fatalf("WithJSONFieldsAt mismatch: %#v", item0)
	}
	htmlBytes, err := dslRunner.LastReport().MarshalHTML()
	if err != nil || !strings.Contains(string(htmlBytes), `"requestTruncated":true`) || !strings.Contains(string(htmlBytes), "request body was truncated") {
		t.Fatalf("M14 expected truncated request warning in HTML: err=%v", err)
	}

	// Negative SLA check fails cleanly
	failSLA := fox.NewRunner(nil).WithEnv("sit").WithOutput(io.Discard).WithHTTPClient(client).RunContext(context.Background(), &fox.TestCase{
		Config: fox.NewConfig("sla_fail").SetBaseURL("https://mock.invalid"),
		TestSteps: []fox.IStep{
			fox.NewStep("fast_fail").GET("/ok").Validate().AssertResponseTimeLTE(-time.Millisecond, "impossible SLA"),
		},
	})
	if failSLA == nil || fox.KindOf(failSLA) != fox.ErrAssertion {
		t.Fatalf("expected ErrAssertion for impossible SLA, got %v", failSLA)
	}
}
