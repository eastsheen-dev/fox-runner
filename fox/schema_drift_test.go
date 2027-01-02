package fox

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/eastsheen-dev/fox-runner/fox/internal/contracttest"
	"github.com/eastsheen-dev/fox-runner/fox/internal/rootfile"
	"gopkg.in/yaml.v3"
)

func requireSchemaAtomicWriteSupport(t *testing.T) {
	t.Helper()
	if !rootfile.SupportsAtomicWrite {
		t.Skip("skipping --update-schemas atomic write test on Go < 1.25 (read-only validation and fail-closed write rejection are covered by TestSchemaGo124ReadOnlyCompatibility)")
	}
}

func memJSONClient(fn func(req *http.Request) (int, string)) *http.Client {
	return &http.Client{Transport: concRoundTrip(func(req *http.Request) (*http.Response, error) {
		code, body := fn(req)
		rec := httptest.NewRecorder()
		rec.Header().Set("Content-Type", "application/json")
		rec.WriteHeader(code)
		_, _ = rec.WriteString(body)
		resp := rec.Result()
		resp.Request = req
		return resp, nil
	})}
}

func TestSchemaDriftInferenceAndZeroSensitiveValues(t *testing.T) {
	secretTok := "tok_live_9876543210abcdef"
	secretPhone := "13800" + "138000"
	rawJSON := fmt.Sprintf(`{
		"code": 0,
		"token": %q,
		"data": {
			"id": 1001,
			"phone": %q,
			"online": true,
			"items": [
				{"key": "a", "remark": null, "onlyFirst": "x"},
				{"key": "b", "remark": "hello"}
			]
		}
	}`, secretTok, secretPhone)

	dec := json.NewDecoder(strings.NewReader(rawJSON))
	dec.UseNumber()
	var decoded any
	if err := dec.Decode(&decoded); err != nil {
		t.Fatal(err)
	}

	schema := InferResponseSchema(decoded)
	raw, err := schema.MarshalCanonical()
	if err != nil {
		t.Fatalf("MarshalCanonical: %v", err)
	}
	if bytes.Contains(raw, []byte(secretTok)) || bytes.Contains(raw, []byte(secretPhone)) || bytes.Contains(raw, []byte("1001")) || bytes.Contains(raw, []byte("hello")) {
		t.Fatalf("schema baseline leaked business values:\n%s", string(raw))
	}

	roundTrip, err := ParseResponseSchemaBytes(raw)
	if err != nil {
		t.Fatalf("ParseResponseSchemaBytes: %v", err)
	}
	raw2, err := roundTrip.MarshalCanonical()
	if err != nil || !bytes.Equal(raw, raw2) {
		t.Fatalf("non-deterministic round-trip:\n%s\nvs\n%s", string(raw), string(raw2))
	}

	itemsNode := roundTrip.Root.Fields["data"].Fields["items"].Items
	if got := strings.Join(itemsNode.Fields["remark"].Types, ","); got != "null,string" {
		t.Fatalf("expected nullable remark types null,string, got %s", got)
	}
	if !itemsNode.Fields["onlyFirst"].Optional || itemsNode.Fields["key"].Optional {
		t.Fatalf("unexpected array field optionality: onlyFirst=%v key=%v", itemsNode.Fields["onlyFirst"].Optional, itemsNode.Fields["key"].Optional)
	}
}

func TestSchemaDriftLifecycleUpdatePassWarnFailStrict(t *testing.T) {
	requireSchemaAtomicWriteSupport(t)
	schemas, err := contracttest.LoadSchemaDir("testdata/contracts")
	if err != nil {
		t.Fatalf("LoadSchemaDir: %v", err)
	}

	dir := t.TempDir()
	baselineRel := filepath.Join("schemas", "device.schema.json")
	var currentPayload atomic.Value
	currentPayload.Store(`{"code":0,"data":{"id":123,"name":"smart-lock","online":true,"tags":[{"k":"home"},{"k":"iot","note":"opt"}]}}`)

	client := memJSONClient(func(req *http.Request) (int, string) {
		return http.StatusOK, currentPayload.Load().(string)
	})

	makeCase := func(strict bool) *TestCase {
		vb := NewStep("get_device").GET("/devices/123").Validate().AssertEqual("$.code", 0, "biz ok")
		if strict {
			vb.AssertSchemaDriftStrict("$", baselineRel, "strict schema check")
		} else {
			vb.AssertSchemaDrift("$", baselineRel, "schema drift check")
		}
		return &TestCase{
			Config:    NewConfig("device_detail").WithID("DEV_detail").SetBaseURL("https://schema.test"),
			TestSteps: []IStep{vb},
		}
	}

	// 1. Missing baseline fails closed when updateSchemas is false.
	var logBuf bytes.Buffer
	rMissing := NewRunner(nil).WithEnv("sit").WithWorkDir(dir).WithOutput(&logBuf).WithHTTPClient(client).WithReportFormats(ReportFormatNone)
	err = rMissing.Run(makeCase(false))
	if KindOf(err) != ErrAssertion || !strings.Contains(err.Error(), "--update-schemas") {
		t.Fatalf("missing baseline must fail with --update-schemas hint, got %v", err)
	}

	// 2. WithUpdateSchemas(true) records the value-free baseline file.
	logBuf.Reset()
	rRecord := NewRunner(nil).WithEnv("sit").WithWorkDir(dir).WithOutput(&logBuf).WithHTTPClient(client).WithReportFormats(ReportFormatNone).WithUpdateSchemas(true)
	if err := rRecord.Run(makeCase(false)); err != nil {
		t.Fatalf("record baseline failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, baselineRel)); err != nil {
		t.Fatalf("baseline file not created: %v", err)
	}

	// 3. Matching structure with completely different values passes with 0 warnings.
	currentPayload.Store(`{"code":200,"data":{"id":999,"name":"doorbell","online":false,"tags":[{"k":"office"}]}}`)
	tcMatch := &TestCase{
		Config: NewConfig("device_detail").WithID("DEV_detail").SetBaseURL("https://schema.test"),
		TestSteps: []IStep{
			NewStep("get_device").GET("/devices/999").Validate().AssertSchemaDrift("$", baselineRel, "schema drift check"),
		},
	}
	if err := rMissing.Run(tcMatch); err != nil {
		t.Fatalf("matching schema should pass: %v", err)
	}
	if len(rMissing.LastReport().Cases[0].Steps[0].Warnings) != 0 {
		t.Fatalf("expected 0 warnings, got %v", rMissing.LastReport().Cases[0].Steps[0].Warnings)
	}

	// 4. Added fields (including repeated array items) PASS in default mode and emit deduplicated warnings + valid reports.
	var items []string
	for i := 0; i < 20; i++ {
		items = append(items, fmt.Sprintf(`{"k":"t%d","addedItemField":%d}`, i, i))
	}
	currentPayload.Store(fmt.Sprintf(`{"code":0,"data":{"id":1,"name":"lock","online":true,"newTopField":"v2","tags":[%s]}}`, strings.Join(items, ",")))
	repDir := filepath.Join(dir, "reports")
	logBuf.Reset()
	rWarn := NewRunner(nil).WithEnv("sit").WithWorkDir(dir).WithOutput(&logBuf).WithHTTPClient(client).WithReportDir(repDir)
	if err := rWarn.Run(makeCase(false)); err != nil {
		t.Fatalf("added fields must not fail default mode: %v", err)
	}
	rep := rWarn.LastReport()
	warns := rep.Cases[0].Steps[0].Warnings
	if len(warns) != 2 {
		t.Fatalf("expected 2 deduplicated warnings (1 top field + 1 array wildcard field), got %d: %v", len(warns), warns)
	}
	allWarns := strings.Join(warns, "\n")
	if !strings.Contains(allWarns, "$.data.newTopField") || !strings.Contains(allWarns, "$.data.tags[0].addedItemField") {
		t.Fatalf("unexpected warnings: %v", warns)
	}
	safeRaw, err := os.ReadFile(rep.ArtifactPath(repDir, ".safe-report.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := schemas.ValidateBytes("safe-report.v1.schema.json", safeRaw); err != nil {
		t.Fatalf("safe-report v1 failed schema validation with schema_drift assertion: %v", err)
	}
	htmlRaw, err := os.ReadFile(rep.ArtifactPath(repDir, ".html"))
	if err != nil || !bytes.Contains(htmlRaw, []byte("[schema-drift]")) {
		t.Fatalf("HTML report missing [schema-drift] warning")
	}

	// 5. Strict mode fails on added fields.
	err = rMissing.Run(makeCase(true))
	if KindOf(err) != ErrAssertion || !strings.Contains(err.Error(), "unexpected new field") {
		t.Fatalf("strict mode must fail on new field, got %v", err)
	}

	// 6. Breaking drifts (type change, missing required field, container change) fail in default mode.
	breakingCases := []struct {
		name    string
		payload string
		want    string
	}{
		{
			name:    "type change number->string",
			payload: `{"code":0,"data":{"id":"123","name":"lock","online":true,"tags":[]}}`,
			want:    "$.data.id: type drift, expected number, got string",
		},
		{
			name:    "missing required field",
			payload: `{"code":0,"data":{"id":123,"name":"lock","tags":[]}}`,
			want:    "$.data.online: missing required field",
		},
		{
			name:    "container structure change array->string",
			payload: `{"code":0,"data":{"id":123,"name":"lock","online":true,"tags":"home,iot"}}`,
			want:    "$.data.tags: type drift, expected array, got string",
		},
		{
			name:    "unexpected null on non-nullable field",
			payload: `{"code":0,"data":{"id":123,"name":null,"online":true,"tags":[]}}`,
			want:    "$.data.name: type drift, expected string, got null",
		},
	}
	for _, bc := range breakingCases {
		currentPayload.Store(bc.payload)
		err := rMissing.Run(makeCase(false))
		if KindOf(err) != ErrAssertion || !strings.Contains(err.Error(), bc.want) {
			t.Fatalf("%s: want ErrAssertion containing %q, got %v", bc.name, bc.want, err)
		}
	}
}

func TestSchemaDriftYAMLFormsAndCaseSchemaValidation(t *testing.T) {
	caseSchema, schemaName, err := contracttest.LoadSingleSchema(filepath.Join("..", "docs", "fox-case.schema.json"))
	if err != nil {
		t.Fatalf("LoadSingleSchema: %v", err)
	}

	dir := t.TempDir()
	baselinePath := filepath.Join(dir, "data.schema.json")
	if err := os.WriteFile(baselinePath, []byte(`{"schema":"fox.response-schema/v1","root":{"type":"object","fields":{"id":{"type":"number"},"name":{"type":"string"}}}}`), 0600); err != nil {
		t.Fatal(err)
	}

	yamlText := `config:
  id: YAML_schema_drift
  name: Declarative Schema Drift Forms
  base_url: https://yaml-schema.test
teststeps:
  - name: check_all_forms
    request:
      method: GET
      url: /item
    validate:
      - schema_drift: ["$.data", "data.schema.json", "list file form"]
      - schema_match: ["$.data", {type: object, fields: {id: {type: number}, name: {type: string}}}, "list inline form"]
      - schema_drift:
          check: $.data
          file: data.schema.json
          strict: false
          desc: object file form
      - schema_drift:
          check: $.data
          strict: true
          desc: object inline strict form
          schema:
            type: object
            fields:
              id: {type: number}
              name: {type: string}
              extra: {type: string, optional: true}
`
	var parsedYAML any
	if err := yaml.Unmarshal([]byte(yamlText), &parsedYAML); err != nil {
		t.Fatal(err)
	}
	asJSON, err := json.Marshal(parsedYAML)
	if err != nil {
		t.Fatal(err)
	}
	if err := caseSchema.ValidateBytes(schemaName, asJSON); err != nil {
		t.Fatalf("YAML failed fox-case.schema.json validation: %v", err)
	}

	caseFile := filepath.Join(dir, "case.yaml")
	if err := os.WriteFile(caseFile, []byte(yamlText), 0600); err != nil {
		t.Fatal(err)
	}
	tc, err := LoadTestCaseFile(caseFile)
	if err != nil {
		t.Fatalf("LoadTestCaseFile: %v", err)
	}

	client := memJSONClient(func(req *http.Request) (int, string) {
		return http.StatusOK, `{"data":{"id":7,"name":"sensor","extra":"v1"}}`
	})
	r := NewRunner(nil).AllowWithoutEnv().WithWorkDir(dir).WithOutput(&bytes.Buffer{}).WithHTTPClient(client).WithReportFormats(ReportFormatNone)
	if err := r.Run(tc); err != nil {
		t.Fatalf("YAML schema_drift run failed: %v", err)
	}
	// First 3 non-strict assertions saw `extra` as a new field; 4th strict inline had `extra` declared optional.
	if got := len(r.LastReport().Cases[0].Steps[0].Warnings); got != 3 {
		t.Fatalf("expected 3 warnings from first 3 rules, got %d", got)
	}

	// Invalid YAML rules fail closed with ErrConfig.
	for _, badRule := range []string{
		`validate: [{schema_drift: ["$"]}]`,
		`validate: [{schema_drift: {file: a.json, schema: {type: object}}}]`,
		`validate: [{schema_drift: {check: "$"}}]`,
		`validate: [{schema_drift: ["$", {type: invalid_type}]}]`,
	} {
		badPath := filepath.Join(dir, "bad.yaml")
		content := "config: {name: bad, base_url: 'https://x.test'}\nteststeps:\n- name: s\n  request: {method: GET, url: /x}\n  " + badRule + "\n"
		if err := os.WriteFile(badPath, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadTestCaseFile(badPath); KindOf(err) != ErrConfig {
			t.Fatalf("bad rule %s must fail with ErrConfig, got %v", badRule, err)
		}
	}
}

func TestSchemaDriftConcurrentMultiSampleMergeAndSafety(t *testing.T) {
	requireSchemaAtomicWriteSupport(t)
	dir := t.TempDir()
	sharedSchema := "schemas/shared_dto.schema.json"

	client := memJSONClient(func(req *http.Request) (int, string) {
		switch req.URL.Path {
		case "/null-remark":
			return http.StatusOK, `{"id":1,"remark":null,"onlyNullCase":true}`
		default:
			return http.StatusOK, `{"id":2,"remark":"active","onlyStrCase":"yes"}`
		}
	})

	entries := []CaseEntry{
		{ID: "c_null", Name: "c_null", WorkDir: dir, Factory: func() ITestCase {
			return &TestCase{
				Config:    NewConfig("c_null").SetBaseURL("https://merge.test"),
				TestSteps: []IStep{NewStep("s1").GET("/null-remark").Validate().AssertSchemaDrift("$", sharedSchema)},
			}
		}},
		{ID: "c_str", Name: "c_str", WorkDir: dir, Factory: func() ITestCase {
			return &TestCase{
				Config:    NewConfig("c_str").SetBaseURL("https://merge.test"),
				TestSteps: []IStep{NewStep("s2").GET("/str-remark").Validate().AssertSchemaDrift("$", sharedSchema)},
			}
		}},
	}

	// 1. Concurrent update-schemas merges both shapes deterministically without data races.
	rUpd := NewRunner(nil).AllowWithoutEnv().WithWorkDir(dir).WithOutput(&bytes.Buffer{}).WithHTTPClient(client).WithReportFormats(ReportFormatNone).WithConcurrency(2).WithUpdateSchemas(true)
	if err := rUpd.RunSuite(entries); err != nil {
		t.Fatalf("concurrent update-schemas failed: %v", err)
	}

	// 2. Subsequent concurrent strict run passes for BOTH cases against the merged baseline.
	strictEntries := []CaseEntry{
		{ID: "c_null", Name: "c_null", WorkDir: dir, Factory: func() ITestCase {
			return &TestCase{
				Config:    NewConfig("c_null").SetBaseURL("https://merge.test"),
				TestSteps: []IStep{NewStep("s1").GET("/null-remark").Validate().AssertSchemaDriftStrict("$", sharedSchema)},
			}
		}},
		{ID: "c_str", Name: "c_str", WorkDir: dir, Factory: func() ITestCase {
			return &TestCase{
				Config:    NewConfig("c_str").SetBaseURL("https://merge.test"),
				TestSteps: []IStep{NewStep("s2").GET("/str-remark").Validate().AssertSchemaDriftStrict("$", sharedSchema)},
			}
		}},
	}
	rVerify := NewRunner(nil).AllowWithoutEnv().WithWorkDir(dir).WithOutput(&bytes.Buffer{}).WithHTTPClient(client).WithReportFormats(ReportFormatNone).WithConcurrency(2)
	if err := rVerify.RunSuite(strictEntries); err != nil {
		t.Fatalf("concurrent strict verification against merged baseline failed: %v", err)
	}

	// 3. Platform mode blocks --update-schemas with ErrConfig.
	_, pErr := NewRunner(nil).WithOutput(&bytes.Buffer{}).WithUpdateSchemas(true).RunPlatform(PlatformRunConfig{
		Env:              "sit",
		TenantID:         "t1",
		ProjectID:        "p1",
		BusinessModuleID: "m1",
		WorkDir:          dir,
	}, entries)
	if KindOf(pErr) != ErrConfig || !strings.Contains(pErr.Error(), "platform mode") {
		t.Fatalf("platform mode must reject update-schemas with ErrConfig, got %v", pErr)
	}

	// 4. Relative path escape outside workspace is blocked on write.
	escapeCase := &TestCase{
		Config:    NewConfig("escape").SetBaseURL("https://merge.test"),
		TestSteps: []IStep{NewStep("s").GET("/str-remark").Validate().AssertSchemaDrift("$", "../../outside.schema.json")},
	}
	escErr := NewRunner(nil).AllowWithoutEnv().WithWorkDir(dir).WithOutput(&bytes.Buffer{}).WithHTTPClient(client).WithReportFormats(ReportFormatNone).WithUpdateSchemas(true).Run(escapeCase)
	if escErr == nil || !strings.Contains(escErr.Error(), "must stay inside workspace") {
		t.Fatalf("expected workspace escape rejection, got %v", escErr)
	}

	// 5. Invalid FOX_UPDATE_SCHEMAS fails closed with ErrConfig.
	t.Setenv("FOX_UPDATE_SCHEMAS", "maybe")
	if err := NewRunner(nil).AllowWithoutEnv().RunSuite(entries); KindOf(err) != ErrConfig {
		t.Fatalf("invalid FOX_UPDATE_SCHEMAS must fail closed with ErrConfig, got %v", err)
	}
}

func TestSchemaDriftWriteBoundaryExistingFileSymlinksAndAbsPath(t *testing.T) {
	requireSchemaAtomicWriteSupport(t)
	outer := t.TempDir()
	workDir := filepath.Join(outer, "workspace")
	if err := os.MkdirAll(workDir, 0700); err != nil {
		t.Fatal(err)
	}
	existingOutside := filepath.Join(outer, "existing_outside.schema.json")
	const sentinel = `{"sentinel":"DO_NOT_OVERWRITE"}`
	if err := os.WriteFile(existingOutside, []byte(sentinel), 0600); err != nil {
		t.Fatal(err)
	}
	outsideDir := filepath.Join(outer, "outside_dir")
	if err := os.MkdirAll(outsideDir, 0700); err != nil {
		t.Fatal(err)
	}

	// File symlink inside workspace pointing outside.
	fileSymlink := filepath.Join(workDir, "link_file.schema.json")
	if err := os.Symlink(existingOutside, fileSymlink); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	// Parent directory symlink inside workspace pointing outside.
	dirSymlink := filepath.Join(workDir, "link_dir")
	if err := os.Symlink(outsideDir, dirSymlink); err != nil {
		t.Fatal(err)
	}

	client := memJSONClient(func(req *http.Request) (int, string) {
		return http.StatusOK, `{"ok":true}`
	})

	for _, tcSpec := range []struct {
		name string
		path string
	}{
		{"relative_to_existing_outside_file", "../existing_outside.schema.json"},
		{"absolute_outside_file", existingOutside},
		{"file_symlink_escape", "link_file.schema.json"},
		{"parent_dir_symlink_escape", filepath.Join("link_dir", "nested", "bad.schema.json")},
	} {
		tc := &TestCase{
			Config:    NewConfig(tcSpec.name).SetBaseURL("https://sec.test"),
			TestSteps: []IStep{NewStep("s").GET("/ok").Validate().AssertSchemaDrift("$", tcSpec.path)},
		}
		err := NewRunner(nil).AllowWithoutEnv().WithWorkDir(workDir).WithOutput(&bytes.Buffer{}).WithHTTPClient(client).WithReportFormats(ReportFormatNone).WithUpdateSchemas(true).Run(tc)
		if err == nil {
			t.Fatalf("%s (%s): expected write boundary rejection, but succeeded", tcSpec.name, tcSpec.path)
		}
	}

	gotOutside, err := os.ReadFile(existingOutside)
	if err != nil || string(gotOutside) != sentinel {
		t.Fatalf("existing outside file was modified: %q err=%v", string(gotOutside), err)
	}
	if _, err := os.Stat(filepath.Join(outsideDir, "nested")); !os.IsNotExist(err) {
		t.Fatalf("parent dir symlink created directory outside workspace: %v", err)
	}
}

func TestSchemaDriftDynamicKeysZeroSensitiveDataAcrossAllOutputs(t *testing.T) {
	requireSchemaAtomicWriteSupport(t)
	schemas, err := contracttest.LoadSchemaDir("testdata/contracts")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	const (
		emailKey = "alice.private@example.com"
		phoneKey = "13800138000"
		credKey  = "sk-live-AbCdEf1234567890ZyXw"
		otherKey = "bob.other@example.com"
	)

	var mode atomic.Int32
	client := memJSONClient(func(req *http.Request) (int, string) {
		switch mode.Load() {
		case 0:
			// Record baseline with dynamic email, phone, and credential keys.
			return http.StatusOK, fmt.Sprintf(`{"code":0,"accounts":{%q:{"enabled":true},%q:{"enabled":false},%q:{"enabled":true}}}`, emailKey, phoneKey, credKey)
		case 1:
			// Different dynamic account key with valid value shape -> must PASS even in strict mode!
			return http.StatusOK, fmt.Sprintf(`{"code":0,"accounts":{%q:{"enabled":true}}}`, otherKey)
		case 2:
			// Type drift inside wildcard value + unexpected dynamic key on root (non-strict warning, then strict failure).
			return http.StatusOK, fmt.Sprintf(`{"code":0,%q:"unexpected","accounts":{%q:{"enabled":"not_bool"}}}`, emailKey, phoneKey)
		default:
			return http.StatusOK, fmt.Sprintf(`{"code":0,%q:"unexpected","accounts":{%q:{"enabled":true}}}`, credKey, otherKey)
		}
	})

	baseFile := "schemas/accounts.schema.json"
	mkCase := func(strict bool) *TestCase {
		vb := NewStep("acc").GET("/accounts").Validate()
		if strict {
			vb.AssertSchemaDriftStrict("$", baseFile, "accounts schema")
		} else {
			vb.AssertSchemaDrift("$", baseFile, "accounts schema")
		}
		return &TestCase{Config: NewConfig("accounts").WithID("ACC_flow").SetBaseURL("https://acc.test"), TestSteps: []IStep{vb}}
	}

	// 1. Record with RedactOff to prove zero-sensitive-data is independent of RedactMode!
	rRec := NewRunner(nil).WithEnv("sit").WithWorkDir(dir).WithRedact(RedactOff, false).WithOutput(&bytes.Buffer{}).WithHTTPClient(client).WithReportFormats(ReportFormatNone).WithUpdateSchemas(true)
	if err := rRec.Run(mkCase(false)); err != nil {
		t.Fatalf("record dynamic map baseline: %v", err)
	}
	rawBase, err := os.ReadFile(filepath.Join(dir, baseFile))
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{emailKey, phoneKey, credKey} {
		if bytes.Contains(rawBase, []byte(secret)) {
			t.Fatalf("baseline leaked sensitive dynamic key %q:\n%s", secret, string(rawBase))
		}
	}
	if !bytes.Contains(rawBase, []byte(`"values"`)) {
		t.Fatalf("expected wildcard \"values\" schema in baseline:\n%s", string(rawBase))
	}

	// 2. Switching to another account key passes strict mode cleanly.
	mode.Store(1)
	rCheck := NewRunner(nil).WithEnv("sit").WithWorkDir(dir).WithRedact(RedactOff, false).WithOutput(&bytes.Buffer{}).WithHTTPClient(client).WithReportFormats(ReportFormatNone)
	if err := rCheck.Run(mkCase(true)); err != nil {
		t.Fatalf("wildcard dictionary should accept different account key in strict mode: %v", err)
	}

	// 3. Failure & warning outputs across Console, JSON, Journal, HTML, JUnit, and SafeReport must contain ZERO raw sensitive keys even with RedactOff.
	for _, m := range []int32{2, 3} {
		mode.Store(m)
		repDir := filepath.Join(dir, fmt.Sprintf("rep_%d", m))
		var console bytes.Buffer
		rOut := NewRunner(nil).WithEnv("sit").WithWorkDir(dir).WithRedact(RedactOff, false).WithOutput(&console).WithHTTPClient(client).WithReportDir(repDir)
		_ = rOut.Run(mkCase(false))
		rep := rOut.LastReport()
		st := rep.Cases[0].Steps[0]
		checkNoLeak := func(where, text string) {
			for _, secret := range []string{emailKey, phoneKey, credKey, otherKey} {
				if strings.Contains(text, secret) {
					t.Fatalf("%s leaked dynamic key %q:\n%s", where, secret, text)
				}
			}
		}
		checkNoLeak("console", console.String())
		checkNoLeak("Assertion.Actual", fmt.Sprint(st.Assertions[0].Actual))
		checkNoLeak("Assertion.Message", st.Assertions[0].Message)
		checkNoLeak("Step.Warnings", strings.Join(st.Warnings, "\n"))
		for _, ext := range []string{".fox-report.json", ".journal.ndjson", ".html", ".junit.xml", ".safe-report.json"} {
			b, rErr := os.ReadFile(rep.ArtifactPath(repDir, ext))
			if rErr != nil {
				t.Fatalf("read %s: %v", ext, rErr)
			}
			// Under RedactOff, report artifacts intentionally retain raw HTTP Response.Body;
			// inspect the assertion/error sections of safe-report/v1 directly (must be 100% key-free even under RedactOff),
			// and validate the full document against safe-report.v1.schema.json.
			if ext == ".safe-report.json" {
				if vErr := schemas.ValidateBytes("safe-report.v1.schema.json", b); vErr != nil {
					t.Fatalf("safe-report v1 invalid on mode %d: %v", m, vErr)
				}
				var safeDoc map[string]any
				if jErr := json.Unmarshal(b, &safeDoc); jErr != nil {
					t.Fatal(jErr)
				}
				topErrJSON, _ := json.Marshal(safeDoc["error"])
				checkNoLeak("safe-report.error", string(topErrJSON))
				cols := safeDoc["collections"].([]any)
				ifcs := cols[0].(map[string]any)["interfaces"].([]any)
				ifc := ifcs[0].(map[string]any)
				assertsJSON, _ := json.Marshal(ifc["assertions"])
				ifcErrJSON, _ := json.Marshal(ifc["error"])
				checkNoLeak("safe-report.interfaces[0].assertions", string(assertsJSON))
				checkNoLeak("safe-report.interfaces[0].error", string(ifcErrJSON))
			}
		}
		// Under RedactStrict+PII, the entire report artifact files (JSON, Journal, HTML, JUnit, SafeReport)
		// omit/redact raw bodies AND our schema_drift diagnostics have zero dynamic keys.
		repDirStrict := filepath.Join(dir, fmt.Sprintf("rep_strict_%d", m))
		rStrict := NewRunner(nil).WithEnv("sit").WithWorkDir(dir).WithRedact(RedactStrict, true).WithOutput(&bytes.Buffer{}).WithHTTPClient(client).WithReportDir(repDirStrict)
		_ = rStrict.Run(mkCase(false))
		sRep := rStrict.LastReport()
		for _, ext := range []string{".fox-report.json", ".journal.ndjson", ".html", ".junit.xml", ".safe-report.json"} {
			b, rErr := os.ReadFile(sRep.ArtifactPath(repDirStrict, ext))
			if rErr != nil {
				t.Fatalf("read strict %s: %v", ext, rErr)
			}
			for _, piiSecret := range []string{phoneKey, credKey} {
				if strings.Contains(string(b), piiSecret) {
					t.Fatalf("strict %s leaked %q", ext, piiSecret)
				}
			}
		}
	}
}

func TestSchemaDriftFailedStepNeverPollutesBaseline(t *testing.T) {
	requireSchemaAtomicWriteSupport(t)
	dir := t.TempDir()
	baseFile := "schemas/order.schema.json"
	var status int32 = 200
	var body atomic.Value
	body.Store(`{"code":0,"data":{"orderId":88,"amount":199}}`)

	client := memJSONClient(func(req *http.Request) (int, string) {
		return int(atomic.LoadInt32(&status)), body.Load().(string)
	})

	// Order assertions both ways: schema_drift BEFORE failing status_code assertion, and AFTER.
	tcBefore := &TestCase{
		Config: NewConfig("order").SetBaseURL("https://order.test"),
		TestSteps: []IStep{
			NewStep("create").POST("/orders").
				Extract().WithJSONPath("$.data.orderId", "oid").
				Validate().
				AssertSchemaDrift("$", baseFile).
				AssertEqual("status_code", 200, "http 200"),
		},
	}

	rUpd := NewRunner(nil).AllowWithoutEnv().WithWorkDir(dir).WithOutput(&bytes.Buffer{}).WithHTTPClient(client).WithReportFormats(ReportFormatNone).WithUpdateSchemas(true)
	if err := rUpd.Run(tcBefore); err != nil {
		t.Fatalf("initial healthy baseline record failed: %v", err)
	}
	healthyBytes, err := os.ReadFile(filepath.Join(dir, baseFile))
	if err != nil {
		t.Fatal(err)
	}

	// Simulate HTTP 500 JSON error payload while --update-schemas is ON: baseline MUST remain untouched!
	atomic.StoreInt32(&status, 500)
	body.Store(`{"code":500,"error":"internal_db_timeout"}`)
	if err := rUpd.Run(tcBefore); err == nil {
		t.Fatal("expected HTTP 500 step assertion failure")
	}
	after500, err := os.ReadFile(filepath.Join(dir, baseFile))
	if err != nil || !bytes.Equal(healthyBytes, after500) {
		t.Fatalf("failed HTTP 500 step polluted baseline!\nwant:\n%s\ngot:\n%s", string(healthyBytes), string(after500))
	}

	// Simulate HTTP 200 with missing extraction target while --update-schemas is ON: baseline MUST remain untouched!
	atomic.StoreInt32(&status, 200)
	body.Store(`{"code":0,"wrongShape":true}`)
	if err := rUpd.Run(tcBefore); err == nil {
		t.Fatal("expected extraction failure")
	}
	afterExtractFail, err := os.ReadFile(filepath.Join(dir, baseFile))
	if err != nil || !bytes.Equal(healthyBytes, afterExtractFail) {
		t.Fatalf("failed extraction step polluted baseline!")
	}
}

func TestSchemaDriftParameterizedMultiRowAndMultiRunnerConcurrency(t *testing.T) {
	requireSchemaAtomicWriteSupport(t)
	dir := t.TempDir()
	baseFile := "schemas/param_item.schema.json"
	client := memJSONClient(func(req *http.Request) (int, string) {
		switch req.URL.Query().Get("variant") {
		case "1":
			return http.StatusOK, `{"id":1,"tag":null,"aOnly":"x"}`
		case "2":
			return http.StatusOK, `{"id":2,"tag":"hot"}`
		default:
			return http.StatusOK, `{"id":3,"tag":"new","cOnly":9}`
		}
	})

	makeParamCase := func(order []string, update bool) (*Runner, *TestCase) {
		rows := make([]map[string]any, len(order))
		for i, v := range order {
			rows[i] = map[string]any{"v": v}
		}
		tc := &TestCase{
			Config: NewConfig("param_case").SetBaseURL("https://param.test").WithParameters(rows),
			TestSteps: []IStep{
				NewStep("get").GET("/item").WithParams(map[string]any{"variant": "$v"}).
					Validate().AssertSchemaDriftStrict("$", baseFile),
			},
		}
		r := NewRunner(nil).AllowWithoutEnv().WithWorkDir(dir).WithOutput(&bytes.Buffer{}).WithHTTPClient(client).WithReportFormats(ReportFormatNone).WithUpdateSchemas(update)
		return r, tc
	}

	r1, tc1 := makeParamCase([]string{"1", "2", "3"}, true)
	if err := r1.Run(tc1); err != nil {
		t.Fatalf("parameterized update-schemas failed: %v", err)
	}
	perm1Bytes, err := os.ReadFile(filepath.Join(dir, baseFile))
	if err != nil {
		t.Fatal(err)
	}

	// Re-record in reverse row order into another directory and prove permutation invariance.
	dir2 := t.TempDir()
	r2, tc2 := makeParamCase([]string{"3", "1", "2"}, true)
	r2.WithWorkDir(dir2)
	if err := r2.Run(tc2); err != nil {
		t.Fatalf("reverse parameterized update-schemas failed: %v", err)
	}
	perm2Bytes, err := os.ReadFile(filepath.Join(dir2, baseFile))
	if err != nil || !bytes.Equal(perm1Bytes, perm2Bytes) {
		t.Fatalf("parameterized merge is not permutation-invariant:\n%s\nvs\n%s", string(perm1Bytes), string(perm2Bytes))
	}

	// Verify strict validation passes for all 3 rows, AND concurrent Runners updating the same baseline file never corrupt JSON.
	rVerify, tcVerify := makeParamCase([]string{"1", "2", "3"}, false)
	if err := rVerify.Run(tcVerify); err != nil {
		t.Fatalf("strict verify across parameterized rows failed: %v", err)
	}

	errCh := make(chan error, 6)
	for g := 0; g < 6; g++ {
		go func(idx int) {
			rg, tcg := makeParamCase([]string{"1", "2", "3"}, true)
			errCh <- rg.Run(tcg)
		}(g)
	}
	for g := 0; g < 6; g++ {
		if gErr := <-errCh; gErr != nil {
			t.Fatalf("concurrent multi-Runner update failed: %v", gErr)
		}
	}
	finalBytes, err := os.ReadFile(filepath.Join(dir, baseFile))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseResponseSchemaBytes(finalBytes); err != nil {
		t.Fatalf("corrupted baseline after concurrent multi-Runner writes: %v", err)
	}
}

func TestSchemaAlgebraDepthLimitsAndBidirectionalYAMLSchema(t *testing.T) {
	// 1. Commutativity, associativity, idempotence across 3 samples (missing / null / non-null + empty/non-empty arrays + nullable object).
	parseJSON := func(raw string) any {
		var v any
		dec := json.NewDecoder(strings.NewReader(raw))
		dec.UseNumber()
		if err := dec.Decode(&v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	sA := InferResponseSchema(parseJSON(`{"arr":[],"obj":null,"alt":null}`))
	sB := InferResponseSchema(parseJSON(`{"arr":[[{"x":1}]],"obj":{"req":"ok"},"onlyB":true}`))
	sC := InferResponseSchema(parseJSON(`{"arr":[[]],"obj":{"req":"ok","optC":2},"alt":"val"}`))

	mustBytes := func(s *ResponseSchema) string {
		b, err := s.MarshalCanonical()
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	if mustBytes(MergeResponseSchemas(sA, sB)) != mustBytes(MergeResponseSchemas(sB, sA)) {
		t.Fatal("MergeResponseSchemas is not commutative")
	}
	if mustBytes(MergeResponseSchemas(MergeResponseSchemas(sA, sB), sC)) != mustBytes(MergeResponseSchemas(sA, MergeResponseSchemas(sB, sC))) {
		t.Fatal("MergeResponseSchemas is not associative")
	}
	if mustBytes(MergeResponseSchemas(sB, sB)) != mustBytes(sB) {
		t.Fatal("MergeResponseSchemas is not idempotent")
	}

	// 2. Depth 63 & 64 succeed; depth 65 fails closed!
	makeNested := func(depth int) any {
		var cur any = "leaf"
		for d := 0; d < depth; d++ {
			cur = map[string]any{"n": cur}
		}
		return cur
	}
	for _, okDepth := range []int{63, 64} {
		if _, err := InferResponseSchemaChecked(makeNested(okDepth), nil); err != nil {
			t.Fatalf("depth %d should succeed, got %v", okDepth, err)
		}
	}
	if _, err := InferResponseSchemaChecked(makeNested(65), nil); err == nil {
		t.Fatal("depth 65 must fail closed, but succeeded")
	}

	// 3. Non-mutating Validate() / MarshalCanonical() and invalid Go inline baseline / mismatched fields/items.
	orig := &ResponseSchema{Root: &SchemaNode{Types: []string{"str", "nil"}}}
	if _, err := orig.MarshalCanonical(); err != nil {
		t.Fatal(err)
	}
	if orig.Root.Types[0] != "str" {
		t.Fatalf("MarshalCanonical mutated caller SchemaNode.Types: %v", orig.Root.Types)
	}
	for _, invalid := range []*ResponseSchema{
		{Schema: "fox.response-schema/v99", Root: &SchemaNode{Types: []string{"object"}}},
		{Root: &SchemaNode{Types: []string{"string"}, Fields: map[string]*SchemaNode{"a": {Types: []string{"number"}}}}},
		{Root: &SchemaNode{Types: []string{"object"}, Items: &SchemaNode{Types: []string{"number"}}}},
	} {
		if err := invalid.Validate(); err == nil {
			t.Fatalf("expected invalid schema %+v to fail Validate()", invalid)
		}
	}

	// Invalid or cyclic Go inline schema fails closed with ErrConfig BEFORE sending any HTTP request (D13 / P2-02).
	var httpCalled atomic.Bool
	client := memJSONClient(func(req *http.Request) (int, string) {
		httpCalled.Store(true)
		return 200, `{"a":1}`
	})
	cyclicNode := &SchemaNode{Types: []string{"array"}}
	cyclicNode.Items = cyclicNode
	_ = cyclicNode.Clone() // must not stack-overflow
	for _, badInline := range []*ResponseSchema{
		nil,
		{Root: &SchemaNode{Types: []string{"not_a_type"}}},
		{Root: cyclicNode},
	} {
		badInlineTC := &TestCase{
			Config: NewConfig("bad_inline").SetBaseURL("https://inline.test"),
			TestSteps: []IStep{
				NewStep("s").GET("/a").Validate().AssertSchemaDriftInline("$", badInline, false),
			},
		}
		if err := NewRunner(nil).AllowWithoutEnv().WithOutput(&bytes.Buffer{}).WithHTTPClient(client).WithReportFormats(ReportFormatNone).Run(badInlineTC); KindOf(err) != ErrConfig {
			t.Fatalf("invalid Go inline baseline must fail with ErrConfig before HTTP, got %v (kind=%v)", err, KindOf(err))
		}
		if httpCalled.Load() {
			t.Fatal("invalid Go inline baseline must not execute HTTP request")
		}
	}

	// 4. Same wildcard path added field with different types produces 2 distinct warnings.
	base := InferResponseSchema(parseJSON(`{"list":[{"id":1}]}`))
	_, warns := CompareSchemaDrift("$", base.Root, parseJSON(`{"list":[{"id":1,"x":"str"},{"id":2,"x":99},{"id":3,"x":"str2"}]}`), false)
	if len(warns) != 2 {
		t.Fatalf("expected 2 distinct warnings for string vs number new field on same wildcard path, got %d: %v", len(warns), warns)
	}

	// 5. Bidirectional alignment between docs/fox-case.schema.json and YAML spec_loader.go.
	caseSchema, schemaName, err := contracttest.LoadSingleSchema(filepath.Join("..", "docs", "fox-case.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	checkBidirectional := func(ruleYAML string, wantValid bool) {
		t.Helper()
		full := "config: {name: bi, base_url: 'https://bi.test'}\nteststeps:\n- name: s\n  request: {method: GET, url: /x}\n  validate:\n  - " + ruleYAML + "\n"
		var doc any
		if uErr := yaml.Unmarshal([]byte(full), &doc); uErr != nil {
			t.Fatalf("yaml syntax error in test fixture %s: %v", ruleYAML, uErr)
		}
		rawJSON, _ := json.Marshal(doc)
		schemaErr := caseSchema.ValidateBytes(schemaName, rawJSON)
		p := filepath.Join(dir, "bi.yaml")
		_ = os.WriteFile(p, []byte(full), 0600)
		_, loaderErr := LoadTestCaseFile(p)
		if wantValid && (schemaErr != nil || loaderErr != nil) {
			t.Fatalf("expected valid rule %s, got schemaErr=%v loaderErr=%v", ruleYAML, schemaErr, loaderErr)
		}
		if !wantValid && (schemaErr == nil || loaderErr == nil) {
			t.Fatalf("expected invalid rule %s to fail BOTH validators, got schemaErr=%v loaderErr=%v", ruleYAML, schemaErr, loaderErr)
		}
	}
	for _, validRule := range []string{
		`schema_drift: ["$", "schemas/a.json"]`,
		`schema_drift: ["$.data", "schemas/a.json", null]`,
		`schema_drift: {check: "$.data", file: "schemas/a.json", desc: null}`,
		`schema_match: {schema: {type: [null, object], fields: {id: {type: number}}, values: {type: string}}}`,
	} {
		checkBidirectional(validRule, true)
	}
	for _, invalidRule := range []string{
		`schema_drift: ["   ", "schemas/a.json"]`,
		`schema_drift: ["$", "   "]`,
		`schema_drift: ["$", {type: invalid_type}]`,
		`schema_drift: ["$", {type: object, unknown: true}]`,
		`schema_drift: {file: "a.json", desc: "a", description: "b"}`,
		`schema_drift: {schema: {type: string, items: {type: number}}}`,
		`SCHEMA_DRIFT: ["$", "a.json"]`,
	} {
		checkBidirectional(invalidRule, false)
	}
}

func TestSchemaUnknownCredentialAsDynamicKey(t *testing.T) {
	requireSchemaAtomicWriteSupport(t)
	// Short secret ("ap9"), response-harvested username ("alice_wang"), and
	// numbered secret ("MyCustomSecret99") must all fold into "values" even under RedactOff.
	dir := t.TempDir()
	baseFile := "schemas/short_cred.schema.json"
	const (
		shortPwd = "ap9"
		userName = "alice_wang"
		numCred  = "MyCustomSecret99"
	)
	client := memJSONClient(func(req *http.Request) (int, string) {
		return http.StatusOK, fmt.Sprintf(`{"username":%q,"accounts":{%q:{"ok":true},%q:{"ok":false},%q:{"ok":true}}}`, userName, shortPwd, userName, numCred)
	})
	tc := &TestCase{
		Config: NewConfig("short_cred").SetBaseURL("https://cred.test").WithVariables(map[string]any{
			"password": shortPwd,
		}),
		TestSteps: []IStep{
			NewStep("s").GET("/acc").Validate().AssertSchemaDrift("$", baseFile),
		},
	}
	r := NewRunner(nil).AllowWithoutEnv().WithWorkDir(dir).WithRedact(RedactOff, false).WithOutput(&bytes.Buffer{}).WithHTTPClient(client).WithReportFormats(ReportFormatNone).WithUpdateSchemas(true)
	if err := r.Run(tc); err != nil {
		t.Fatalf("record failed: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, baseFile))
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{shortPwd, userName, numCred} {
		if bytes.Contains(raw, []byte(secret)) {
			t.Fatalf("baseline leaked %q:\n%s", secret, string(raw))
		}
	}
}

func TestSchemaWriteParentDirectorySwap(t *testing.T) {
	requireSchemaAtomicWriteSupport(t)
	// Verifies rootfile.WriteAtomic refuses to overwrite an existing non-schema file
	// AND refuses a swapped symlink parent directory inside the workspace.
	dir := t.TempDir()
	outside := t.TempDir()

	// 1. Existing non-schema JSON file (even if named *.schema.json) must NOT be overwritten.
	nonSchema := filepath.Join(dir, "config_like.schema.json")
	const keepJSON = `{"base_url":"https://keep.test","protectedEnvs":["pro"]}`
	if err := os.WriteFile(nonSchema, []byte(keepJSON), 0600); err != nil {
		t.Fatal(err)
	}
	client := memJSONClient(func(req *http.Request) (int, string) { return 200, `{"id":1}` })
	tcNonSchema := &TestCase{
		Config:    NewConfig("non_schema").SetBaseURL("https://swap.test"),
		TestSteps: []IStep{NewStep("s").GET("/x").Validate().AssertSchemaDrift("$", "config_like.schema.json")},
	}
	if err := NewRunner(nil).AllowWithoutEnv().WithWorkDir(dir).WithOutput(&bytes.Buffer{}).WithHTTPClient(client).WithReportFormats(ReportFormatNone).WithUpdateSchemas(true).Run(tcNonSchema); err == nil {
		t.Fatal("expected refusal to overwrite non-schema JSON file")
	}
	gotKeep, _ := os.ReadFile(nonSchema)
	if string(gotKeep) != keepJSON {
		t.Fatalf("non-schema file was overwritten: %s", string(gotKeep))
	}

	// 2. Swapping sub-directory to a symlink pointing outside workspace is blocked by os.Root.
	subDir := filepath.Join(dir, "schemas")
	if err := os.Symlink(outside, subDir); err == nil {
		tcSwap := &TestCase{
			Config:    NewConfig("swap").SetBaseURL("https://swap.test"),
			TestSteps: []IStep{NewStep("s").GET("/x").Validate().AssertSchemaDrift("$", "schemas/out.schema.json")},
		}
		if err := NewRunner(nil).AllowWithoutEnv().WithWorkDir(dir).WithOutput(&bytes.Buffer{}).WithHTTPClient(client).WithReportFormats(ReportFormatNone).WithUpdateSchemas(true).Run(tcSwap); err == nil {
			t.Fatal("expected refusal when schemas directory is a symlink")
		}
		if _, sErr := os.Stat(filepath.Join(outside, "out.schema.json")); !os.IsNotExist(sErr) {
			t.Fatal("file escaped into symlinked parent directory")
		}
	}
}

func TestSchemaRejectResponseDerivedWriteTarget(t *testing.T) {
	requireSchemaAtomicWriteSupport(t)
	dir := t.TempDir()
	victim := filepath.Join(dir, "envs.json")
	const origVictim = `{"protectedEnvs":["pro"]}`
	if err := os.WriteFile(victim, []byte(origVictim), 0600); err != nil {
		t.Fatal(err)
	}
	client := memJSONClient(func(req *http.Request) (int, string) {
		return 200, `{"target":"envs.json","secretPath":"secret_target.schema.json"}`
	})

	for _, targetExpr := range []string{"$extractedTarget", "${extractedSecret}", "envs.json"} {
		tc := &TestCase{
			Config: NewConfig("resp_derived").SetBaseURL("https://inj.test"),
			TestSteps: []IStep{
				NewStep("s").GET("/x").
					Extract().
					WithJSONPath("$.target", "extractedTarget").
					WithJSONPath("$.secretPath", "extractedSecret").
					Validate().AssertSchemaDrift("$", targetExpr),
			},
		}
		r := NewRunner(nil).AllowWithoutEnv().WithWorkDir(dir).WithOutput(&bytes.Buffer{}).WithHTTPClient(client).WithReportFormats(ReportFormatNone).WithUpdateSchemas(true)
		err := r.Run(tc)
		if err == nil {
			t.Fatalf("target %q should have been rejected", targetExpr)
		}
		// Ensure extracted response values never appear in AssertionRecord.Message.
		msg := r.LastReport().Cases[0].Steps[0].Assertions[0].Message
		if strings.Contains(msg, "secret_target") {
			t.Fatalf("response-extracted value leaked into AssertionRecord.Message: %s", msg)
		}
	}
	after, _ := os.ReadFile(victim)
	if string(after) != origVictim {
		t.Fatalf("victim file was modified: %s", string(after))
	}
}

func TestSchemaTeardownFailureDoesNotCommit(t *testing.T) {
	requireSchemaAtomicWriteSupport(t)
	dir := t.TempDir()
	baseFile := "schemas/teardown_guard.schema.json"
	client := memJSONClient(func(req *http.Request) (int, string) { return 200, `{"code":0,"v":1}` })

	tc := &TestCase{
		Config: NewConfig("td_fail").SetBaseURL("https://td.test"),
		TestSteps: []IStep{
			NewStep("s").GET("/x").
				Validate().
				AssertEqual("$.code", 0).
				AssertSchemaDrift("$", baseFile).
				TeardownHook(func(*HookContext) error {
					return fmt.Errorf("teardown validation failed")
				}),
		},
	}
	r := NewRunner(nil).AllowWithoutEnv().WithWorkDir(dir).WithOutput(&bytes.Buffer{}).WithHTTPClient(client).WithReportFormats(ReportFormatNone).WithUpdateSchemas(true)
	if err := r.Run(tc); err == nil {
		t.Fatal("expected teardown error")
	}
	if _, err := os.Stat(filepath.Join(dir, baseFile)); !os.IsNotExist(err) {
		t.Fatalf("baseline must not be committed when TeardownHook fails: %v", err)
	}
	if got := r.LastReport().Cases[0].Steps[0].Assertions[1].Actual; got != "skipped update (step failed)" {
		t.Fatalf("unexpected assertion actual after teardown failure: %v", got)
	}
}

func TestSchemaMultiTargetCommitFailure(t *testing.T) {
	requireSchemaAtomicWriteSupport(t)
	dir := t.TempDir()
	// Make second target an existing non-schema JSON file so preflight fails cleanly before first target writes!
	badSecond := filepath.Join(dir, "bad_second.schema.json")
	if err := os.WriteFile(badSecond, []byte(`{"not_a_schema":true}`), 0600); err != nil {
		t.Fatal(err)
	}
	client := memJSONClient(func(req *http.Request) (int, string) { return 200, `{"a":{"x":1},"b":{"y":2}}` })
	tc := &TestCase{
		Config: NewConfig("multi_target").SetBaseURL("https://mt.test"),
		TestSteps: []IStep{
			NewStep("s").GET("/x").Validate().
				AssertSchemaDrift("$.a", "first_good.schema.json").
				AssertSchemaDrift("$.b", "bad_second.schema.json"),
		},
	}
	r := NewRunner(nil).AllowWithoutEnv().WithWorkDir(dir).WithOutput(&bytes.Buffer{}).WithHTTPClient(client).WithReportFormats(ReportFormatNone).WithUpdateSchemas(true)
	if err := r.Run(tc); err == nil {
		t.Fatal("expected multi-target commit failure")
	}
	if _, err := os.Stat(filepath.Join(dir, "first_good.schema.json")); !os.IsNotExist(err) {
		t.Fatal("preflight should prevent partial commit of first_good.schema.json when second target is invalid")
	}
	as := r.LastReport().Cases[0].Steps[0].Assertions
	if as[0].Actual == "staged baseline update" || as[1].Actual != "write_error" || as[1].Passed {
		t.Fatalf("inaccurate multi-target assertion states: %+v", as)
	}
}

func TestSchemaConcurrentDisjointRunnerUpdates(t *testing.T) {
	requireSchemaAtomicWriteSupport(t)
	// Two separate Runner instances running concurrently with disjoint schemas
	// targeting the same baseline file: let Runner A finish and exit Run() while
	// Runner B is still in flight (before Runner B reaches commitAtomic) to verify
	// eager session registration prevents Runner B from clobbering Runner A's fields!
	dir := t.TempDir()
	baseFile := "schemas/disjoint.schema.json"

	bStartedHTTP := make(chan struct{})
	aFinishedRun := make(chan struct{})
	clientA := memJSONClient(func(req *http.Request) (int, string) {
		<-bStartedHTTP
		return 200, `{"id":1,"fromRunnerA":"a"}`
	})
	clientB := memJSONClient(func(req *http.Request) (int, string) {
		close(bStartedHTTP)
		<-aFinishedRun
		return 200, `{"id":2,"fromRunnerB":true}`
	})

	mkCase := func(name string) *TestCase {
		return &TestCase{
			Config:    NewConfig(name).SetBaseURL("https://disjoint.test"),
			TestSteps: []IStep{NewStep("s").GET("/x").Validate().AssertSchemaDrift("$", baseFile)},
		}
	}

	errCh := make(chan error, 2)
	go func() {
		rA := NewRunner(nil).AllowWithoutEnv().WithWorkDir(dir).WithOutput(&bytes.Buffer{}).WithHTTPClient(clientA).WithReportFormats(ReportFormatNone).WithUpdateSchemas(true)
		err := rA.Run(mkCase("A"))
		close(aFinishedRun)
		errCh <- err
	}()
	go func() {
		rB := NewRunner(nil).AllowWithoutEnv().WithWorkDir(dir).WithOutput(&bytes.Buffer{}).WithHTTPClient(clientB).WithReportFormats(ReportFormatNone).WithUpdateSchemas(true)
		errCh <- rB.Run(mkCase("B"))
	}()
	for i := 0; i < 2; i++ {
		if err := <-errCh; err != nil {
			t.Fatalf("Runner %d failed: %v", i, err)
		}
	}

	raw, err := os.ReadFile(filepath.Join(dir, baseFile))
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseResponseSchemaBytes(raw)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Root.Fields["fromRunnerA"] == nil || parsed.Root.Fields["fromRunnerB"] == nil {
		t.Fatalf("concurrent disjoint Runner update lost an observation:\n%s", string(raw))
	}
}

func TestSchemaMixedFieldsAndValuesStrict(t *testing.T) {
	// 1. Mixed object (`fields` + `values`): dynamic keys route to `values`, while
	// unexpected new static fields still trigger warnings (default) and fail under `strict: true`!
	var sample any
	_ = json.Unmarshal([]byte(`{"id":1,"123456":"active"}`), &sample)
	mixedBase := InferResponseSchema(sample)
	if mixedBase.Root.Fields["id"] == nil || mixedBase.Root.Values == nil {
		t.Fatalf("expected mixed fields + values, got %+v", mixedBase.Root)
	}

	var withNewDynamic any
	_ = json.Unmarshal([]byte(`{"id":2,"999999":"pending"}`), &withNewDynamic)
	if brk, warn := CompareSchemaDrift("$", mixedBase.Root, withNewDynamic, true); len(brk) != 0 || len(warn) != 0 {
		t.Fatalf("new dynamic key on mixed object should pass strict mode via values: brk=%v warn=%v", brk, warn)
	}

	var withNewStatic any
	_ = json.Unmarshal([]byte(`{"id":2,"999999":"pending","newFeature":"enabled"}`), &withNewStatic)
	if brk, warn := CompareSchemaDrift("$", mixedBase.Root, withNewStatic, false); len(brk) != 0 || len(warn) != 1 || !strings.Contains(warn[0], "newFeature") {
		t.Fatalf("new static field on mixed object must emit warning in default mode: brk=%v warn=%v", brk, warn)
	}
	if brk, _ := CompareSchemaDrift("$", mixedBase.Root, withNewStatic, true); len(brk) != 1 || !strings.Contains(brk[0], "newFeature") {
		t.Fatalf("new static field on mixed object must fail strict mode: brk=%v", brk)
	}

	// 2. Pure wildcard dictionary (`fields` empty, `values` non-nil) accepts arbitrary human-readable keys even in strict mode.
	pureDict, err := ParseResponseSchemaBytes([]byte(`{"type":"object","values":{"type":"object","fields":{"enabled":{"type":"boolean"}}}}`))
	if err != nil {
		t.Fatal(err)
	}
	var arbitraryUsers any
	_ = json.Unmarshal([]byte(`{"alice_wang":{"enabled":true},"bob_chen":{"enabled":false}}`), &arbitraryUsers)
	if brk, warn := CompareSchemaDrift("$", pureDict.Root, arbitraryUsers, true); len(brk) != 0 || len(warn) != 0 {
		t.Fatalf("pure wildcard dictionary should accept arbitrary keys in strict mode: brk=%v warn=%v", brk, warn)
	}
}

func TestSchemaMissingTypeAndExplicitNull(t *testing.T) {
	caseSchema, schemaName, err := contracttest.LoadSingleSchema(filepath.Join("..", "docs", "fox-case.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	cases := []struct {
		rule  string
		valid bool
	}{
		{`schema_drift: {schema: {}}`, false},
		{`schema_drift: {schema: {type: null}}`, true},
		{`schema_drift: {schema: {type: STRING}}`, false},
		{`schema_drift: {schema: {type: string, optional: null}}`, false},
		{`schema_drift: {schema: {type: array, items: null}}`, false},
		{`schema_drift: {schema: {schema: "", root: {type: object}}}`, false},
		{`schema_drift: {schema: {schema: null, root: {type: object}}}`, false},
	}
	for _, tc := range cases {
		full := "config: {name: p107, base_url: 'https://p107.test'}\nteststeps:\n- name: s\n  request: {method: GET, url: /x}\n  validate:\n  - " + tc.rule + "\n"
		var doc any
		if err := yaml.Unmarshal([]byte(full), &doc); err != nil {
			t.Fatal(err)
		}
		rawJSON, _ := json.Marshal(doc)
		sErr := caseSchema.ValidateBytes(schemaName, rawJSON)
		p := filepath.Join(dir, "c.yaml")
		_ = os.WriteFile(p, []byte(full), 0600)
		_, lErr := LoadTestCaseFile(p)
		if tc.valid && (sErr != nil || lErr != nil) {
			t.Fatalf("%s should be valid in both, got schemaErr=%v loaderErr=%v", tc.rule, sErr, lErr)
		}
		if !tc.valid && (sErr == nil || lErr == nil) {
			t.Fatalf("%s should be rejected by BOTH JSON Schema and Go loader, got schemaErr=%v loaderErr=%v", tc.rule, sErr, lErr)
		}
	}

	// Multi-document YAML baseline file must also be rejected.
	if _, err := ParseResponseSchemaBytes([]byte("type: object\n---\ntype: string\n")); err == nil {
		t.Fatal("expected multi-document YAML baseline to be rejected")
	}

	// S06 & S10: Device SN dynamic keys ("DEVICE_SERIAL_001", "DEV01") fold into "values",
	// and malformed baselines containing secrets as version/type/key never echo them in diagnostics!
	var snSample any
	_ = json.Unmarshal([]byte(`{"devices":{"DEVICE_SERIAL_001":{"online":true},"DEV01":{"online":false}}}`), &snSample)
	snSchema, err := InferResponseSchemaChecked(snSample, nil)
	if err != nil {
		t.Fatal(err)
	}
	snBytes, _ := snSchema.MarshalCanonical()
	if bytes.Contains(snBytes, []byte("DEVICE_SERIAL_001")) || bytes.Contains(snBytes, []byte("DEV01")) {
		t.Fatalf("device SN dynamic keys leaked into baseline:\n%s", string(snBytes))
	}

	const baselineSecret = "SuperSecretBaselineToken_XYZ"
	for idx, badContent := range []string{
		fmt.Sprintf(`{"schema":%q,"root":{"type":"object"}}`, baselineSecret),
		fmt.Sprintf(`{"schema":"fox.response-schema/v1","root":{"type":%q}}`, baselineSecret),
		fmt.Sprintf(`{"type":"object",%q:true}`, baselineSecret),
	} {
		p := filepath.Join(dir, fmt.Sprintf("bad_sec_%d.schema.json", idx))
		if err := os.WriteFile(p, []byte(badContent), 0600); err != nil {
			t.Fatal(err)
		}
		tcBad := &TestCase{
			Config:    NewConfig("s10").SetBaseURL("https://s10.test"),
			TestSteps: []IStep{NewStep("s").GET("/x").Validate().AssertSchemaDrift("$", filepath.Base(p))},
		}
		okClient := memJSONClient(func(req *http.Request) (int, string) { return 200, `{"ok":true}` })
		rBad := NewRunner(nil).AllowWithoutEnv().WithWorkDir(dir).WithRedact(RedactOff, false).WithOutput(&bytes.Buffer{}).WithHTTPClient(okClient).WithReportFormats(ReportFormatNone)
		runErr := rBad.Run(tcBad)
		if runErr == nil {
			t.Fatal("expected invalid baseline failure")
		}
		ar := rBad.LastReport().Cases[0].Steps[0].Assertions[0]
		if strings.Contains(runErr.Error(), baselineSecret) || strings.Contains(ar.Message, baselineSecret) || strings.Contains(fmt.Sprint(ar.Actual), baselineSecret) {
			t.Fatalf("S10: malformed baseline echoed secret %q into diagnostics: err=%v msg=%s", baselineSecret, runErr, ar.Message)
		}
	}
}

func BenchmarkSchemaInferenceAndCompare(b *testing.B) {
	items := make([]any, 50)
	for i := range items {
		m := map[string]any{
			"id":     json.Number(fmt.Sprintf("%d", i)),
			"name":   "device",
			"online": i%2 == 0,
		}
		if i%3 == 0 {
			m["optionalNote"] = "extra"
		}
		items[i] = m
	}
	payload := map[string]any{"code": json.Number("0"), "data": map[string]any{"list": items}}
	baseline, err := InferResponseSchemaChecked(payload, nil)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := InferResponseSchemaChecked(payload, nil); err != nil {
			b.Fatal(err)
		}
		brk, _ := CompareSchemaDrift("$", baseline.Root, payload, false)
		if len(brk) != 0 {
			b.Fatal(brk)
		}
	}
}

func TestSchemaSecretBeyondArrayLimit(t *testing.T) {
	requireSchemaAtomicWriteSupport(t)
	// P0-01: Sensitive values appearing at array index >= 64 (and reused as a plain-identifier
	// dynamic object key) must never enter recorded baselines, warnings, or strict failure diagnostics,
	// even when RedactOff is active.
	dir := t.TempDir()
	baseFile := "schemas/beyond64.schema.json"
	const plainSecret = "violet"

	users := make([]string, 80)
	for i := range users {
		if i == 70 {
			users[i] = fmt.Sprintf(`{"name":"u","password":%q}`, plainSecret)
		} else {
			users[i] = `{"name":"u","password":"placeholder_pwd_init"}`
		}
	}
	respBody := fmt.Sprintf(`{"users":[%s],"accounts":{%q:{"enabled":true}}}`, strings.Join(users, ","), plainSecret)
	client := memJSONClient(func(req *http.Request) (int, string) { return 200, respBody })

	tcRec := &TestCase{
		Config:    NewConfig("beyond64_rec").SetBaseURL("https://b64.test"),
		TestSteps: []IStep{NewStep("s").GET("/users").Validate().AssertSchemaDrift("$", baseFile)},
	}
	var outBuf bytes.Buffer
	rRec := NewRunner(nil).AllowWithoutEnv().WithWorkDir(dir).WithRedact(RedactOff, false).WithOutput(&outBuf).WithHTTPClient(client).WithReportFormats(ReportFormatNone).WithUpdateSchemas(true)
	if err := rRec.Run(tcRec); err != nil {
		t.Fatalf("record failed: %v", err)
	}
	rawSchema, err := os.ReadFile(filepath.Join(dir, baseFile))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(rawSchema, []byte(plainSecret)) {
		t.Fatalf("secret at array index 70 leaked into baseline:\n%s", string(rawSchema))
	}

	// Also verify drift diagnostics (default warning + strict error) against a baseline without "values" on accounts.
	fixedBase, err := ParseResponseSchemaBytes([]byte(`{
		"schema": "fox.response-schema/v1",
		"root": {
			"type": "object",
			"fields": {
				"users": {"type": "array", "items": {"type": "object", "fields": {"name": {"type": "string"}, "password": {"type": "string"}}}},
				"accounts": {"type": "object", "fields": {"known_key": {"type": "object", "optional": true, "fields": {"enabled": {"type": "boolean"}}}}}
			}
		}
	}`))
	if err != nil {
		t.Fatal(err)
	}
	var decoded any
	_ = json.Unmarshal([]byte(respBody), &decoded)
	_, warns := CompareSchemaDrift("$", fixedBase.Root, decoded, false)
	for _, w := range warns {
		if strings.Contains(w, plainSecret) {
			t.Fatalf("secret at array index 70 leaked into drift warning: %s", w)
		}
	}
	brk, _ := CompareSchemaDrift("$", fixedBase.Root, decoded, true)
	for _, b := range brk {
		if strings.Contains(b, plainSecret) {
			t.Fatalf("secret at array index 70 leaked into strict drift failure: %s", b)
		}
	}
}

func TestSchemaNestedCredentialHarvest(t *testing.T) {
	requireSchemaAtomicWriteSupport(t)
	// P0-01: Nested sensitive parents in response (credentials.primary.value),
	// nested config variables (accounts.admin.password), short <4-char secrets,
	// and sensitive HTTP response headers must all be harvested and folded into "values".
	dir := t.TempDir()
	baseFile := "schemas/nested_harvest.schema.json"
	const (
		nestedRespCred = "indigo"
		nestedCfgPwd   = "cbl"
		headerBearer   = "crimson"
		nestedIdentity = "jade_member"
	)

	client := &http.Client{Transport: concRoundTrip(func(req *http.Request) (*http.Response, error) {
		rec := httptest.NewRecorder()
		rec.Header().Set("Content-Type", "application/json")
		rec.Header().Set("Authorization", "Bearer "+headerBearer)
		_, _ = fmt.Fprintf(rec, `{
			"credentials": {"primary": {"value": %q}},
			"profile": {"identity": {"username": %q}},
			"mapByKey": {
				%q: {"ok": true},
				%q: {"ok": true},
				%q: {"ok": true},
				%q: {"ok": true}
			}
		}`, nestedRespCred, nestedIdentity, nestedRespCred, nestedCfgPwd, headerBearer, nestedIdentity)
		resp := rec.Result()
		resp.Request = req
		return resp, nil
	})}

	tc := &TestCase{
		Config: NewConfig("nested_harvest").SetBaseURL("https://nested.test").WithVariables(map[string]any{
			"accounts": map[string]any{
				"admin": map[string]any{
					"password": nestedCfgPwd,
				},
			},
		}),
		TestSteps: []IStep{NewStep("s").GET("/info").Validate().AssertSchemaDrift("$", baseFile)},
	}
	r := NewRunner(nil).AllowWithoutEnv().WithWorkDir(dir).WithRedact(RedactOff, false).WithOutput(&bytes.Buffer{}).WithHTTPClient(client).WithReportFormats(ReportFormatNone).WithUpdateSchemas(true)
	if err := r.Run(tc); err != nil {
		t.Fatalf("record failed: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, baseFile))
	if err != nil {
		t.Fatal(err)
	}
	for _, sec := range []string{nestedRespCred, nestedCfgPwd, headerBearer, nestedIdentity} {
		if bytes.Contains(raw, []byte(sec)) {
			t.Fatalf("nested harvested secret %q leaked into baseline:\n%s", sec, string(raw))
		}
	}
}

func TestSchemaMalformedYAMLNoSecretEcho(t *testing.T) {
	// P0-03: yaml.v3 duplicate mapping keys and syntax errors must NEVER echo raw
	// file tokens or duplicate key names into AssertionRecord, RunError, or SafeReport.
	dir := t.TempDir()
	const (
		dupSecretKey = "PrivateCredentialDupKey"
		syntaxSecret = "RawSyntaxSecretLiteral"
	)
	dupYAML := fmt.Sprintf("type: object\nfields:\n  %s:\n    type: string\n  %s:\n    type: number\n", dupSecretKey, dupSecretKey)
	badSyntaxYAML := fmt.Sprintf("type: object\nfields: [%s: :::\n", syntaxSecret)

	okClient := memJSONClient(func(req *http.Request) (int, string) { return 200, `{"a":1}` })
	for idx, content := range []string{dupYAML, badSyntaxYAML} {
		name := fmt.Sprintf("malformed_%d.schema.yaml", idx)
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		// 1. Read-only validation path.
		tc := &TestCase{
			Config:    NewConfig("mal_read").SetBaseURL("https://mal.test"),
			TestSteps: []IStep{NewStep("s").GET("/x").Validate().AssertSchemaDrift("$", name)},
		}
		rRead := NewRunner(nil).AllowWithoutEnv().WithWorkDir(dir).WithRedact(RedactOff, false).WithOutput(&bytes.Buffer{}).WithHTTPClient(okClient).WithReportFormats(ReportFormatNone)
		rErr := rRead.Run(tc)
		if rErr == nil {
			t.Fatal("expected malformed YAML baseline to fail")
		}
		ar := rRead.LastReport().Cases[0].Steps[0].Assertions[0]
		safeBytes, sErr := rRead.LastReport().MarshalSafeReportV1(SafeReportOptions{EnvironmentID: "sit"})
		if sErr != nil {
			t.Fatal(sErr)
		}
		// 2. --update-schemas overwrite verification path (on Go 1.25+ where atomic writes are enabled).
		var wErrStr, awMsg string
		if rootfile.SupportsAtomicWrite {
			rWrite := NewRunner(nil).AllowWithoutEnv().WithWorkDir(dir).WithRedact(RedactOff, false).WithOutput(&bytes.Buffer{}).WithHTTPClient(okClient).WithReportFormats(ReportFormatNone).WithUpdateSchemas(true)
			wErr := rWrite.Run(tc)
			if wErr == nil {
				t.Fatal("expected refusal to overwrite malformed YAML file")
			}
			wErrStr = wErr.Error()
			awMsg = rWrite.LastReport().Cases[0].Steps[0].Assertions[0].Message
		}

		for _, sec := range []string{dupSecretKey, syntaxSecret} {
			for _, surface := range []string{rErr.Error(), ar.Message, fmt.Sprint(ar.Actual), string(safeBytes), wErrStr, awMsg} {
				if strings.Contains(surface, sec) {
					t.Fatalf("malformed YAML diagnostic leaked %q in: %s", sec, surface)
				}
			}
		}
	}
}

func TestRootfileAtomicReplaceFailure(t *testing.T) {
	requireSchemaAtomicWriteSupport(t)
	// P1-01 & P2-02: Verify atomic replace preserves existing baseline byte-for-byte when
	// target is modified/swapped before Commit or when Rollback is invoked, leaves zero
	// .tmp files behind, and ReadRegularBounded rejects internal symlink parent directories.
	dir := t.TempDir()
	rel := filepath.Join("schemas", "atomic.schema.json")
	orig := []byte("{\n  \"schema\": \"fox.response-schema/v1\",\n  \"root\": {\n    \"type\": \"object\"\n  }\n}\n")
	if err := rootfile.WriteAtomic(dir, rel, orig, 0600, maxSchemaBaselineBytes, verifyExistingBaselineFile); err != nil {
		t.Fatalf("initial WriteAtomic: %v", err)
	}

	// 1. Prepare replacement, then swap target entry before Commit -> Commit must fail and not clobber swapped entry; restore and test Rollback.
	pw, err := rootfile.PrepareAtomic(dir, rel, []byte("{\"schema\":\"fox.response-schema/v1\",\"root\":{\"type\":\"string\"}}\n"), 0600, maxSchemaBaselineBytes, verifyExistingBaselineFile)
	if err != nil {
		t.Fatalf("PrepareAtomic: %v", err)
	}
	// Commit then Rollback must restore exact original bytes!
	if err := pw.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	if err := pw.Rollback(); err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	gotAfterRollback, err := os.ReadFile(filepath.Join(dir, rel))
	if err != nil || !bytes.Equal(orig, gotAfterRollback) {
		t.Fatalf("Rollback did not restore original bytes:\ngot: %s\nwant: %s", string(gotAfterRollback), string(orig))
	}

	// 2. Concurrent external replacement between PrepareAtomic and Commit must be detected by SameFile check and preserve the external file!
	pw2, err := rootfile.PrepareAtomic(dir, rel, []byte("{\"schema\":\"fox.response-schema/v1\",\"root\":{\"type\":\"number\"}}\n"), 0600, maxSchemaBaselineBytes, verifyExistingBaselineFile)
	if err != nil {
		t.Fatalf("PrepareAtomic 2: %v", err)
	}
	externalBytes := []byte("{\n  \"schema\": \"fox.response-schema/v1\",\n  \"root\": {\n    \"type\": \"boolean\"\n  }\n}\n")
	extTmp := filepath.Join(dir, "schemas", "ext.tmp")
	if err := os.WriteFile(extTmp, externalBytes, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(extTmp, filepath.Join(dir, rel)); err != nil {
		t.Fatal(err)
	}
	if err := pw2.Commit(); err == nil {
		pw2.Finish()
		t.Fatal("expected Commit to fail when target inode changed concurrently")
	}
	pw2.Finish()
	gotExternal, _ := os.ReadFile(filepath.Join(dir, rel))
	if !bytes.Equal(externalBytes, gotExternal) {
		t.Fatalf("failed Commit altered target file: %s", string(gotExternal))
	}
	entries, _ := os.ReadDir(filepath.Join(dir, "schemas"))
	for _, ent := range entries {
		if strings.Contains(ent.Name(), ".tmp.") || strings.Contains(ent.Name(), ".rb.") {
			t.Fatalf("leftover temporary file in schemas dir: %s", ent.Name())
		}
	}

	// 3. ReadRegularBounded rejects a symlink parent directory even when pointing inside the workspace.
	realSub := filepath.Join(dir, "real_sub")
	if err := os.MkdirAll(realSub, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(realSub, "s.schema.json"), orig, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("real_sub", filepath.Join(dir, "link_sub")); err == nil {
		if _, rErr := rootfile.ReadRegularBounded(dir, filepath.Join("link_sub", "s.schema.json"), maxSchemaBaselineBytes); rErr == nil {
			t.Fatal("expected ReadRegularBounded to reject internal symlink parent directory")
		}
	}
}

func TestSchemaUnrelatedSessionIsolation(t *testing.T) {
	requireSchemaAtomicWriteSupport(t)
	// P1-03: A long-lived Runner A updating a.schema.json must NOT cause Runner C
	// (starting strictly after Runner B closed) to merge stale deleted fields from
	// Runner B on b.schema.json.
	dir := t.TempDir()
	fileA := "schemas/a.schema.json"
	fileB := "schemas/b.schema.json"

	aInFlight := make(chan struct{})
	releaseA := make(chan struct{})
	clientA := memJSONClient(func(req *http.Request) (int, string) {
		close(aInFlight)
		<-releaseA
		return 200, `{"serviceA":true}`
	})
	aDone := make(chan error, 1)
	go func() {
		tcA := &TestCase{
			Config:    NewConfig("A").SetBaseURL("https://iso.test"),
			TestSteps: []IStep{NewStep("a").GET("/a").Validate().AssertSchemaDrift("$", fileA)},
		}
		rA := NewRunner(nil).AllowWithoutEnv().WithWorkDir(dir).WithOutput(&bytes.Buffer{}).WithHTTPClient(clientA).WithReportFormats(ReportFormatNone).WithUpdateSchemas(true)
		aDone <- rA.Run(tcA)
	}()
	select {
	case <-aInFlight:
	case earlyErr := <-aDone:
		t.Fatalf("Runner A exited before entering HTTP handler: %v", earlyErr)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for Runner A to enter HTTP handler")
	}

	// Runner B runs and finishes completely while Runner A is still active.
	clientB := memJSONClient(func(req *http.Request) (int, string) {
		return 200, `{"id":1,"legacyDeletedField":"old"}`
	})
	tcB := &TestCase{
		Config:    NewConfig("B").SetBaseURL("https://iso.test"),
		TestSteps: []IStep{NewStep("b").GET("/b").Validate().AssertSchemaDrift("$", fileB)},
	}
	if err := NewRunner(nil).AllowWithoutEnv().WithWorkDir(dir).WithOutput(&bytes.Buffer{}).WithHTTPClient(clientB).WithReportFormats(ReportFormatNone).WithUpdateSchemas(true).Run(tcB); err != nil {
		close(releaseA)
		t.Fatalf("Runner B failed: %v", err)
	}

	// Runner C starts AFTER Runner B finished (while Runner A is still running) to refresh b.schema.json without legacyDeletedField.
	clientC := memJSONClient(func(req *http.Request) (int, string) {
		return 200, `{"id":2,"freshField":"new"}`
	})
	tcC := &TestCase{
		Config:    NewConfig("C").SetBaseURL("https://iso.test"),
		TestSteps: []IStep{NewStep("c").GET("/b").Validate().AssertSchemaDrift("$", fileB)},
	}
	if err := NewRunner(nil).AllowWithoutEnv().WithWorkDir(dir).WithOutput(&bytes.Buffer{}).WithHTTPClient(clientC).WithReportFormats(ReportFormatNone).WithUpdateSchemas(true).Run(tcC); err != nil {
		close(releaseA)
		t.Fatalf("Runner C failed: %v", err)
	}

	close(releaseA)
	if err := <-aDone; err != nil {
		t.Fatalf("Runner A failed: %v", err)
	}

	rawB, err := os.ReadFile(filepath.Join(dir, fileB))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(rawB, []byte("legacyDeletedField")) {
		t.Fatalf("unrelated active Runner A caused Runner C to retain Runner B's deleted field:\n%s", string(rawB))
	}
	if !bytes.Contains(rawB, []byte("freshField")) {
		t.Fatalf("Runner C fresh baseline missing freshField:\n%s", string(rawB))
	}
}

func TestSchemaMultiTargetLateFailure(t *testing.T) {
	requireSchemaAtomicWriteSupport(t)
	// P1-04: Multi-target step failures (parent/child path conflict, late second-target
	// write failure, or downstream sink failure) must leave earlier targets untouched on disk AND in tracker memory.
	dir := t.TempDir()
	client := memJSONClient(func(req *http.Request) (int, string) {
		return 200, `{"a":{"onlyBadStep":1},"b":{"y":2}}`
	})

	// 1. Parent/child conflicting targets (neither exists beforehand): schemas/a.schema.json vs schemas/a.schema.json/b.schema.json.
	tcConflict := &TestCase{
		Config: NewConfig("conflict").SetBaseURL("https://mt2.test"),
		TestSteps: []IStep{
			NewStep("s").GET("/x").Validate().
				AssertSchemaDrift("$.a", "schemas/a.schema.json").
				AssertSchemaDrift("$.b", "schemas/a.schema.json/b.schema.json"),
		},
	}
	r1 := NewRunner(nil).AllowWithoutEnv().WithWorkDir(dir).WithOutput(&bytes.Buffer{}).WithHTTPClient(client).WithReportFormats(ReportFormatNone).WithUpdateSchemas(true)
	if err := r1.Run(tcConflict); err == nil {
		t.Fatal("expected parent/child multi-target conflict to fail")
	}
	if _, err := os.Stat(filepath.Join(dir, "schemas", "a.schema.json")); !os.IsNotExist(err) {
		t.Fatalf("conflicting multi-target step partially created first target: %v", err)
	}

	// 2. Downstream FileSink failure after beginStagedSchemaCommit must roll back disk AND tracker!
	// Seed an initial valid baseline for t1.schema.json, then run a 2-step case where Step 1 fails in FileSink (escaping workspace in platform-like boundary or conflicting sink types) and Step 2 updates t1.schema.json cleanly.
	seedPath := filepath.Join(dir, "schemas", "t1.schema.json")
	if err := os.MkdirAll(filepath.Dir(seedPath), 0700); err != nil {
		t.Fatal(err)
	}
	seedSchema := []byte("{\n  \"schema\": \"fox.response-schema/v1\",\n  \"root\": {\n    \"type\": \"object\",\n    \"fields\": {\n      \"seed\": {\n        \"type\": \"number\"\n      }\n    }\n  }\n}\n")
	if err := os.WriteFile(seedPath, seedSchema, 0600); err != nil {
		t.Fatal(err)
	}

	stepNum := atomic.Int32{}
	twoStepClient := memJSONClient(func(req *http.Request) (int, string) {
		if stepNum.Add(1) == 1 {
			return 200, `{"pollutedFromStep1":true}`
		}
		return 200, `{"cleanFromStep2":1}`
	})
	tcRollback := &TestCase{
		Config: NewConfig("sink_rb").SetBaseURL("https://mt2.test"),
		TestSteps: []IStep{
			// Conflicting CSV + JSONL sinks on the same path fail during sink writeRecord AFTER beginStagedSchemaCommit!
			NewStep("s1").GET("/1").ContinueOnError().
				SinkTo(
					NewCSVFileSink("out/conflict_sink").Fields("a"),
					NewJSONLFileSink("out/conflict_sink").Fields("k", "v"),
				).
				Validate().AssertSchemaDrift("$", "schemas/t1.schema.json"),
			NewStep("s2").GET("/2").
				Validate().AssertSchemaDrift("$", "schemas/t1.schema.json"),
		},
	}
	r2 := NewRunner(nil).AllowWithoutEnv().WithWorkDir(dir).WithOutput(&bytes.Buffer{}).WithHTTPClient(twoStepClient).WithReportFormats(ReportFormatNone).WithUpdateSchemas(true)
	_ = r2.Run(tcRollback)
	afterBytes, err := os.ReadFile(seedPath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(afterBytes, []byte("pollutedFromStep1")) || !bytes.Contains(afterBytes, []byte("cleanFromStep2")) {
		t.Fatalf("failed step 1 polluted baseline or tracker memory across rollback:\n%s", string(afterBytes))
	}
}

func TestSchemaCommitFailureSessionIsolation(t *testing.T) {
	requireSchemaAtomicWriteSupport(t)
	// P1-05: When schema baseline commit fails, extracted variables MUST NOT enter
	// scope.session (even with ContinueOnError), and SinkOnPass MUST NOT write a passed record.
	dir := t.TempDir()
	// Place a non-schema JSON file at bad.schema.json so commit fails.
	if err := os.WriteFile(filepath.Join(dir, "bad.schema.json"), []byte(`{"not_schema":1}`), 0600); err != nil {
		t.Fatal(err)
	}

	var step2SawTok string
	client := memJSONClient(func(req *http.Request) (int, string) {
		if req.URL.Path == "/step2" {
			step2SawTok = req.URL.Query().Get("saw")
		}
		return 200, `{"tok":"UNCOMMITTED_SECRET_TOK"}`
	})

	tc := &TestCase{
		Config: NewConfig("sess_iso").SetBaseURL("https://sess.test").WithVariables(map[string]any{
			"leakedTok": "INITIAL_SAFE_VAL",
		}),
		TestSteps: []IStep{
			NewStep("s1").GET("/step1").ContinueOnError().
				Extract().WithJSONPath("$.tok", "leakedTok").
				SinkTo(
					NewLineFileSink("pass_only.txt").When(SinkOnPass).Format("PASSED:$leakedTok"),
					NewLineFileSink("always.txt").When(SinkAlways).Format("STATUS:$_step_status"),
				).
				Validate().AssertSchemaDrift("$", "bad.schema.json"),
			NewStep("s2").GET("/step2").WithParams(map[string]any{"saw": "$leakedTok"}),
		},
	}
	r := NewRunner(nil).AllowWithoutEnv().WithWorkDir(dir).WithOutput(&bytes.Buffer{}).WithHTTPClient(client).WithReportFormats(ReportFormatNone).WithUpdateSchemas(true)
	if err := r.Run(tc); err == nil {
		t.Fatal("expected case failure from step 1 schema commit error")
	}
	if step2SawTok != "INITIAL_SAFE_VAL" {
		t.Fatalf("failed schema commit leaked extracted session var into step 2: got %q, want INITIAL_SAFE_VAL", step2SawTok)
	}
	if passBytes, err := os.ReadFile(filepath.Join(dir, "pass_only.txt")); err == nil && len(passBytes) > 0 {
		t.Fatalf("SinkOnPass must not fire when schema commit fails, got: %q", string(passBytes))
	}
	alwaysBytes, err := os.ReadFile(filepath.Join(dir, "always.txt"))
	if err != nil || strings.TrimSpace(string(alwaysBytes)) != "STATUS:failed" {
		t.Fatalf("SinkAlways expected STATUS:failed, got err=%v content=%q", err, string(alwaysBytes))
	}
}

func TestSchemaCanonicalSizeLimit(t *testing.T) {
	// P1-06: Every baseline accepted by MarshalCanonical / --update-schemas must stay <= 2 MiB
	// so fox never writes a baseline that ParseResponseSchemaBytes refuses to reload.
	root := &SchemaNode{Types: []string{"object"}, Fields: make(map[string]*SchemaNode, 64)}
	// 60 child objects * 250 fields = 15,061 nodes (< maxSchemaNodes 16,384, <= 256 fields/object),
	// with 120-char static field names -> ~2.7 MiB indented JSON (> 2 MiB limit).
	prefix := strings.Repeat("long_static_field_name_", 5) // 115 chars
	makeLongStaticKey := func(g, f int) string {
		return fmt.Sprintf("%s_%c%c_%c%c%c", prefix, 'a'+(g/26)%26, 'a'+g%26, 'a'+(f/676)%26, 'a'+(f/26)%26, 'a'+f%26)
	}
	makeGroupKey := func(g int) string {
		return fmt.Sprintf("group_%c%c", 'a'+(g/26)%26, 'a'+g%26)
	}
	for g := 0; g < 60; g++ {
		child := &SchemaNode{Types: []string{"object"}, Fields: make(map[string]*SchemaNode, 250)}
		for f := 0; f < 250; f++ {
			child.Fields[makeLongStaticKey(g, f)] = &SchemaNode{Types: []string{"string"}}
		}
		root.Fields[makeGroupKey(g)] = child
	}
	oversized := &ResponseSchema{Schema: ResponseSchemaVersion, Root: root}
	if err := oversized.Validate(); err != nil {
		t.Fatalf("fixture should pass node/depth validation (<16384 nodes, <=256 fields/object): %v", err)
	}
	if _, err := oversized.MarshalCanonical(); err == nil {
		t.Fatal("expected MarshalCanonical to reject >2 MiB output")
	}

	// End-to-end --update-schemas must also refuse to overwrite an existing valid small baseline when merged result exceeds 2 MiB.
	if !rootfile.SupportsAtomicWrite {
		return
	}
	dir := t.TempDir()
	basePath := filepath.Join(dir, "schemas", "size_guard.schema.json")
	if err := os.MkdirAll(filepath.Dir(basePath), 0700); err != nil {
		t.Fatal(err)
	}
	validSmall := []byte("{\n  \"schema\": \"fox.response-schema/v1\",\n  \"root\": {\n    \"type\": \"object\",\n    \"fields\": {\n      \"keep\": {\n        \"type\": \"number\"\n      }\n    }\n  }\n}\n")
	if err := os.WriteFile(basePath, validSmall, 0600); err != nil {
		t.Fatal(err)
	}

	payloadMap := make(map[string]any, 60)
	for g := 0; g < 60; g++ {
		m := make(map[string]any, 250)
		for f := 0; f < 250; f++ {
			m[makeLongStaticKey(g, f)] = "v"
		}
		payloadMap[makeGroupKey(g)] = m
	}
	bigJSON, _ := json.Marshal(payloadMap)
	client := memJSONClient(func(req *http.Request) (int, string) { return 200, string(bigJSON) })
	tc := &TestCase{
		Config:    NewConfig("oversize_upd").SetBaseURL("https://size.test"),
		TestSteps: []IStep{NewStep("s").GET("/big").Validate().AssertSchemaDrift("$", "schemas/size_guard.schema.json")},
	}
	r := NewRunner(nil).AllowWithoutEnv().WithWorkDir(dir).WithOutput(&bytes.Buffer{}).WithHTTPClient(client).WithReportFormats(ReportFormatNone).WithUpdateSchemas(true)
	if err := r.Run(tc); err == nil {
		t.Fatal("expected --update-schemas to reject >2 MiB baseline before overwriting")
	}
	after, _ := os.ReadFile(basePath)
	if !bytes.Equal(validSmall, after) {
		t.Fatal("existing valid baseline was modified when new baseline exceeded 2 MiB")
	}
}

func TestSchemaHighCardinalityPermutation(t *testing.T) {
	// P1-07: Boundary tests at 255, 256, 257 plain static keys + order/permutation
	// invariance across array inference, MergeResponseSchemas, and strict re-validation.
	makePlainMap := func(start, count int) map[string]any {
		m := make(map[string]any, count)
		for i := 0; i < count; i++ {
			// Use letter-only suffixes so keys are 100% plain static identifiers (no digits).
			n := start + i
			k := fmt.Sprintf("field_%c%c%c", 'a'+(n/676)%26, 'a'+(n/26)%26, 'a'+n%26)
			m[k] = json.Number("1")
		}
		return m
	}

	// 1. 255 and 256 plain fields stay in Fields; 257 collapses cleanly into pure Values.
	for _, cnt := range []int{255, 256} {
		rs, err := InferResponseSchemaChecked(makePlainMap(0, cnt), nil)
		if err != nil || len(rs.Root.Fields) != cnt || rs.Root.Values != nil {
			t.Fatalf("count=%d: expected %d static fields and nil Values, got fields=%d values=%+v err=%v", cnt, cnt, len(rs.Root.Fields), rs.Root.Values, err)
		}
	}
	rs257, err := InferResponseSchemaChecked(makePlainMap(0, 257), nil)
	if err != nil || len(rs257.Root.Fields) != 0 || rs257.Root.Values == nil {
		t.Fatalf("count=257: expected pure wildcard Values, got fields=%d values=%+v err=%v", len(rs257.Root.Fields), rs257.Root.Values, err)
	}

	// 2. Permutation invariance: [Sample257, Sample1] vs [Sample1, Sample257] in both array inference and MergeResponseSchemas.
	sample257 := makePlainMap(0, 257)
	sample1 := map[string]any{"single_plain_key": json.Number("2")}

	arrAB, err := InferResponseSchemaChecked([]any{sample257, sample1}, nil)
	if err != nil {
		t.Fatal(err)
	}
	arrBA, err := InferResponseSchemaChecked([]any{sample1, sample257}, nil)
	if err != nil {
		t.Fatal(err)
	}
	bAB, _ := arrAB.MarshalCanonical()
	bBA, _ := arrBA.MarshalCanonical()
	if !bytes.Equal(bAB, bBA) {
		t.Fatalf("[257, 1] vs [1, 257] array inference not permutation-invariant:\n%s\nvs\n%s", string(bAB), string(bBA))
	}
	if len(arrAB.Root.Items.Fields) != 0 || arrAB.Root.Items.Values == nil || arrAB.Root.Items.Values.Optional {
		t.Fatalf("expected pure non-optional Values on collapsed array items: %+v", arrAB.Root.Items)
	}

	s257, _ := InferResponseSchemaChecked(sample257, nil)
	s1, _ := InferResponseSchemaChecked(sample1, nil)
	mAB, _ := MergeResponseSchemas(s257, s1).MarshalCanonical()
	mBA, _ := MergeResponseSchemas(s1, s257).MarshalCanonical()
	if !bytes.Equal(mAB, mBA) {
		t.Fatalf("MergeResponseSchemas(257, 1) != MergeResponseSchemas(1, 257):\n%s\nvs\n%s", string(mAB), string(mBA))
	}
	// Strict comparison against both original samples must pass with 0 errors and 0 warnings!
	reloaded, err := ParseResponseSchemaBytes(mAB)
	if err != nil {
		t.Fatal(err)
	}
	for _, sample := range []any{sample257, sample1} {
		if brk, warn := CompareSchemaDrift("$", reloaded.Root, sample, true); len(brk) != 0 || len(warn) != 0 {
			t.Fatalf("collapsed baseline rejected original sample in strict mode: brk=%v warn=%v", brk, warn)
		}
	}

	// 3. Disjoint merge exceeding 256 (150 + 150 = 300 > 256) collapses identically regardless of order.
	partA := makePlainMap(0, 150)
	partB := makePlainMap(200, 150)
	pA, _ := InferResponseSchemaChecked(partA, nil)
	pB, _ := InferResponseSchemaChecked(partB, nil)
	uAB, _ := MergeResponseSchemas(pA, pB).MarshalCanonical()
	uBA, _ := MergeResponseSchemas(pB, pA).MarshalCanonical()
	arrDisjointAB, _ := InferResponseSchemaChecked([]any{partA, partB}, nil)
	arrDisjointRoot, _ := (&ResponseSchema{Schema: ResponseSchemaVersion, Root: arrDisjointAB.Root.Items}).MarshalCanonical()
	if !bytes.Equal(uAB, uBA) || !bytes.Equal(uAB, arrDisjointRoot) {
		t.Fatalf("disjoint 150+150 collapse mismatch:\nuAB=%s\nuBA=%s\narr=%s", string(uAB), string(uBA), string(arrDisjointRoot))
	}

	// 4. P2-01: Platform envPolicyForDirBounded rejects symlinked envs.json escaping tenant workspace.
	outer := t.TempDir()
	outsidePolicy := filepath.Join(outer, "outside_envs.json")
	_ = os.WriteFile(outsidePolicy, []byte(`{"protectedEnvs":["sit"]}`), 0600)
	ws := filepath.Join(outer, "tenant_ws")
	_ = os.MkdirAll(ws, 0700)
	if err := os.Symlink(outsidePolicy, filepath.Join(ws, "envs.json")); err == nil {
		if _, gErr := envPolicyForDirBounded("sit", ws, ws, false); KindOf(gErr) != ErrGate {
			t.Fatalf("expected ErrGate when tenant envs.json is a symlink escaping workspace, got %v", gErr)
		}
	}
}

func TestSchemaRequestCredentialHarvest(t *testing.T) {
	// P0-1: Short (<12-char) credentials sent ONLY in outgoing HTTP requests (Headers,
	// Cookie, Query, JSON body, Form body, Multipart text field) across RedactOff,
	// RedactMask, and RedactStrict must never enter baselines, warnings, or strict diagnostics.
	const (
		hdrShort   = "violet"
		cookShort  = "amber"
		queryShort = "ochre"
		jsonShort  = "sienna"
		formShort  = "coral"
		mpShort    = "slate"
	)
	respBody := fmt.Sprintf(`{"accounts":{%q:{"ok":true},%q:{"ok":true},%q:{"ok":true},%q:{"ok":true},%q:{"ok":true},%q:{"ok":true}}}`,
		hdrShort, cookShort, queryShort, jsonShort, formShort, mpShort)

	fixedBase, err := ParseResponseSchemaBytes([]byte(`{"schema":"fox.response-schema/v1","root":{"type":"object","fields":{"accounts":{"type":"object","fields":{"static_known":{"type":"object","optional":true,"fields":{"ok":{"type":"boolean"}}}}}}}}`))
	if err != nil {
		t.Fatal(err)
	}
	client := memJSONClient(func(req *http.Request) (int, string) { return 200, respBody })

	for _, mode := range []RedactMode{RedactOff, RedactMask, RedactStrict} {
		dir := t.TempDir()
		fixedPath := filepath.Join(dir, "fixed.schema.json")
		rawFixed, _ := fixedBase.MarshalCanonical()
		_ = os.WriteFile(fixedPath, rawFixed, 0600)

		buildSteps := func(validateTarget string, strict bool) []IStep {
			last := NewStep("mp_and_check").POST("/check").
				WithHeader("Authorization", "Bearer "+hdrShort).
				WithCookie("sid", cookShort).
				WithParams(map[string]any{"api_key": queryShort}).
				WithForm(map[string]any{"password": mpShort}).
				WithUploadBytes("file", "a.txt", "text/plain", []byte("hi")).
				Validate()
			if strict {
				last.AssertSchemaDriftStrict("$", validateTarget)
			} else {
				last.AssertSchemaDrift("$", validateTarget)
			}
			return []IStep{
				NewStep("json_login").POST("/login_json").WithJSON(map[string]any{"auth": map[string]any{"password": jsonShort}}),
				NewStep("form_login").POST("/login_form").WithForm(map[string]any{"secret": formShort}),
				last,
			}
		}

		// 1. Read-only warning mode & strict failure mode (runs on Go 1.24+): zero raw credentials in diagnostics!
		for _, strict := range []bool{false, true} {
			tcCheck := &TestCase{
				Config:    NewConfig("req_cred_check").SetBaseURL("https://reqcred.test"),
				TestSteps: buildSteps("fixed.schema.json", strict),
			}
			var outBuf bytes.Buffer
			rCheck := NewRunner(nil).AllowWithoutEnv().WithWorkDir(dir).WithRedact(mode, false).WithOutput(&outBuf).WithHTTPClient(client).WithReportFormats(ReportFormatNone)
			cErr := rCheck.Run(tcCheck)
			st := rCheck.LastReport().Cases[0].Steps[2]
			var schemaConsoleLines []string
			for _, ln := range strings.Split(outBuf.String(), "\n") {
				if mode != RedactOff || strings.Contains(ln, "[schema-drift]") || strings.Contains(ln, "[ASSERT") || strings.Contains(ln, "[SCHEMA]") {
					schemaConsoleLines = append(schemaConsoleLines, ln)
				}
			}
			surfaces := []string{strings.Join(schemaConsoleLines, "\n"), strings.Join(st.Warnings, "\n"), st.Assertions[0].Message, fmt.Sprint(st.Assertions[0].Actual)}
			if cErr != nil {
				surfaces = append(surfaces, cErr.Error())
			}
			for _, secret := range []string{hdrShort, cookShort, queryShort, jsonShort, formShort, mpShort} {
				for _, sf := range surfaces {
					if strings.Contains(sf, secret) {
						t.Fatalf("mode=%s strict=%v leaked request credential %q in diagnostic:\n%s", mode, strict, secret, sf)
					}
				}
			}
		}

		// 2. --update-schemas baseline recording (Go 1.25+): all 6 short request credentials fold into "values".
		if rootfile.SupportsAtomicWrite {
			recTarget := "schemas/req_recorded.schema.json"
			tcRec := &TestCase{
				Config:    NewConfig("req_cred_rec").SetBaseURL("https://reqcred.test"),
				TestSteps: buildSteps(recTarget, false),
			}
			rRec := NewRunner(nil).AllowWithoutEnv().WithWorkDir(dir).WithRedact(mode, false).WithOutput(&bytes.Buffer{}).WithHTTPClient(client).WithReportFormats(ReportFormatNone).WithUpdateSchemas(true)
			if err := rRec.Run(tcRec); err != nil {
				t.Fatalf("mode=%s record failed: %v", mode, err)
			}
			rawRec, err := os.ReadFile(filepath.Join(dir, recTarget))
			if err != nil {
				t.Fatal(err)
			}
			for _, secret := range []string{hdrShort, cookShort, queryShort, jsonShort, formShort, mpShort} {
				if bytes.Contains(rawRec, []byte(secret)) {
					t.Fatalf("mode=%s recorded baseline leaked request credential %q:\n%s", mode, secret, string(rawRec))
				}
			}
		}
	}
}

func TestSchemaCrossSampleSecretReclassification(t *testing.T) {
	requireSchemaAtomicWriteSupport(t)
	// P0-3: Sample A carries {"password":"violet","accounts":{"violet":{"enabled":true}}}
	// while Sample B carries only {"accounts":{"violet":{"enabled":false}}}.
	// Merging [A, B] AND [B, A] across parameterized rows, concurrent cases, and
	// multi-Runner overlaps must monotonically fold "violet" into "values" and NEVER leave fields.violet!
	const secretKey = "violet"
	sampleA := fmt.Sprintf(`{"password":%q,"accounts":{%q:{"enabled":true}}}`, secretKey, secretKey)
	sampleB := fmt.Sprintf(`{"accounts":{%q:{"enabled":false}}}`, secretKey)

	client := memJSONClient(func(req *http.Request) (int, string) {
		if req.URL.Query().Get("s") == "A" {
			return 200, sampleA
		}
		return 200, sampleB
	})

	// 1. Parameterized rows in BOTH orders [A, B] and [B, A].
	for _, order := range [][]string{{"A", "B"}, {"B", "A"}} {
		dir := t.TempDir()
		baseFile := "schemas/reclass_param.schema.json"
		rows := []map[string]any{{"s": order[0]}, {"s": order[1]}}
		tc := &TestCase{
			Config: NewConfig("reclass").SetBaseURL("https://reclass.test").WithParameters(rows),
			TestSteps: []IStep{
				NewStep("get").GET("/acc").WithParams(map[string]any{"s": "$s"}).
					Validate().AssertSchemaDrift("$", baseFile),
			},
		}
		r := NewRunner(nil).AllowWithoutEnv().WithWorkDir(dir).WithRedact(RedactOff, false).WithOutput(&bytes.Buffer{}).WithHTTPClient(client).WithReportFormats(ReportFormatNone).WithUpdateSchemas(true)
		if err := r.Run(tc); err != nil {
			t.Fatalf("order=%v failed: %v", order, err)
		}
		raw, _ := os.ReadFile(filepath.Join(dir, baseFile))
		if bytes.Contains(raw, []byte(secretKey)) {
			t.Fatalf("order=%v merged baseline retained secret key %q:\n%s", order, secretKey, string(raw))
		}
	}

	// 2. Concurrent multi-case suite in BOTH completion orders (B finishes first, then A).
	dirConc := t.TempDir()
	baseConc := "schemas/reclass_conc.schema.json"
	bDone := make(chan struct{})
	concClient := memJSONClient(func(req *http.Request) (int, string) {
		if req.URL.Query().Get("s") == "A" {
			<-bDone
			return 200, sampleA
		}
		return 200, sampleB
	})
	entries := []CaseEntry{
		{ID: "caseB", WorkDir: dirConc, Factory: func() ITestCase {
			return &TestCase{
				Config:    NewConfig("caseB").SetBaseURL("https://reclass.test"),
				TestSteps: []IStep{NewStep("b").GET("/acc").WithParams(map[string]any{"s": "B"}).Validate().AssertSchemaDrift("$", baseConc)},
			}
		}},
		{ID: "caseA", WorkDir: dirConc, Factory: func() ITestCase {
			return &TestCase{
				Config:    NewConfig("caseA").SetBaseURL("https://reclass.test"),
				TestSteps: []IStep{NewStep("a").GET("/acc").WithParams(map[string]any{"s": "A"}).Validate().AssertSchemaDrift("$", baseConc)},
			}
		}},
	}
	rConc := NewRunner(nil).AllowWithoutEnv().WithWorkDir(dirConc).WithRedact(RedactOff, false).WithOutput(&bytes.Buffer{}).WithHTTPClient(concClient).WithReportFormats(ReportFormatNone).WithConcurrency(2).WithUpdateSchemas(true)
	rConc.onWorkerDone = func(id string) {
		if id == "caseB" {
			close(bDone)
		}
	}
	if err := rConc.RunSuite(entries); err != nil {
		t.Fatalf("concurrent reclassification failed: %v", err)
	}
	rawConc, _ := os.ReadFile(filepath.Join(dirConc, baseConc))
	if bytes.Contains(rawConc, []byte(secretKey)) {
		t.Fatalf("concurrent merged baseline retained secret key %q after B->A merge:\n%s", secretKey, string(rawConc))
	}
}

type spyBaselineDuringSink struct {
	outPath      string
	baselinePath string
	observed     *[]byte
}

func (s *spyBaselineDuringSink) sinkPath() string                  { return s.outPath }
func (s *spyBaselineDuringSink) sinkTrigger() SinkTrigger          { return SinkOnPass }
func (s *spyBaselineDuringSink) sinkAppend() bool                  { return false }
func (s *spyBaselineDuringSink) sinkFormatHeader() ([]byte, error) { return nil, nil }
func (s *spyBaselineDuringSink) sinkConfigSignature() string       { return "spy:" + s.outPath }
func (s *spyBaselineDuringSink) sinkValidate(string) error         { return nil }
func (s *spyBaselineDuringSink) sinkFormatRow(*varScope, bool) ([]byte, error) {
	b, _ := os.ReadFile(s.baselinePath)
	*s.observed = append([]byte(nil), b...)
	return []byte("ok\n"), nil
}

func TestSchemaNotVisibleBeforeSinkSuccess(t *testing.T) {
	requireSchemaAtomicWriteSupport(t)
	// P1-4: While FileSink is executing, the target baseline file on disk must
	// still hold its untouched original content (atomic Rename happens ONLY after all Sinks succeed).
	dir := t.TempDir()
	baseRel := filepath.Join("schemas", "delayed_pub.schema.json")
	baseAbs := filepath.Join(dir, baseRel)
	if err := os.MkdirAll(filepath.Dir(baseAbs), 0700); err != nil {
		t.Fatal(err)
	}
	origBytes := []byte("{\n  \"schema\": \"fox.response-schema/v1\",\n  \"root\": {\n    \"type\": \"object\",\n    \"fields\": {\n      \"beforeSink\": {\n        \"type\": \"number\"\n      }\n    }\n  }\n}\n")
	if err := os.WriteFile(baseAbs, origBytes, 0600); err != nil {
		t.Fatal(err)
	}

	var seenDuringSink []byte
	spy := &spyBaselineDuringSink{
		outPath:      "out/spy.txt",
		baselinePath: baseAbs,
		observed:     &seenDuringSink,
	}
	client := memJSONClient(func(req *http.Request) (int, string) { return 200, `{"afterSink":true}` })
	tc := &TestCase{
		Config: NewConfig("not_vis").SetBaseURL("https://vis.test"),
		TestSteps: []IStep{
			NewStep("s").GET("/x").
				SinkTo(spy).
				Validate().AssertSchemaDrift("$", baseRel),
		},
	}
	r := NewRunner(nil).AllowWithoutEnv().WithWorkDir(dir).WithOutput(&bytes.Buffer{}).WithHTTPClient(client).WithReportFormats(ReportFormatNone).WithUpdateSchemas(true)
	if err := r.Run(tc); err != nil {
		t.Fatalf("run failed: %v", err)
	}
	if !bytes.Equal(seenDuringSink, origBytes) {
		t.Fatalf("baseline was prematurely published before FileSink finished!\nduring sink:\n%s\nwant orig:\n%s", string(seenDuringSink), string(origBytes))
	}
	finalBytes, err := os.ReadFile(baseAbs)
	if err != nil || !bytes.Contains(finalBytes, []byte("afterSink")) {
		t.Fatalf("baseline was not published after FileSink succeeded: %s", string(finalBytes))
	}
}

func TestSchemaSinkPathCollision(t *testing.T) {
	requireSchemaAtomicWriteSupport(t)
	// P1-5: Pointing both a FileSink and an --update-schemas baseline at the same
	// physical file (even via relative aliases) must fail closed without corrupting the baseline.
	dir := t.TempDir()
	sharedRel := filepath.Join("schemas", "collide.schema.json")
	sharedAbs := filepath.Join(dir, sharedRel)
	if err := os.MkdirAll(filepath.Dir(sharedAbs), 0700); err != nil {
		t.Fatal(err)
	}
	origSchema := []byte("{\n  \"schema\": \"fox.response-schema/v1\",\n  \"root\": {\n    \"type\": \"object\",\n    \"fields\": {\n      \"safe\": {\n        \"type\": \"boolean\"\n      }\n    }\n  }\n}\n")
	if err := os.WriteFile(sharedAbs, origSchema, 0600); err != nil {
		t.Fatal(err)
	}

	client := memJSONClient(func(req *http.Request) (int, string) { return 200, `{"safe":true,"extra":1}` })
	tc := &TestCase{
		Config: NewConfig("sink_collide").SetBaseURL("https://col.test"),
		TestSteps: []IStep{
			NewStep("s").GET("/x").
				SinkTo(NewLineFileSink("schemas/../schemas/collide.schema.json").Format("RAW_SINK_CLOBBER")).
				Validate().AssertSchemaDrift("$", sharedRel),
		},
	}
	r := NewRunner(nil).AllowWithoutEnv().WithWorkDir(dir).WithOutput(&bytes.Buffer{}).WithHTTPClient(client).WithReportFormats(ReportFormatNone).WithUpdateSchemas(true)
	err := r.Run(tc)
	if err == nil || !strings.Contains(err.Error(), "conflicts between") {
		t.Fatalf("expected output path conflict error between schema_baseline and file_sink, got %v", err)
	}
	after, _ := os.ReadFile(sharedAbs)
	if !bytes.Equal(origSchema, after) || bytes.Contains(after, []byte("RAW_SINK_CLOBBER")) {
		t.Fatalf("colliding FileSink corrupted existing schema baseline:\n%s", string(after))
	}
}

func TestSchemaThreeRunnerOverlapPermutation(t *testing.T) {
	requireSchemaAtomicWriteSupport(t)
	// P1-6: Three Runners A, B, C updating the same baseline where A's session spans
	// T1..T6 while B runs T2..T3 and C runs T4..T5 (C starts after B closes).
	// Regardless of whether A commits AFTER C ([B, C, A]) or BEFORE C ([B, A, C]),
	// the final baseline MUST deterministically contain all three fields {fromA, fromB, fromC}!
	for _, aBeforeC := range []bool{false, true} {
		dir := t.TempDir()
		baseFile := "schemas/three_runners.schema.json"

		aEntered := make(chan struct{})
		releaseA := make(chan struct{})
		aDone := make(chan error, 1)

		mkCase := func(name string) *TestCase {
			return &TestCase{
				Config:    NewConfig(name).SetBaseURL("https://three.test"),
				TestSteps: []IStep{NewStep("s").GET("/x").Validate().AssertSchemaDrift("$", baseFile)},
			}
		}

		clientA := memJSONClient(func(req *http.Request) (int, string) {
			close(aEntered)
			<-releaseA
			return 200, `{"id":1,"fromA":"a"}`
		})
		go func() {
			rA := NewRunner(nil).AllowWithoutEnv().WithWorkDir(dir).WithOutput(&bytes.Buffer{}).WithHTTPClient(clientA).WithReportFormats(ReportFormatNone).WithUpdateSchemas(true)
			aDone <- rA.Run(mkCase("A"))
		}()
		select {
		case <-aEntered:
		case err := <-aDone:
			t.Fatalf("aBeforeC=%v: Runner A exited early: %v", aBeforeC, err)
		case <-time.After(5 * time.Second):
			t.Fatal("timeout waiting for Runner A")
		}

		// T2..T3: Runner B starts, commits fromB, and completely closes its session.
		clientB := memJSONClient(func(req *http.Request) (int, string) { return 200, `{"id":2,"fromB":"b"}` })
		if err := NewRunner(nil).AllowWithoutEnv().WithWorkDir(dir).WithOutput(&bytes.Buffer{}).WithHTTPClient(clientB).WithReportFormats(ReportFormatNone).WithUpdateSchemas(true).Run(mkCase("B")); err != nil {
			close(releaseA)
			t.Fatalf("Runner B failed: %v", err)
		}

		if aBeforeC {
			// Let A commit while C starts right before A closes!
			cEntered := make(chan struct{})
			releaseC := make(chan struct{})
			cDone := make(chan error, 1)
			clientC := memJSONClient(func(req *http.Request) (int, string) {
				close(cEntered)
				<-releaseC
				return 200, `{"id":3,"fromC":"c"}`
			})
			go func() {
				rC := NewRunner(nil).AllowWithoutEnv().WithWorkDir(dir).WithOutput(&bytes.Buffer{}).WithHTTPClient(clientC).WithReportFormats(ReportFormatNone).WithUpdateSchemas(true)
				cDone <- rC.Run(mkCase("C"))
			}()
			<-cEntered
			close(releaseA)
			if err := <-aDone; err != nil {
				close(releaseC)
				t.Fatalf("Runner A failed: %v", err)
			}
			close(releaseC)
			if err := <-cDone; err != nil {
				t.Fatalf("Runner C failed: %v", err)
			}
		} else {
			// T4..T5: Runner C starts AFTER B closed, commits fromC, and closes BEFORE A commits at T6!
			clientC := memJSONClient(func(req *http.Request) (int, string) { return 200, `{"id":3,"fromC":"c"}` })
			if err := NewRunner(nil).AllowWithoutEnv().WithWorkDir(dir).WithOutput(&bytes.Buffer{}).WithHTTPClient(clientC).WithReportFormats(ReportFormatNone).WithUpdateSchemas(true).Run(mkCase("C")); err != nil {
				close(releaseA)
				t.Fatalf("Runner C failed: %v", err)
			}
			close(releaseA)
			if err := <-aDone; err != nil {
				t.Fatalf("Runner A failed: %v", err)
			}
		}

		raw, err := os.ReadFile(filepath.Join(dir, baseFile))
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := ParseResponseSchemaBytes(raw)
		if err != nil {
			t.Fatal(err)
		}
		for _, wantField := range []string{"fromA", "fromB", "fromC"} {
			if parsed.Root.Fields[wantField] == nil {
				t.Fatalf("aBeforeC=%v: lost field %q in 3-runner overlapping session merge:\n%s", aBeforeC, wantField, string(raw))
			}
		}
	}
}

func TestRootfileExternalMutationBeforeRollback(t *testing.T) {
	requireSchemaAtomicWriteSupport(t)
	// P1-9: Commit must reject both concurrent deletion and same-inode in-place content
	// modification; Rollback must refuse to overwrite or delete a file modified externally after Commit.
	dir := t.TempDir()
	rel := "ext_mut.schema.json"
	full := filepath.Join(dir, rel)
	v1 := []byte("{\n  \"schema\": \"fox.response-schema/v1\",\n  \"root\": {\"type\": \"object\"}\n}\n")
	v2 := []byte("{\n  \"schema\": \"fox.response-schema/v1\",\n  \"root\": {\"type\": \"string\"}\n}\n")
	vExt := []byte("{\n  \"schema\": \"fox.response-schema/v1\",\n  \"root\": {\"type\": \"boolean\"}\n}\n")

	if err := rootfile.WriteAtomic(dir, rel, v1, 0600, maxSchemaBaselineBytes, verifyExistingBaselineFile); err != nil {
		t.Fatal(err)
	}

	// 1. Same-inode in-place modification between PrepareAtomic and Commit must fail Commit!
	pwInPlace, err := rootfile.PrepareAtomic(dir, rel, v2, 0600, maxSchemaBaselineBytes, verifyExistingBaselineFile)
	if err != nil {
		t.Fatal(err)
	}
	fSameInode, err := os.OpenFile(full, os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fSameInode.Write(vExt)
	_ = fSameInode.Close()
	if err := pwInPlace.Commit(); err == nil {
		pwInPlace.Finish()
		t.Fatal("expected Commit to reject same-inode in-place external modification")
	}
	pwInPlace.Finish()
	if got, _ := os.ReadFile(full); !bytes.Equal(got, vExt) {
		t.Fatalf("Commit clobbered externally modified in-place content: %s", string(got))
	}

	// 2. Concurrent deletion of existing target between PrepareAtomic and Commit must fail Commit!
	pwDel, err := rootfile.PrepareAtomic(dir, rel, v2, 0600, maxSchemaBaselineBytes, verifyExistingBaselineFile)
	if err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(full)
	if err := pwDel.Commit(); err == nil {
		pwDel.Finish()
		t.Fatal("expected Commit to reject concurrent deletion of existing target")
	}
	pwDel.Finish()

	// 3. External modification AFTER Commit must cause Rollback to refuse clobbering the external update!
	pwRB, err := rootfile.PrepareAtomic(dir, rel, v2, 0600, maxSchemaBaselineBytes, verifyExistingBaselineFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := pwRB.Commit(); err != nil {
		t.Fatalf("Commit v2: %v", err)
	}
	// External writer modifies file after Commit, before Rollback.
	if err := os.WriteFile(full, vExt, 0600); err != nil {
		t.Fatal(err)
	}
	if rbErr := pwRB.Rollback(); rbErr == nil {
		t.Fatal("expected Rollback to report lost ownership when file was modified externally after Commit")
	}
	if got, _ := os.ReadFile(full); !bytes.Equal(got, vExt) {
		t.Fatalf("Rollback overwrote newer external file content: %s", string(got))
	}
}

func TestSchemaGo124ReadOnlyCompatibility(t *testing.T) {
	// P1-10: Runs on ALL Go versions (1.24, 1.25, 1.26+).
	// Read-only drift validation, inline baselines, and ReadRegularBounded always work;
	// on Go 1.24 (!rootfile.SupportsAtomicWrite), --update-schemas and WriteAtomic fail closed
	// with ErrConfig / ErrAtomicWriteUnsupported without truncating existing files.
	dir := t.TempDir()
	baseRel := "readonly.schema.json"
	baseAbs := filepath.Join(dir, baseRel)
	const origSchema = `{"schema":"fox.response-schema/v1","root":{"type":"object","fields":{"id":{"type":"number"}}}}`
	if err := os.WriteFile(baseAbs, []byte(origSchema), 0600); err != nil {
		t.Fatal(err)
	}

	rawRead, err := rootfile.ReadRegularBounded(dir, baseRel, maxSchemaBaselineBytes)
	if err != nil || string(rawRead) != origSchema {
		t.Fatalf("ReadRegularBounded failed: err=%v got=%q", err, string(rawRead))
	}

	client := memJSONClient(func(req *http.Request) (int, string) { return 200, `{"id":42,"added":"warn"}` })
	tcRead := &TestCase{
		Config: NewConfig("ro_ok").SetBaseURL("https://ro.test"),
		TestSteps: []IStep{
			NewStep("s").GET("/x").Validate().
				AssertSchemaDrift("$", baseRel).
				AssertSchemaDriftInline("$", &ResponseSchema{Root: &SchemaNode{Types: []string{"object"}, Fields: map[string]*SchemaNode{"id": {Types: []string{"number"}}}}}, false),
		},
	}
	rRead := NewRunner(nil).AllowWithoutEnv().WithWorkDir(dir).WithOutput(&bytes.Buffer{}).WithHTTPClient(client).WithReportFormats(ReportFormatNone)
	if err := rRead.Run(tcRead); err != nil {
		t.Fatalf("read-only schema_drift validation failed: %v", err)
	}

	if !rootfile.SupportsAtomicWrite {
		rUpd := NewRunner(nil).AllowWithoutEnv().WithWorkDir(dir).WithOutput(&bytes.Buffer{}).WithHTTPClient(client).WithReportFormats(ReportFormatNone).WithUpdateSchemas(true)
		uErr := rUpd.Run(tcRead)
		if KindOf(uErr) != ErrConfig {
			t.Fatalf("expected ErrConfig on Go 1.24 --update-schemas, got %v (kind=%v)", uErr, KindOf(uErr))
		}
		if wErr := rootfile.WriteAtomic(dir, baseRel, []byte("{}"), 0600, maxSchemaBaselineBytes, nil); wErr == nil {
			t.Fatal("expected WriteAtomic to fail closed on Go 1.24")
		}
		after, _ := os.ReadFile(baseAbs)
		if string(after) != origSchema {
			t.Fatalf("existing baseline was modified on Go 1.24: %s", string(after))
		}
	}
}

func TestSchemaBaselinePathParity(t *testing.T) {
	// P2-11 & P2-13: Bidirectional parity between docs/fox-case.schema.json and
	// spec_loader.go on edge-case baseline file paths ($id.json, dir/.json, a.JsOn),
	// plus multi-module concurrency fallback when one module has no concurrency config.
	caseSchema, schemaName, err := contracttest.LoadSingleSchema(filepath.Join("..", "docs", "fox-case.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	cases := []struct {
		path  string
		valid bool
	}{
		{"$id.json", false},
		{"schemas/$env/a.json", false},
		{"dir/.json", false},
		{"dir/.yaml", false},
		{"dir\\.json", false},
		{".json", false},
		{"a.txt", false},
		{"dir/a .json", false},
		{"dir/ .yaml", false},
		{"a.JsOn", true},
		{"schemas/{env}/user.schema.YaMl", true},
		{"a.json", true},
	}
	for _, tc := range cases {
		for _, form := range []string{
			fmt.Sprintf(`schema_drift: ["$", %q]`, tc.path),
			fmt.Sprintf(`schema_drift: {file: %q}`, tc.path),
		} {
			full := "config: {name: parity, base_url: 'https://parity.test'}\nteststeps:\n- name: s\n  request: {method: GET, url: /x}\n  validate:\n  - " + form + "\n"
			var doc any
			if err := yaml.Unmarshal([]byte(full), &doc); err != nil {
				t.Fatalf("yaml fixture %s: %v", form, err)
			}
			rawJSON, _ := json.Marshal(doc)
			sErr := caseSchema.ValidateBytes(schemaName, rawJSON)
			p := filepath.Join(dir, "parity.yaml")
			_ = os.WriteFile(p, []byte(full), 0600)
			_, lErr := LoadTestCaseFile(p)
			if tc.valid && (sErr != nil || lErr != nil) {
				t.Fatalf("path %q (%s) should pass both, got schemaErr=%v loaderErr=%v", tc.path, form, sErr, lErr)
			}
			if !tc.valid && (sErr == nil || lErr == nil) {
				t.Fatalf("path %q (%s) should be rejected by BOTH, got schemaErr=%v loaderErr=%v", tc.path, form, sErr, lErr)
			}
		}
	}

	// Multi-module concurrency fallback: modA configures concurrency=8 while modLegacy has no concurrency config -> batch safely uses min(8, 1) = 1.
	root := t.TempDir()
	modA := filepath.Join(root, "modA")
	modLegacy := filepath.Join(root, "modLegacy")
	_ = os.MkdirAll(modA, 0700)
	_ = os.MkdirAll(modLegacy, 0700)
	_ = os.WriteFile(filepath.Join(modA, "envs.json"), []byte(`{"concurrency":{"sit":8}}`), 0600)
	gotConc, cErr := NewRunner(nil).WithWorkDir(root).effectiveConcurrencyForEntries("sit", []CaseEntry{
		{ID: "a", WorkDir: modA},
		{ID: "legacy", WorkDir: modLegacy},
	})
	if cErr != nil || gotConc != 1 {
		t.Fatalf("expected unconfigured module in multi-module batch to cap concurrency at 1, got %d err=%v", gotConc, cErr)
	}
}

func TestSchemaPriorResponseShortTokenAndAuthCaseInsensitivity(t *testing.T) {
	// Round 4 P0-01: Uppercase/mixed-case auth schemes ("BEARER", "BASIC", "Token") AND
	// short tokens returned in an earlier step's response (where that earlier step had NO
	// schema_drift assertion) must protect subsequent steps' baselines and diagnostics.
	const (
		upperBearer = "plum"
		tokenScheme = "teal"
		priorRespTk = "olive"
	)
	client := memJSONClient(func(req *http.Request) (int, string) {
		if req.URL.Path == "/login" {
			return 200, fmt.Sprintf(`{"data":{"token":%q}}`, priorRespTk)
		}
		return 200, fmt.Sprintf(`{"accounts":{%q:{"ok":true},%q:{"ok":true},%q:{"ok":true}}}`, upperBearer, tokenScheme, priorRespTk)
	})

	fixedBase, err := ParseResponseSchemaBytes([]byte(`{"schema":"fox.response-schema/v1","root":{"type":"object","fields":{"accounts":{"type":"object","fields":{"known":{"type":"object","optional":true,"fields":{"ok":{"type":"boolean"}}}}}}}}`))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	fixedBytes, _ := fixedBase.MarshalCanonical()
	_ = os.WriteFile(filepath.Join(dir, "fixed.schema.json"), fixedBytes, 0600)

	tcCheck := &TestCase{
		Config: NewConfig("prior_tok").SetBaseURL("https://priortok.test"),
		TestSteps: []IStep{
			NewStep("login").POST("/login"),
			NewStep("acc").GET("/accounts").
				WithHeader("Authorization", "BEARER "+upperBearer).
				WithHeader("X-Api-Token", "Token "+tokenScheme).
				Validate().AssertSchemaDriftStrict("$", "fixed.schema.json"),
		},
	}
	rCheck := NewRunner(nil).AllowWithoutEnv().WithWorkDir(dir).WithRedact(RedactOff, false).WithOutput(&bytes.Buffer{}).WithHTTPClient(client).WithReportFormats(ReportFormatNone)
	cErr := rCheck.Run(tcCheck)
	if cErr == nil {
		t.Fatal("expected strict failure against baseline without values")
	}
	st := rCheck.LastReport().Cases[0].Steps[1]
	for _, sec := range []string{upperBearer, tokenScheme, priorRespTk} {
		for _, sf := range []string{cErr.Error(), st.Assertions[0].Message, fmt.Sprint(st.Assertions[0].Actual)} {
			if strings.Contains(sf, sec) {
				t.Fatalf("leaked short credential %q in diagnostic: %s", sec, sf)
			}
		}
	}

	if rootfile.SupportsAtomicWrite {
		recPath := "schemas/prior_rec.schema.json"
		tcRec := &TestCase{
			Config: NewConfig("prior_tok_rec").SetBaseURL("https://priortok.test"),
			TestSteps: []IStep{
				NewStep("login").POST("/login"),
				NewStep("acc").GET("/accounts").
					WithHeader("Authorization", "BEARER "+upperBearer).
					WithHeader("X-Api-Token", "Token "+tokenScheme).
					Validate().AssertSchemaDrift("$", recPath),
			},
		}
		rRec := NewRunner(nil).AllowWithoutEnv().WithWorkDir(dir).WithRedact(RedactOff, false).WithOutput(&bytes.Buffer{}).WithHTTPClient(client).WithReportFormats(ReportFormatNone).WithUpdateSchemas(true)
		if err := rRec.Run(tcRec); err != nil {
			t.Fatalf("record failed: %v", err)
		}
		rawRec, _ := os.ReadFile(filepath.Join(dir, recPath))
		for _, sec := range []string{upperBearer, tokenScheme, priorRespTk} {
			if bytes.Contains(rawRec, []byte(sec)) {
				t.Fatalf("recorded baseline leaked %q:\n%s", sec, string(rawRec))
			}
		}
	}
}

func TestSchemaScanBudgetExceededFailsClosedInStrictAndUpdateModes(t *testing.T) {
	// Round 4 P0-02 & P1-01:
	// 1. Exceeding the sensitive-value scan budget in a prior or current request body MUST
	//    propagate through scope.schemaSecretBudgetExceeded and fail closed on --update-schemas.
	// 2. In read-only strict mode on a mixed object (fields + values), scan budget exhaustion
	//    MUST fail the assertion rather than routing unknown static fields to values!
	var deepReq any = map[string]any{"password": "hidden_deep_secret"}
	for d := 0; d < 72; d++ { // > maxSchemaDepth+4 (68) triggers budgetExceeded on request scan
		deepReq = map[string]any{"n": deepReq}
	}

	mixedBase, err := ParseResponseSchemaBytes([]byte(`{
		"schema": "fox.response-schema/v1",
		"root": {
			"type": "object",
			"fields": {"id": {"type": "number"}},
			"values": {"type": "string"}
		}
	}`))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	mb, _ := mixedBase.MarshalCanonical()
	_ = os.WriteFile(filepath.Join(dir, "mixed.schema.json"), mb, 0600)

	client := memJSONClient(func(req *http.Request) (int, string) {
		return 200, `{"id":1,"newUnexpectedStatic":"matches_values_string_type"}`
	})
	tcStrict := &TestCase{
		Config: NewConfig("budget_strict").SetBaseURL("https://budget.test"),
		TestSteps: []IStep{
			NewStep("deep_req").POST("/deep").WithJSON(deepReq),
			NewStep("check").GET("/check").Validate().AssertSchemaDriftStrict("$", "mixed.schema.json"),
		},
	}
	rStrict := NewRunner(nil).AllowWithoutEnv().WithWorkDir(dir).WithRedact(RedactOff, false).WithOutput(&bytes.Buffer{}).WithHTTPClient(client).WithReportFormats(ReportFormatNone)
	sErr := rStrict.Run(tcStrict)
	if KindOf(sErr) != ErrAssertion || !strings.Contains(sErr.Error(), "scan budget") {
		t.Fatalf("strict mode must fail closed when request scan budget is exceeded, got %v", sErr)
	}

	if rootfile.SupportsAtomicWrite {
		tcUpd := &TestCase{
			Config: NewConfig("budget_upd").SetBaseURL("https://budget.test"),
			TestSteps: []IStep{
				NewStep("deep_req").POST("/deep").WithJSON(deepReq),
				NewStep("rec").GET("/check").Validate().AssertSchemaDrift("$", "schemas/should_not_exist.schema.json"),
			},
		}
		rUpd := NewRunner(nil).AllowWithoutEnv().WithWorkDir(dir).WithRedact(RedactOff, false).WithOutput(&bytes.Buffer{}).WithHTTPClient(client).WithReportFormats(ReportFormatNone).WithUpdateSchemas(true)
		if err := rUpd.Run(tcUpd); err == nil {
			t.Fatal("expected --update-schemas to fail closed when request scan budget is exceeded")
		}
		if _, statErr := os.Stat(filepath.Join(dir, "schemas", "should_not_exist.schema.json")); !os.IsNotExist(statErr) {
			t.Fatal("baseline file was created despite exceeded request sensitive scan budget")
		}
	}
}

func TestSchema256BoundaryAndSecretReclassificationAllPermutations(t *testing.T) {
	requireSchemaAtomicWriteSupport(t)
	// Round 4 P1-02:
	// Sample A: 256 plain fields (f_aaa..f_jvr + "violet")
	// Sample B: 1 new plain field ("extra_plain_field") -> A+B has 257 candidate fields before reclassification!
	// Sample C: {"password": "violet", "dict": {"violet": 9}} -> reveals "violet" is a secret, leaving exactly 256 static fields!
	// All 6 permutations (ABC, ACB, BAC, BCA, CAB, CBA) MUST produce byte-for-byte identical canonical JSON!
	const secretName = "violet"
	dictA := make(map[string]any, 256)
	for i := 0; i < 255; i++ {
		k := fmt.Sprintf("f_%c%c%c", 'a'+(i/676)%26, 'a'+(i/26)%26, 'a'+i%26)
		dictA[k] = 1
	}
	dictA[secretName] = 1
	rawA, _ := json.Marshal(map[string]any{"dict": dictA})
	rawB, _ := json.Marshal(map[string]any{"dict": map[string]any{"extra_plain_field": 2}})
	rawC, _ := json.Marshal(map[string]any{"password": secretName, "dict": map[string]any{secretName: 3}})

	client := memJSONClient(func(req *http.Request) (int, string) {
		switch req.URL.Query().Get("s") {
		case "A":
			return 200, string(rawA)
		case "B":
			return 200, string(rawB)
		default:
			return 200, string(rawC)
		}
	})

	perms := [][]string{
		{"A", "B", "C"},
		{"A", "C", "B"},
		{"B", "A", "C"},
		{"B", "C", "A"},
		{"C", "A", "B"},
		{"C", "B", "A"},
	}
	var canonicalRef []byte
	for _, perm := range perms {
		dir := t.TempDir()
		baseFile := "schemas/perm256.schema.json"
		rows := []map[string]any{{"s": perm[0]}, {"s": perm[1]}, {"s": perm[2]}}
		tc := &TestCase{
			Config: NewConfig("perm256").SetBaseURL("https://perm256.test").WithParameters(rows),
			TestSteps: []IStep{
				NewStep("s").GET("/x").WithParams(map[string]any{"s": "$s"}).
					Validate().AssertSchemaDrift("$", baseFile),
			},
		}
		r := NewRunner(nil).AllowWithoutEnv().WithWorkDir(dir).WithRedact(RedactOff, false).WithOutput(&bytes.Buffer{}).WithHTTPClient(client).WithReportFormats(ReportFormatNone).WithUpdateSchemas(true)
		if err := r.Run(tc); err != nil {
			t.Fatalf("perm %v record failed: %v", perm, err)
		}
		got, err := os.ReadFile(filepath.Join(dir, baseFile))
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(got, []byte(`"`+secretName+`"`)) {
			t.Fatalf("perm %v leaked secret %q into baseline", perm, secretName)
		}
		parsed, err := ParseResponseSchemaBytes(got)
		if err != nil {
			t.Fatal(err)
		}
		dictNode := parsed.Root.Fields["dict"]
		if dictNode == nil || len(dictNode.Fields) != 256 || dictNode.Values == nil {
			t.Fatalf("perm %v expected 256 static fields + Values after reclassifying %q, got fields=%d values=%+v", perm, secretName, len(dictNode.Fields), dictNode.Values)
		}
		if canonicalRef == nil {
			canonicalRef = got
		} else if !bytes.Equal(canonicalRef, got) {
			t.Fatalf("perm %v produced different canonical baseline from %v!", perm, perms[0])
		}
	}
}

func TestRootfileTempFileTamperBeforeCommit(t *testing.T) {
	requireSchemaAtomicWriteSupport(t)
	// Round 4 P1-03: In-place modification of the staged temporary file (keeping the
	// exact same inode and byte length!) between PrepareAtomic and Commit must be
	// caught by SHA-256 content verification and leave the existing target untouched.
	dir := t.TempDir()
	rel := "tamper.schema.json"
	orig := []byte("{\n  \"schema\": \"fox.response-schema/v1\",\n  \"root\": {\"type\": \"object\"}\n}\n")
	next := []byte("{\n  \"schema\": \"fox.response-schema/v1\",\n  \"root\": {\"type\": \"string\"}\n}\n")
	if err := rootfile.WriteAtomic(dir, rel, orig, 0600, maxSchemaBaselineBytes, verifyExistingBaselineFile); err != nil {
		t.Fatal(err)
	}
	pw, err := rootfile.PrepareAtomic(dir, rel, next, 0600, maxSchemaBaselineBytes, verifyExistingBaselineFile)
	if err != nil {
		t.Fatal(err)
	}
	// Find the hidden .tamper.schema.json.tmp.* file and overwrite in place with same byte length.
	entries, _ := os.ReadDir(dir)
	var tampered bool
	for _, ent := range entries {
		if strings.Contains(ent.Name(), ".tmp.") {
			f, oErr := os.OpenFile(filepath.Join(dir, ent.Name()), os.O_WRONLY, 0600)
			if oErr != nil {
				t.Fatal(oErr)
			}
			sameLenCorrupt := bytes.Replace(next, []byte(`"string"`), []byte(`"number"`), 1)
			if len(sameLenCorrupt) != len(next) {
				t.Fatal("test fixture length mismatch")
			}
			_, _ = f.WriteAt(sameLenCorrupt, 0)
			_ = f.Close()
			tampered = true
		}
	}
	if !tampered {
		pw.Finish()
		t.Fatal("did not locate staged temporary file")
	}
	if err := pw.Commit(); err == nil {
		pw.Finish()
		t.Fatal("expected Commit to detect same-inode, same-length temp file tampering")
	}
	pw.Finish()
	got, _ := os.ReadFile(filepath.Join(dir, rel))
	if !bytes.Equal(orig, got) {
		t.Fatalf("tampered temp file altered existing baseline: %s", string(got))
	}
}

func TestSchemaDeepCloneAllocationBound(t *testing.T) {
	// Round 5 P0-01: Nested static objects at depths 20, 32, and 64 must clone,
	// merge, and serialize in strict O(depth) allocations without exponential blowup.
	makeNested := func(depth int, leaf any) any {
		cur := map[string]any{"leaf": leaf}
		for d := depth - 1; d >= 1; d-- {
			cur = map[string]any{fmt.Sprintf("level_%d", d): cur}
		}
		return cur
	}

	var allocsByDepth [3]float64
	depths := []int{20, 32, 64}
	for i, depth := range depths {
		sampleA := makeNested(depth, json.Number("1"))
		sampleB := makeNested(depth, "ok")
		sA, err := InferResponseSchemaChecked(sampleA, nil)
		if err != nil {
			t.Fatalf("depth %d infer A failed: %v", depth, err)
		}
		sB, err := InferResponseSchemaChecked(sampleB, nil)
		if err != nil {
			t.Fatalf("depth %d infer B failed: %v", depth, err)
		}
		allocs := testing.AllocsPerRun(5, func() {
			cp := sA.Root.Clone()
			if cp == nil {
				t.Fatal("nil clone")
			}
			merged := MergeResponseSchemas(sA, sB)
			raw, mErr := merged.MarshalCanonical()
			if mErr != nil || len(raw) == 0 {
				t.Fatalf("depth %d MarshalCanonical failed: %v", depth, mErr)
			}
		})
		allocsByDepth[i] = allocs
		// Linear bound: 64 levels of Clone + Merge + MarshalCanonical should stay well below 10,000 allocs
		// (exponential O(2^depth) was >33,000,000 at depth 24 alone!).
		if allocs > 8000 {
			t.Fatalf("depth %d excessive allocations %.0f (expected linear O(depth))", depth, allocs)
		}
	}
	// Depth 64 is ~3.2x depth 20; verify sub-quadratic growth (< 6x).
	if allocsByDepth[2] > allocsByDepth[0]*6 {
		t.Fatalf("non-linear allocation growth across depths %v: %v", depths, allocsByDepth)
	}
}

func TestSchemaSensitiveRootSelector(t *testing.T) {
	// Round 5 P0-03: Sensitive/credential segments inside the schema_drift root
	// selector (e.g. "$.profiles.violet") must never appear in AssertionRecord.Field,
	// Expected, Actual, Message, RunError, or SafeReport even under RedactOff.
	dir := t.TempDir()
	const shortSecret = "violet"
	baseFile := "sub_profile.schema.json"
	if err := os.WriteFile(filepath.Join(dir, baseFile), []byte(`{
  "schema": "fox.response-schema/v1",
  "root": {
    "type": "object",
    "fields": {
      "enabled": {"type": "number"}
    }
  }
}`), 0600); err != nil {
		t.Fatal(err)
	}

	client := memJSONClient(func(req *http.Request) (int, string) {
		return 200, fmt.Sprintf(`{"token":%q,"profiles":{%q:{"enabled":true}}}`, shortSecret, shortSecret)
	})

	for _, sel := range []string{"$.profiles." + shortSecret, "$.profiles['" + shortSecret + "']", "$.missing." + shortSecret} {
		// 1. Under RedactOff (which intentionally preserves raw HTTP bodies in requests[].response.body),
		//    all AssertionRecord fields, RunError, and SafeReportV1 assertion/step/interface/run error diagnostics must have zero leak.
		tc := &TestCase{
			Config:    NewConfig("sel_sec").SetBaseURL("https://selsec.test"),
			TestSteps: []IStep{NewStep("s").GET("/p").Validate().AssertSchemaDrift(sel, baseFile)},
		}
		r := NewRunner(nil).AllowWithoutEnv().WithWorkDir(dir).WithRedact(RedactOff, false).WithOutput(&bytes.Buffer{}).WithHTTPClient(client).WithReportFormats(ReportFormatNone)
		runErr := r.Run(tc)
		if runErr == nil {
			t.Fatalf("selector %q expected drift/not-found failure", sel)
		}
		ar := r.LastReport().Cases[0].Steps[0].Assertions[0]
		safeBytes, sErr := r.LastReport().MarshalSafeReportV1(SafeReportOptions{EnvironmentID: "sit"})
		if sErr != nil {
			t.Fatal(sErr)
		}
		var safeMap map[string]any
		if err := json.Unmarshal(safeBytes, &safeMap); err != nil {
			t.Fatal(err)
		}
		// Strip requests[].response.body (preserved verbatim by RedactOff contract) to inspect all SafeReport diagnostic/assertion fields.
		if cols, ok := safeMap["collections"].([]any); ok && len(cols) > 0 {
			if cm, ok := cols[0].(map[string]any); ok {
				if ifs, ok := cm["interfaces"].([]any); ok && len(ifs) > 0 {
					if im, ok := ifs[0].(map[string]any); ok {
						delete(im, "requests")
					}
				}
			}
		}
		safeDiagBytes, _ := json.Marshal(safeMap)
		for label, text := range map[string]string{
			"AssertionRecord.Field":    ar.Field,
			"AssertionRecord.Expected": fmt.Sprint(ar.Expected),
			"AssertionRecord.Actual":   fmt.Sprint(ar.Actual),
			"AssertionRecord.Message":  ar.Message,
			"RunError":                 runErr.Error(),
			"SafeReportV1.Diagnostics": string(safeDiagBytes),
		} {
			if strings.Contains(text, shortSecret) {
				t.Fatalf("selector %q leaked short credential %q in %s: %s", sel, shortSecret, label, text)
			}
		}

		// 2. Under RedactStrict, the entire SafeReportV1 (including requests[].response.body) must contain zero occurrences.
		rStrict := NewRunner(nil).AllowWithoutEnv().WithWorkDir(dir).WithRedact(RedactStrict, true).WithOutput(&bytes.Buffer{}).WithHTTPClient(client).WithReportFormats(ReportFormatNone)
		if err := rStrict.Run(tc); err == nil {
			t.Fatalf("selector %q expected failure under RedactStrict", sel)
		}
		strictSafeBytes, sErr := rStrict.LastReport().MarshalSafeReportV1(SafeReportOptions{EnvironmentID: "sit"})
		if sErr != nil {
			t.Fatal(sErr)
		}
		if bytes.Contains(strictSafeBytes, []byte(shortSecret)) {
			t.Fatalf("selector %q leaked short credential %q in full RedactStrict SafeReportV1:\n%s", sel, shortSecret, string(strictSafeBytes))
		}
	}
}

func TestStrictReportShortCredentialMapKey(t *testing.T) {
	// Round 5 P0-03: Under RedactStrict, short credentials (<12 chars, e.g. "violet")
	// harvested from credential fields and reused as JSON map keys must be scrubbed
	// from full RunReport JSON, journal.ndjson, HTML, JUnit XML, and SafeReport v1.
	dir := t.TempDir()
	reportDir := filepath.Join(dir, "reports")
	const shortCred = "violet"
	baseFile := "strict_map.schema.json"
	if err := os.WriteFile(filepath.Join(dir, baseFile), []byte(`{
  "schema": "fox.response-schema/v1",
  "root": {
    "type": "object",
    "fields": {
      "token": {"type": "string"},
      "profiles": {
        "type": "object",
        "values": {
          "type": "object",
          "fields": {"enabled": {"type": "number"}}
        }
      }
    }
  }
}`), 0600); err != nil {
		t.Fatal(err)
	}

	client := memJSONClient(func(req *http.Request) (int, string) {
		return 200, fmt.Sprintf(`{"token":%q,"profiles":{%q:{"enabled":true}}}`, shortCred, shortCred)
	})
	tc := &TestCase{
		Config:    NewConfig("strict_short_key").WithID("strict_short_key").SetBaseURL("https://strictkey.test"),
		TestSteps: []IStep{NewStep("s").GET("/p").Validate().AssertSchemaDrift("$", baseFile)},
	}
	var console bytes.Buffer
	r := NewRunner(nil).
		AllowWithoutEnv().
		WithWorkDir(dir).
		WithReportDir(reportDir).
		WithReportFormats(ReportFormatAll).
		WithRedact(RedactStrict, true).
		WithOutput(&console).
		WithHTTPClient(client)
	if err := r.RunSuite([]CaseEntry{{ID: "strict_short_key", Factory: func() ITestCase { return tc }}}); err == nil {
		t.Fatal("expected schema type drift failure")
	}

	if strings.Contains(console.String(), shortCred) {
		t.Fatalf("console leaked short credential %q:\n%s", shortCred, console.String())
	}
	safeBytes, err := r.LastReport().MarshalSafeReportV1(SafeReportOptions{EnvironmentID: "sit"})
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(safeBytes, []byte(shortCred)) {
		t.Fatalf("SafeReportV1 leaked short credential %q:\n%s", shortCred, string(safeBytes))
	}
	entries, err := os.ReadDir(reportDir)
	if err != nil || len(entries) == 0 {
		t.Fatalf("expected report files in %s, err=%v", reportDir, err)
	}
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		raw, rErr := os.ReadFile(filepath.Join(reportDir, ent.Name()))
		if rErr != nil {
			t.Fatal(rErr)
		}
		if bytes.Contains(raw, []byte(shortCred)) {
			t.Fatalf("report file %s leaked short credential map key %q:\n%s", ent.Name(), shortCred, string(raw))
		}
	}
}

func TestSchema2048BoundaryPermutation(t *testing.T) {
	requireSchemaAtomicWriteSupport(t)
	// Round 5 P1-04: Sample A has 2,048 plain fields, Sample B adds 1 plain field
	// (2,049 total), and Sample C reveals 1,800 of A's fields are dynamic user_id
	// identities (leaving 248 + 1 = 249 <= 256 static fields). Both A->B->C and
	// A->C->B must converge to the exact same canonical baseline without permanent
	// order-dependent collapse.
	numWord := func(n int) string {
		// Base-26 alphabetic word ("aaaa".."zzzz") so keys contain zero digits and look static until C reveals identity!
		b := [4]byte{
			byte('a' + (n/17576)%26),
			byte('a' + (n/676)%26),
			byte('a' + (n/26)%26),
			byte('a' + n%26),
		}
		return "fld_" + string(b[:])
	}

	dictA := make(map[string]any, 2048)
	identities := make([]any, 0, 1800)
	for i := 0; i < 2048; i++ {
		k := numWord(i)
		dictA[k] = true
		if i < 1800 {
			identities = append(identities, map[string]any{"user_id": k})
		}
	}
	rawA, _ := json.Marshal(map[string]any{"items": []any{}, "dict": dictA})
	rawB, _ := json.Marshal(map[string]any{"items": []any{}, "dict": map[string]any{"fld_extra_static": true}})
	rawC, _ := json.Marshal(map[string]any{"items": identities, "dict": map[string]any{}})

	client := memJSONClient(func(req *http.Request) (int, string) {
		switch req.URL.Query().Get("s") {
		case "A":
			return 200, string(rawA)
		case "B":
			return 200, string(rawB)
		default:
			return 200, string(rawC)
		}
	})

	perms := [][]string{
		{"A", "B", "C"},
		{"A", "C", "B"},
		{"C", "A", "B"},
		{"B", "A", "C"},
	}
	var refBytes []byte
	for _, perm := range perms {
		dir := t.TempDir()
		baseFile := "schemas/perm2048.schema.json"
		rows := []map[string]any{{"s": perm[0]}, {"s": perm[1]}, {"s": perm[2]}}
		tc := &TestCase{
			Config: NewConfig("perm2048").SetBaseURL("https://perm2048.test").WithParameters(rows),
			TestSteps: []IStep{
				NewStep("s").GET("/x").WithParams(map[string]any{"s": "$s"}).
					Validate().AssertSchemaDrift("$", baseFile),
			},
		}
		r := NewRunner(nil).AllowWithoutEnv().WithWorkDir(dir).WithRedact(RedactOff, false).WithOutput(&bytes.Buffer{}).WithHTTPClient(client).WithReportFormats(ReportFormatNone).WithUpdateSchemas(true)
		if err := r.Run(tc); err != nil {
			t.Fatalf("perm %v failed: %v", perm, err)
		}
		got, err := os.ReadFile(filepath.Join(dir, baseFile))
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := ParseResponseSchemaBytes(got)
		if err != nil {
			t.Fatal(err)
		}
		dictNode := parsed.Root.Fields["dict"]
		if dictNode == nil || len(dictNode.Fields) != 249 || dictNode.Values == nil {
			t.Fatalf("perm %v expected 249 static fields + Values, got fields=%d values=%+v", perm, len(dictNode.Fields), dictNode.Values)
		}
		if bytes.Contains(got, []byte(numWord(0))) {
			t.Fatalf("perm %v leaked dynamic identity %q into static fields", perm, numWord(0))
		}
		if refBytes == nil {
			refBytes = got
		} else if !bytes.Equal(refBytes, got) {
			t.Fatalf("perm %v produced different canonical baseline from %v!", perm, perms[0])
		}
	}
}

func TestSinkBeforeSchemaPathCollision(t *testing.T) {
	// Round 5 P1-07: If a FileSink runs BEFORE schema_drift (different step or
	// faster concurrent worker) and targets a *.schema.{json,yaml,yml} path or an
	// existing fox.response-schema/v1 file, FileSink must refuse BEFORE O_TRUNC so
	// the existing baseline is preserved byte-for-byte.
	dir := t.TempDir()
	const origBaseline = "{\n  \"schema\": \"fox.response-schema/v1\",\n  \"root\": {\n    \"type\": \"object\",\n    \"fields\": {\n      \"keep\": {\n        \"type\": \"number\"\n      }\n    }\n  }\n}\n"
	extTarget := filepath.Join(dir, "existing.schema.json")
	customNamedBaseline := filepath.Join(dir, "existing_baseline.json")
	for _, p := range []string{extTarget, customNamedBaseline} {
		if err := os.WriteFile(p, []byte(origBaseline), 0600); err != nil {
			t.Fatal(err)
		}
	}

	client := memJSONClient(func(req *http.Request) (int, string) {
		return 200, `{"keep":1}`
	})

	for _, relTarget := range []string{"existing.schema.json", "new_uncreated.schema.json", "existing_baseline.json"} {
		sinkCase := CaseEntry{
			ID: "sink_first",
			Factory: func() ITestCase {
				return &TestCase{
					Config: NewConfig("sink_first").SetBaseURL("https://sinkfirst.test"),
					TestSteps: []IStep{
						NewStep("sink_step").GET("/1").
							SinkTo(NewLineFileSink(relTarget).Format("OVERWRITTEN")),
					},
				}
			},
		}
		schemaCase := CaseEntry{
			ID: "schema_second",
			Factory: func() ITestCase {
				return &TestCase{
					Config: NewConfig("schema_second").SetBaseURL("https://sinkfirst.test"),
					TestSteps: []IStep{
						NewStep("schema_step").SetupHook(func(*HookContext) error {
							time.Sleep(15 * time.Millisecond)
							return nil
						}).GET("/2").Validate().AssertSchemaDrift("$", "existing.schema.json"),
					},
				}
			},
		}
		r := NewRunner(nil).AllowWithoutEnv().WithWorkDir(dir).WithOutput(&bytes.Buffer{}).WithHTTPClient(client).WithReportFormats(ReportFormatNone).WithConcurrency(2)
		err := r.RunSuite([]CaseEntry{sinkCase, schemaCase})
		if err == nil {
			t.Fatalf("expected FileSink targeting %q to be rejected", relTarget)
		}
	}

	for _, p := range []string{extTarget, customNamedBaseline} {
		got, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != origBaseline {
			t.Fatalf("baseline %s was truncated or modified by FileSink:\n%s", filepath.Base(p), string(got))
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "new_uncreated.schema.json")); !os.IsNotExist(err) {
		t.Fatalf("FileSink must not create *.schema.json file: %v", err)
	}
}

func TestSchemaDriftOnRefCaseRejected(t *testing.T) {
	// Round 5 P1-08: Attaching `validate` (including `schema_drift`) onto a
	// `testcase:` SubCase reference step must be rejected by BOTH
	// docs/fox-case.schema.json and LoadTestCaseFile with ErrConfig rather than
	// silently ignored.
	caseSchema, schemaName, err := contracttest.LoadSingleSchema(filepath.Join("..", "docs", "fox-case.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	rawYAML := `config:
  name: invalid_subcase_validate
  base_url: https://subval.test
teststeps:
  - name: call_login_subcase
    testcase: login_subcase
    validate:
      - schema_drift:
          file: schemas/login.schema.json
          strict: true
`
	var doc any
	if err := yaml.Unmarshal([]byte(rawYAML), &doc); err != nil {
		t.Fatal(err)
	}
	rawJSON, _ := json.Marshal(doc)
	if sErr := caseSchema.ValidateBytes(schemaName, rawJSON); sErr == nil {
		t.Fatal("expected docs/fox-case.schema.json to reject testcase + validate combination")
	}

	dir := t.TempDir()
	p := filepath.Join(dir, "subval.yaml")
	if err := os.WriteFile(p, []byte(rawYAML), 0600); err != nil {
		t.Fatal(err)
	}
	_, lErr := LoadTestCaseFile(p)
	if KindOf(lErr) != ErrConfig {
		t.Fatalf("expected LoadTestCaseFile to reject testcase + validate with ErrConfig, got %v", lErr)
	}

	// Round 6 P2-01: Empty `validate: []` and `validate: null` on a `testcase:` step
	// must also be rejected identically by BOTH JSON Schema and LoadTestCaseFile.
	for _, variant := range []string{"validate: []\n", "validate: null\n"} {
		y := "config:\n  name: sub_empty_val\n  base_url: https://subval.test\nteststeps:\n  - name: call_sub\n    testcase: login_subcase\n    " + variant
		var vDoc any
		if err := yaml.Unmarshal([]byte(y), &vDoc); err != nil {
			t.Fatal(err)
		}
		vJSON, _ := json.Marshal(vDoc)
		if caseSchema.ValidateBytes(schemaName, vJSON) == nil {
			t.Fatalf("JSON Schema accepted testcase + %s", strings.TrimSpace(variant))
		}
		vp := filepath.Join(dir, "sub_empty.yaml")
		_ = os.WriteFile(vp, []byte(y), 0600)
		if _, vErr := LoadTestCaseFile(vp); KindOf(vErr) != ErrConfig {
			t.Fatalf("LoadTestCaseFile accepted testcase + %s: %v", strings.TrimSpace(variant), vErr)
		}
	}
}

func TestSchemaDuplicateSetCookieAndCompositeShortCredMapKey(t *testing.T) {
	// Round 6 P0-01 & P0-02:
	// 1. Multiple Set-Cookie headers sharing the same cookie name across different
	//    Paths/Domains (plus expired deletion cookies) must ALL protect dynamic map
	//    keys in inferred baselines even under RedactOff.
	// 2. Short credentials (< 12 chars, e.g. "violet") embedded inside composite
	//    JSON map keys (e.g. "user_violet") must be scrubbed across ALL RedactStrict
	//    report outputs (RunReport JSON, journal.ndjson, HTML, JUnit, SafeReport v1).
	const (
		overwrittenCookieSec = "violet"
		finalCookieSec       = "cobalt"
		expiredCookieSec     = "amberx"
	)
	client := &http.Client{Transport: concRoundTrip(func(req *http.Request) (*http.Response, error) {
		rec := httptest.NewRecorder()
		rec.Header().Set("Content-Type", "application/json")
		rec.Header().Add("Set-Cookie", "sid="+overwrittenCookieSec+"; Path=/account")
		rec.Header().Add("Set-Cookie", "sid="+expiredCookieSec+"; Path=/old; Max-Age=-1")
		rec.Header().Add("Set-Cookie", "sid="+finalCookieSec+"; Path=/")
		_, _ = fmt.Fprintf(rec, `{"profiles":{%q:{"enabled":true},"user_%s":{"enabled":true},%q:{"enabled":false}}}`,
			overwrittenCookieSec, overwrittenCookieSec, expiredCookieSec)
		resp := rec.Result()
		resp.Request = req
		return resp, nil
	})}

	if rootfile.SupportsAtomicWrite {
		recDir := t.TempDir()
		baseFile := "schemas/dup_cookie.schema.json"
		tcRec := &TestCase{
			Config:    NewConfig("dup_cookie_rec").SetBaseURL("https://dupcookie.test"),
			TestSteps: []IStep{NewStep("s").GET("/p").Validate().AssertSchemaDrift("$", baseFile)},
		}
		rRec := NewRunner(nil).AllowWithoutEnv().WithWorkDir(recDir).WithRedact(RedactOff, false).WithOutput(&bytes.Buffer{}).WithHTTPClient(client).WithReportFormats(ReportFormatNone).WithUpdateSchemas(true)
		if err := rRec.Run(tcRec); err != nil {
			t.Fatalf("record failed: %v", err)
		}
		rawBase, err := os.ReadFile(filepath.Join(recDir, baseFile))
		if err != nil {
			t.Fatal(err)
		}
		for _, sec := range []string{overwrittenCookieSec, expiredCookieSec, finalCookieSec} {
			if bytes.Contains(rawBase, []byte(sec)) {
				t.Fatalf("duplicate/expired Set-Cookie secret %q leaked into baseline:\n%s", sec, string(rawBase))
			}
		}
	}

	// Now verify RedactStrict full report suite scrubs composite map key "user_violet"!
	dir := t.TempDir()
	reportDir := filepath.Join(dir, "reports")
	baseFile := "strict_comp.schema.json"
	_ = os.WriteFile(filepath.Join(dir, baseFile), []byte(`{
  "schema": "fox.response-schema/v1",
  "root": {
    "type": "object",
    "fields": {
      "profiles": {
        "type": "object",
        "values": {
          "type": "object",
          "fields": {"enabled": {"type": "number"}}
        }
      }
    }
  }
}`), 0600)

	tcStrict := &TestCase{
		Config:    NewConfig("strict_comp").WithID("strict_comp").SetBaseURL("https://dupcookie.test"),
		TestSteps: []IStep{NewStep("s").GET("/p").Validate().AssertSchemaDrift("$", baseFile)},
	}
	var console bytes.Buffer
	rStrict := NewRunner(nil).
		AllowWithoutEnv().
		WithWorkDir(dir).
		WithReportDir(reportDir).
		WithReportFormats(ReportFormatAll).
		WithRedact(RedactStrict, true).
		WithOutput(&console).
		WithHTTPClient(client)
	if err := rStrict.RunSuite([]CaseEntry{{ID: "strict_comp", Factory: func() ITestCase { return tcStrict }}}); err == nil {
		t.Fatal("expected drift failure")
	}
	safeBytes, err := rStrict.LastReport().MarshalSafeReportV1(SafeReportOptions{EnvironmentID: "sit"})
	if err != nil {
		t.Fatal(err)
	}
	for _, sec := range []string{overwrittenCookieSec, expiredCookieSec, finalCookieSec} {
		if strings.Contains(console.String(), sec) || bytes.Contains(safeBytes, []byte(sec)) {
			t.Fatalf("console or SafeReportV1 leaked cookie/composite secret %q", sec)
		}
	}
	entries, _ := os.ReadDir(reportDir)
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		raw, rErr := os.ReadFile(filepath.Join(reportDir, ent.Name()))
		if rErr != nil {
			t.Fatal(rErr)
		}
		for _, sec := range []string{overwrittenCookieSec, expiredCookieSec, finalCookieSec} {
			if bytes.Contains(raw, []byte(sec)) {
				t.Fatalf("report %s leaked composite short-credential map key %q:\n%s", ent.Name(), sec, string(raw))
			}
		}
	}
}

func TestSchemaSensitiveBaselinePathAndNumericIdentitySelector(t *testing.T) {
	// Round 6 P0-03: If a static baseline filename or numeric bracket selector
	// matches a harvested credential/identity (e.g. "schemas/violet.schema.json",
	// "$.accounts['10086']", "$.accounts[10086]"), missing-baseline, invalid-baseline,
	// and failed-write errors must scrub it across Field, Expected, Actual, Message,
	// RunError, and SafeReport diagnostics.
	dir := t.TempDir()
	const (
		pathSecret = "violet"
		numID      = "10086"
	)
	client := memJSONClient(func(req *http.Request) (int, string) {
		return 200, fmt.Sprintf(`{"token":%q,"user_id":%q,"accounts":{%q:{"balance":true}}}`, pathSecret, numID, numID)
	})

	// 1. Missing baseline at "schemas/violet.schema.json" + numeric identity selector "$.accounts[10086]".
	for _, sel := range []string{"$.accounts['" + numID + "']", "$.accounts[" + numID + "]"} {
		tcMissing := &TestCase{
			Config:    NewConfig("sens_path").SetBaseURL("https://senspath.test"),
			TestSteps: []IStep{NewStep("s").GET("/x").Validate().AssertSchemaDrift(sel, "schemas/"+pathSecret+".schema.json")},
		}
		r := NewRunner(nil).AllowWithoutEnv().WithWorkDir(dir).WithRedact(RedactOff, false).WithOutput(&bytes.Buffer{}).WithHTTPClient(client).WithReportFormats(ReportFormatNone)
		runErr := r.Run(tcMissing)
		if runErr == nil {
			t.Fatal("expected missing baseline error")
		}
		ar := r.LastReport().Cases[0].Steps[0].Assertions[0]
		for _, sec := range []string{pathSecret, numID} {
			for label, val := range map[string]string{
				"Field":    ar.Field,
				"Expected": fmt.Sprint(ar.Expected),
				"Actual":   fmt.Sprint(ar.Actual),
				"Message":  ar.Message,
				"RunError": runErr.Error(),
			} {
				if strings.Contains(val, sec) {
					t.Fatalf("missing-baseline sel=%q leaked %q in %s: %s", sel, sec, label, val)
				}
			}
		}
	}

	// 2. Existing non-schema JSON at "schemas/violet.schema.json" under both read-only and --update-schemas write failure!
	badPath := filepath.Join(dir, "schemas", pathSecret+".schema.json")
	_ = os.MkdirAll(filepath.Dir(badPath), 0700)
	_ = os.WriteFile(badPath, []byte(`{"not_a_schema":true}`), 0600)

	for _, updateMode := range []bool{false, true} {
		if updateMode && !rootfile.SupportsAtomicWrite {
			continue
		}
		tcBad := &TestCase{
			Config:    NewConfig("sens_bad").SetBaseURL("https://senspath.test"),
			TestSteps: []IStep{NewStep("s").GET("/x").Validate().AssertSchemaDrift("$", "schemas/"+pathSecret+".schema.json")},
		}
		r := NewRunner(nil).AllowWithoutEnv().WithWorkDir(dir).WithRedact(RedactOff, false).WithOutput(&bytes.Buffer{}).WithHTTPClient(client).WithReportFormats(ReportFormatNone).WithUpdateSchemas(updateMode)
		runErr := r.Run(tcBad)
		if runErr == nil {
			t.Fatalf("updateMode=%v expected invalid/write baseline failure", updateMode)
		}
		ar := r.LastReport().Cases[0].Steps[0].Assertions[0]
		for label, val := range map[string]string{
			"Field":    ar.Field,
			"Expected": fmt.Sprint(ar.Expected),
			"Actual":   fmt.Sprint(ar.Actual),
			"Message":  ar.Message,
			"RunError": runErr.Error(),
		} {
			if strings.Contains(val, pathSecret) {
				t.Fatalf("updateMode=%v leaked sensitive path %q in %s: %s", updateMode, pathSecret, label, val)
			}
		}
	}
}

func TestSchemaMultiLevelHighCardinalityAllocationBound(t *testing.T) {
	// Round 6 P1-01: 12 nested levels where EVERY level has 256 plain scalar fields
	// plus 1 nested object field (257 fields/level -> wildcardCollapsed at all 12
	// levels; 3,096 input nodes < 16,384) must infer, clone, merge, and serialize
	// in bounded linear O(N) allocations without O(2^depth) candidate duplication!
	const levels = 12
	var cur any = map[string]any{"leaf": true}
	for lv := levels; lv >= 1; lv-- {
		m := make(map[string]any, 257)
		for i := 0; i < 256; i++ {
			b := [3]byte{byte('a' + (i/26)%26), byte('a' + i%26), byte('a' + lv%26)}
			m["k_"+string(b[:])] = json.Number("1")
		}
		m["nested_obj"] = cur
		cur = m
	}

	rs, err := InferResponseSchemaChecked(cur, nil)
	if err != nil {
		t.Fatalf("infer 12-level collapsed schema failed: %v", err)
	}
	allocs := testing.AllocsPerRun(3, func() {
		merged := MergeResponseSchemas(rs, rs)
		raw, mErr := merged.MarshalCanonical()
		if mErr != nil || len(raw) == 0 {
			t.Fatalf("MarshalCanonical on 12-level collapsed schema failed: %v", mErr)
		}
	})
	// 12 levels * 257 nodes = ~3,084 nodes; O(2^12) would exceed 12,000,000 allocs!
	if allocs > 120000 {
		t.Fatalf("excessive allocations %.0f on 12-level nested high-cardinality schema", allocs)
	}
}

func TestSchemaParentChildWorkDirDeterministicTargets(t *testing.T) {
	requireSchemaAtomicWriteSupport(t)
	// Round 6 P1-02: Concurrent first-time baseline generation across a parent
	// module WorkDir and a child WorkDir referencing the same relative baseline
	// path must produce the exact same target files and contents regardless of
	// worker completion order.
	runOrder := func(parentFirst bool) (parentBytes, childBytes []byte) {
		modDir := t.TempDir()
		childDir := filepath.Join(modDir, "child")
		_ = os.MkdirAll(childDir, 0700)
		_ = os.WriteFile(filepath.Join(modDir, "go.mod"), []byte("module example.invalid/m\n\ngo 1.24\n"), 0600)

		gate := make(chan struct{})
		client := memJSONClient(func(req *http.Request) (int, string) {
			switch req.URL.Path {
			case "/parent":
				if !parentFirst {
					<-gate
				}
				return 200, `{"parentOnly":1}`
			default:
				if parentFirst {
					<-gate
				}
				return 200, `{"childOnly":"ok"}`
			}
		})

		entries := []CaseEntry{
			{
				ID:      "parent_case",
				WorkDir: modDir,
				Factory: func() ITestCase {
					return &TestCase{
						Config:    NewConfig("parent_case").SetBaseURL("https://pc.test"),
						TestSteps: []IStep{NewStep("p").GET("/parent").Validate().AssertSchemaDrift("$", "schemas/detail.schema.json")},
					}
				},
			},
			{
				ID:      "child_case",
				WorkDir: childDir,
				Factory: func() ITestCase {
					return &TestCase{
						Config:    NewConfig("child_case").SetBaseURL("https://pc.test"),
						TestSteps: []IStep{NewStep("c").GET("/child").Validate().AssertSchemaDrift("$", "schemas/detail.schema.json")},
					}
				},
			},
		}
		r := NewRunner(nil).AllowWithoutEnv().WithWorkDir(modDir).WithOutput(&bytes.Buffer{}).WithHTTPClient(client).WithReportFormats(ReportFormatNone).WithConcurrency(2).WithUpdateSchemas(true)
		r.onWorkerDone = func(id string) {
			if (parentFirst && id == "parent_case") || (!parentFirst && id == "child_case") {
				close(gate)
			}
		}
		if err := r.RunSuite(entries); err != nil {
			t.Fatalf("parentFirst=%v RunSuite failed: %v", parentFirst, err)
		}
		var err error
		parentBytes, err = os.ReadFile(filepath.Join(modDir, "schemas", "detail.schema.json"))
		if err != nil {
			t.Fatalf("parentFirst=%v read parent schema: %v", parentFirst, err)
		}
		childBytes, err = os.ReadFile(filepath.Join(childDir, "schemas", "detail.schema.json"))
		if err != nil {
			t.Fatalf("parentFirst=%v read child schema: %v", parentFirst, err)
		}
		return parentBytes, childBytes
	}

	p1, c1 := runOrder(true)
	p2, c2 := runOrder(false)
	if !bytes.Equal(p1, p2) || !bytes.Equal(c1, c2) {
		t.Fatalf("completion order changed generated baselines!\np1=%s\np2=%s\nc1=%s\nc2=%s", string(p1), string(p2), string(c1), string(c2))
	}
}

func TestPlatformUpdateSchemasGatePrecedence(t *testing.T) {
	// Round 6 P1-06: RunPlatformContext with TenantID + WithUpdateSchemas(true)
	// (or FOX_UPDATE_SCHEMAS=1) must ALWAYS return ErrConfig mentioning
	// "platform mode" across Go 1.24 and Go 1.25+, never masking the tenant
	// policy violation behind the Go 1.24 atomic-write capability check.
	cfg := PlatformRunConfig{
		TenantID:         "tenant_alpha",
		ProjectID:        "proj_1",
		BusinessModuleID: "mod_1",
		WorkDir:          t.TempDir(),
	}
	_, err := NewRunner(nil).AllowWithoutEnv().WithOutput(&bytes.Buffer{}).WithUpdateSchemas(true).RunPlatform(cfg, nil)
	if KindOf(err) != ErrConfig || !strings.Contains(err.Error(), "platform mode") {
		t.Fatalf("expected ErrConfig mentioning platform mode, got %v", err)
	}

	t.Setenv("FOX_UPDATE_SCHEMAS", "1")
	_, envErr := NewRunner(nil).AllowWithoutEnv().WithOutput(&bytes.Buffer{}).RunPlatform(cfg, nil)
	if KindOf(envErr) != ErrConfig || !strings.Contains(envErr.Error(), "platform mode") {
		t.Fatalf("expected FOX_UPDATE_SCHEMAS=1 in platform mode to return ErrConfig mentioning platform mode, got %v", envErr)
	}
}

func TestSchemaRedirectRotatedCookieProtected(t *testing.T) {
	// P0-01: A 302 redirect sets Set-Cookie: sid=violet, the landed request sends
	// Cookie: sid=violet, and the final 200 rotates Set-Cookie: sid=cobalt while
	// returning {"users":{"violet":{"ok":true}}}. Both --update-schemas baselines
	// and read-only drift diagnostics must never leak the rotated "violet" cookie.
	const rotatedSec = "violet"
	client := &http.Client{Transport: concRoundTrip(func(req *http.Request) (*http.Response, error) {
		rec := httptest.NewRecorder()
		switch req.URL.Path {
		case "/start":
			rec.Header().Set("Location", "/data")
			rec.Header().Add("Set-Cookie", "sid="+rotatedSec+"; Path=/")
			rec.WriteHeader(http.StatusFound)
		default:
			rec.Header().Set("Content-Type", "application/json")
			rec.Header().Add("Set-Cookie", "sid=cobalt; Path=/")
			rec.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprintf(rec, `{"users":{%q:{"ok":true}}}`, rotatedSec)
		}
		resp := rec.Result()
		resp.Request = req
		return resp, nil
	})}

	if rootfile.SupportsAtomicWrite {
		for _, mode := range []RedactMode{RedactOff, RedactStrict} {
			dir := t.TempDir()
			baseFile := "schemas/redir.schema.json"
			tc := &TestCase{
				Config:    NewConfig("redir_rec").SetBaseURL("https://redir.test"),
				TestSteps: []IStep{NewStep("s").GET("/start").Validate().AssertSchemaDrift("$", baseFile)},
			}
			r := NewRunner(nil).AllowWithoutEnv().WithWorkDir(dir).WithRedact(mode, false).WithOutput(&bytes.Buffer{}).WithHTTPClient(client).WithReportFormats(ReportFormatNone).WithUpdateSchemas(true)
			if err := r.Run(tc); err != nil {
				t.Fatalf("mode=%s record failed: %v", mode, err)
			}
			raw, err := os.ReadFile(filepath.Join(dir, baseFile))
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(raw, []byte(rotatedSec)) {
				t.Fatalf("mode=%s rotated redirect cookie %q leaked into baseline:\n%s", mode, rotatedSec, string(raw))
			}
		}
	}

	// Read-only type drift on selector $.users.violet under RedactOff and RedactStrict.
	dir := t.TempDir()
	baseFile := "mismatch.schema.json"
	_ = os.WriteFile(filepath.Join(dir, baseFile), []byte(`{
  "schema": "fox.response-schema/v1",
  "root": {"type": "object", "fields": {"ok": {"type": "number"}}}
}`), 0600)

	for _, mode := range []RedactMode{RedactOff, RedactStrict} {
		tc := &TestCase{
			Config:    NewConfig("redir_drift").SetBaseURL("https://redir.test"),
			TestSteps: []IStep{NewStep("s").GET("/start").Validate().AssertSchemaDrift("$.users."+rotatedSec, baseFile)},
		}
		r := NewRunner(nil).AllowWithoutEnv().WithWorkDir(dir).WithRedact(mode, true).WithOutput(&bytes.Buffer{}).WithHTTPClient(client).WithReportFormats(ReportFormatNone)
		runErr := r.Run(tc)
		if runErr == nil {
			t.Fatalf("mode=%s expected drift failure", mode)
		}
		ar := r.LastReport().Cases[0].Steps[0].Assertions[0]
		for label, val := range map[string]string{
			"AssertionRecord.Field":   ar.Field,
			"AssertionRecord.Actual":  fmt.Sprint(ar.Actual),
			"AssertionRecord.Message": ar.Message,
			"RunError":                runErr.Error(),
		} {
			if strings.Contains(val, rotatedSec) {
				t.Fatalf("mode=%s rotated redirect cookie %q leaked in %s: %s", mode, rotatedSec, label, val)
			}
		}
		if mode == RedactStrict {
			safeBytes, sErr := r.LastReport().MarshalSafeReportV1(SafeReportOptions{EnvironmentID: "sit"})
			if sErr != nil || bytes.Contains(safeBytes, []byte(rotatedSec)) {
				t.Fatalf("RedactStrict SafeReportV1 leaked rotated redirect cookie %q: err=%v\n%s", rotatedSec, sErr, string(safeBytes))
			}
		}
	}
}

func TestSubCaseShortTokenPropagatedToParentStrictReports(t *testing.T) {
	// P0-02: A short token ("violet") harvested inside a CallRefCase sub-case must
	// be propagated to the parent Redactor so composite map keys ("user_violet")
	// in subsequent parent steps are scrubbed across fox-report JSON, journal.ndjson,
	// HTML, JUnit, and SafeReport v1 under RedactStrict, while keeping sibling
	// suite cases isolated.
	const subTok = "violet"
	client := memJSONClient(func(req *http.Request) (int, string) {
		switch req.URL.Path {
		case "/sub-login":
			return 200, fmt.Sprintf(`{"token":%q}`, subTok)
		case "/parent-users":
			return 200, fmt.Sprintf(`{"users":{"user_%s":true}}`, subTok)
		default:
			return 200, fmt.Sprintf(`{"unrelated_field":{"plain_%s":true}}`, "static")
		}
	})

	subCase := &TestCase{
		Config:    NewConfig("sub_auth").AsSubCase(),
		TestSteps: []IStep{NewStep("login").GET("/sub-login").Validate().AssertEqual("status_code", 200)},
	}

	dir := t.TempDir()
	reportDir := filepath.Join(dir, "reports")
	parentEntry := CaseEntry{
		ID: "parent_with_sub",
		Factory: func() ITestCase {
			return &TestCase{
				Config: NewConfig("parent_with_sub").WithID("parent_with_sub").SetBaseURL("https://subprop.test"),
				TestSteps: []IStep{
					NewStep("call_sub").CallRefCase(subCase),
					NewStep("list_users").GET("/parent-users").Validate().AssertEqual("status_code", 200),
				},
			}
		},
	}
	siblingEntry := CaseEntry{
		ID: "sibling_case",
		Factory: func() ITestCase {
			return &TestCase{
				Config:    NewConfig("sibling_case").WithID("sibling_case").SetBaseURL("https://subprop.test"),
				TestSteps: []IStep{NewStep("other").GET("/other").Validate().AssertEqual("status_code", 200)},
			}
		},
	}

	r := NewRunner(nil).
		AllowWithoutEnv().
		WithWorkDir(dir).
		WithReportDir(reportDir).
		WithReportFormats(ReportFormatAll).
		WithRedact(RedactStrict, true).
		WithOutput(&bytes.Buffer{}).
		WithHTTPClient(client)
	if err := r.RunSuite([]CaseEntry{parentEntry, siblingEntry}); err != nil {
		t.Fatalf("RunSuite failed: %v", err)
	}

	safeBytes, err := r.LastReport().MarshalSafeReportV1(SafeReportOptions{EnvironmentID: "sit"})
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(safeBytes, []byte(subTok)) {
		t.Fatalf("SafeReportV1 leaked sub-case short token %q:\n%s", subTok, string(safeBytes))
	}

	var checkedFiles int
	_ = filepath.WalkDir(reportDir, func(path string, d os.DirEntry, wErr error) error {
		if wErr != nil || d.IsDir() {
			return wErr
		}
		checkedFiles++
		raw, rErr := os.ReadFile(path)
		if rErr != nil {
			t.Fatal(rErr)
		}
		if bytes.Contains(raw, []byte(subTok)) {
			t.Fatalf("report file %s leaked sub-case short token %q:\n%s", filepath.Base(path), subTok, string(raw))
		}
		return nil
	})
	if checkedFiles < 4 {
		t.Fatalf("expected at least 4 report files in %s, found %d", reportDir, checkedFiles)
	}
}

func TestShortDigitAndBooleanStringCredentialsMapKeyRedaction(t *testing.T) {
	// P0-03: Confirmed sensitive string credentials such as "123", "true", "false",
	// and "null" must be masked when appearing as exact JSON object keys under
	// RedactStrict and SafeReport v1 without corrupting JSON boolean literals or
	// unrelated composite keys like "is_true".
	for _, secretLit := range []string{"123", "true", "false", "null"} {
		client := memJSONClient(func(req *http.Request) (int, string) {
			return 200, fmt.Sprintf(`{"token":%q,"users":{%q:true,"is_true":true}}`, secretLit, secretLit)
		})
		tc := &TestCase{
			Config:    NewConfig("short_lit_" + secretLit).WithID("short_lit_" + secretLit).SetBaseURL("https://shortlit.test"),
			TestSteps: []IStep{NewStep("s").GET("/u").Validate().AssertEqual("status_code", 200)},
		}
		r := NewRunner(nil).AllowWithoutEnv().WithRedact(RedactStrict, true).WithOutput(&bytes.Buffer{}).WithHTTPClient(client).WithReportFormats(ReportFormatNone)
		if err := r.Run(tc); err != nil {
			t.Fatalf("secret=%q run failed: %v", secretLit, err)
		}
		respBody := r.LastReport().Cases[0].Steps[0].Response.Body
		var parsed map[string]any
		if err := json.Unmarshal([]byte(respBody), &parsed); err != nil {
			t.Fatalf("secret=%q redacted JSON invalid: %v\n%s", secretLit, err, respBody)
		}
		usersMap, _ := parsed["users"].(map[string]any)
		if _, leaked := usersMap[secretLit]; leaked {
			t.Fatalf("secret=%q exact dynamic map key was NOT redacted in RedactStrict response:\n%s", secretLit, respBody)
		}
		if v, ok := usersMap["is_true"].(bool); !ok || !v {
			t.Fatalf("secret=%q unrelated static key 'is_true' or boolean value corrupted: %+v", secretLit, usersMap)
		}

		safeBytes, err := r.LastReport().MarshalSafeReportV1(SafeReportOptions{EnvironmentID: "sit"})
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(safeBytes, []byte(`"`+secretLit+`":true`)) || bytes.Contains(safeBytes, []byte(`\"`+secretLit+`\":true`)) {
			t.Fatalf("secret=%q leaked as exact map key in SafeReportV1:\n%s", secretLit, string(safeBytes))
		}
	}
}

func TestSchemaCaseInsensitiveBaselineAliasMergesSamples(t *testing.T) {
	requireSchemaAtomicWriteSupport(t)
	// P1-02: Updating "Case.schema.json" and "case.schema.json" in the same run
	// on a case-insensitive filesystem must share the same lock/session key and
	// merge both samples ({first: optional, second: optional}) rather than
	// overwriting the first observation.
	dir := t.TempDir()
	client := memJSONClient(func(req *http.Request) (int, string) {
		if req.URL.Path == "/1" {
			return 200, `{"first":true}`
		}
		return 200, `{"second":true}`
	})
	tc := &TestCase{
		Config: NewConfig("case_alias_schema").SetBaseURL("https://casealias.test"),
		TestSteps: []IStep{
			NewStep("s1").GET("/1").Validate().AssertSchemaDrift("$", "Case.schema.json"),
			NewStep("s2").GET("/2").Validate().AssertSchemaDrift("$", "case.schema.json"),
		},
	}
	r := NewRunner(nil).AllowWithoutEnv().WithWorkDir(dir).WithOutput(&bytes.Buffer{}).WithHTTPClient(client).WithReportFormats(ReportFormatNone).WithUpdateSchemas(true)
	if err := r.Run(tc); err != nil {
		t.Fatalf("Run failed: %v", err)
	}

	if isDirCaseInsensitive(dir) {
		raw, err := os.ReadFile(filepath.Join(dir, "Case.schema.json"))
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := ParseResponseSchemaBytes(raw)
		if err != nil {
			t.Fatal(err)
		}
		f1 := parsed.Root.Fields["first"]
		f2 := parsed.Root.Fields["second"]
		if f1 == nil || !f1.Optional || f2 == nil || !f2.Optional {
			t.Fatalf("case-insensitive alias split merge state; expected both 'first' and 'second' optional, got:\n%s", string(raw))
		}
	} else {
		for _, fn := range []string{"Case.schema.json", "case.schema.json"} {
			if _, err := os.Stat(filepath.Join(dir, fn)); err != nil {
				t.Fatalf("case-sensitive volume expected distinct baseline %s: %v", fn, err)
			}
		}
	}
}

type sliceBackedUnhashableCase []IStep

func (s sliceBackedUnhashableCase) GetConfig() *Config { return NewConfig("unhashable_sub") }
func (s sliceBackedUnhashableCase) GetSteps() []IStep  { return s }

type panicOnGetStepsCase struct {
	called atomic.Bool
}

func (p *panicOnGetStepsCase) GetConfig() *Config { return NewConfig("lazy_skipped_sub") }
func (p *panicOnGetStepsCase) GetSteps() []IStep {
	p.called.Store(true)
	panic("GetSteps must NOT be called before When condition admits step")
}

func TestCustomUnhashableAndSkippedSubCaseLazyGetSteps(t *testing.T) {
	// P1-03:
	// 1. Slice-backed custom ITestCase implementations (unhashable in Go maps)
	//    must execute via CallRefCase without panicking.
	// 2. A CallRefCase step skipped by When(...) must NEVER have GetSteps()
	//    invoked during pre-execution schema scanning.
	client := memJSONClient(func(req *http.Request) (int, string) { return 200, `{"ok":true}` })

	unhashableChild := sliceBackedUnhashableCase{
		NewStep("child_get").GET("/child").Validate().AssertEqual("status_code", 200),
	}
	lazySkipped := &panicOnGetStepsCase{}

	parent := &TestCase{
		Config: NewConfig("lazy_parent").SetBaseURL("https://lazy.test"),
		TestSteps: []IStep{
			NewStep("run_unhashable").CallRefCase(unhashableChild),
			NewStep("skip_exploding").CallRefCase(lazySkipped).When(VarNotEmpty("never_defined_var")),
		},
	}
	r := NewRunner(nil).AllowWithoutEnv().WithOutput(&bytes.Buffer{}).WithHTTPClient(client).WithReportFormats(ReportFormatNone)
	if err := r.Run(parent); err != nil {
		t.Fatalf("expected parent with unhashable + skipped sub-cases to pass, got %v", err)
	}
	if lazySkipped.called.Load() {
		t.Fatal("skipped sub-case had GetSteps() called eagerly before When guard")
	}
}

func TestSchemaWideHeterogeneousHighCardinalityDictionary(t *testing.T) {
	// P1-04: Wide heterogeneous high-cardinality dictionaries (500 and 800 outer
	// letter keys, each containing a 1-field object rotating across 200 distinct
	// sub-field names; <= 1,601 input nodes, ~202 output nodes) must infer and
	// MarshalCanonical cleanly without false budget exhaustion.
	alphaWord := func(prefix string, n int) string {
		b := [3]byte{
			byte('a' + (n/676)%26),
			byte('a' + (n/26)%26),
			byte('a' + n%26),
		}
		return prefix + string(b[:])
	}

	for _, outerCount := range []int{300, 500, 800} {
		sample := make(map[string]any, outerCount)
		for i := 0; i < outerCount; i++ {
			outerKey := alphaWord("key", i)
			subKey := alphaWord("sub", i%200)
			sample[outerKey] = map[string]any{subKey: true}
		}
		rs, err := InferResponseSchemaChecked(sample, nil)
		if err != nil {
			t.Fatalf("outerCount=%d InferResponseSchemaChecked failed: %v", outerCount, err)
		}
		raw, err := rs.MarshalCanonical()
		if err != nil {
			t.Fatalf("outerCount=%d MarshalCanonical failed: %v", outerCount, err)
		}
		parsed, err := ParseResponseSchemaBytes(raw)
		if err != nil {
			t.Fatalf("outerCount=%d ParseResponseSchemaBytes failed: %v", outerCount, err)
		}
		if len(parsed.Root.Fields) != 0 || parsed.Root.Values == nil || len(parsed.Root.Values.Fields) != 200 {
			t.Fatalf("outerCount=%d expected pure Values with 200 optional sub-fields, got fields=%d values=%+v",
				outerCount, len(parsed.Root.Fields), parsed.Root.Values)
		}
		for sk, sf := range parsed.Root.Values.Fields {
			if !sf.Optional {
				t.Fatalf("outerCount=%d expected rotating sub-field %q to be optional", outerCount, sk)
			}
		}
	}
}

func TestSchemaUnicodeWhitespaceAndControlCharParity(t *testing.T) {
	// P2-01: docs/fox-case.schema.json and LoadTestCaseFile must identically
	// reject U+3000 ideographic whitespace and control characters in baseline
	// file names, check selectors, and inline schema field names.
	caseSchema, schemaName, err := contracttest.LoadSingleSchema(filepath.Join("..", "docs", "fox-case.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()

	invalidStepValidators := []map[string]any{
		{"schema_drift": map[string]any{"file": "a\u3000.json"}},
		{"schema_match": map[string]any{"check": "\u3000", "file": "a.json"}},
		{"schema_drift": map[string]any{"schema": map[string]any{"type": "object", "fields": map[string]any{"\u3000": map[string]any{"type": "string"}}}}},
		{"schema_drift": map[string]any{"file": "a\u0001.json"}},
	}

	for idx, valItem := range invalidStepValidators {
		doc := map[string]any{
			"config": map[string]any{"name": "p201", "base_url": "https://p201.test"},
			"teststeps": []any{
				map[string]any{
					"name":     "s",
					"request":  map[string]any{"method": "GET", "url": "/x"},
					"validate": []any{valItem},
				},
			},
		}
		rawJSON, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		sErr := caseSchema.ValidateBytes(schemaName, rawJSON)
		p := filepath.Join(dir, fmt.Sprintf("p201_%d.json", idx))
		if err := os.WriteFile(p, rawJSON, 0600); err != nil {
			t.Fatal(err)
		}
		_, lErr := LoadTestCaseFile(p)
		if sErr == nil || lErr == nil {
			t.Fatalf("case #%d (%s) must be rejected by BOTH JSON Schema and Go loader: schemaErr=%v loaderErr=%v",
				idx, string(rawJSON), sErr, lErr)
		}
	}
}

func TestSchemaNewStaticHyphenatedFieldsDistinctWarnings(t *testing.T) {
	// P2-02: Two distinct non-sensitive hyphenated static fields ("feature-one"
	// and "feature-two") must emit two separate new-field warnings even though
	// their external display paths are masked, while repeated array elements
	// still deduplicate cleanly.
	emptyObjBase, err := ParseResponseSchemaBytes([]byte(`{"type":"object"}`))
	if err != nil {
		t.Fatal(err)
	}
	var twoStatic map[string]any
	_ = json.Unmarshal([]byte(`{"feature-one":true,"feature-two":false}`), &twoStatic)
	brk, warns := CompareSchemaDrift("$", emptyObjBase.Root, twoStatic, false)
	if len(brk) != 0 || len(warns) != 2 {
		t.Fatalf("expected 0 breaking and 2 distinct warnings for feature-one & feature-two, got brk=%v warns=%v", brk, warns)
	}

	arrBase, err := ParseResponseSchemaBytes([]byte(`{"type":"array","items":{"type":"object"}}`))
	if err != nil {
		t.Fatal(err)
	}
	var arrRepeated []any
	_ = json.Unmarshal([]byte(`[{"feature-one":true},{"feature-one":false}]`), &arrRepeated)
	brkArr, warnsArr := CompareSchemaDrift("$", arrBase.Root, arrRepeated, false)
	if len(brkArr) != 0 || len(warnsArr) != 1 {
		t.Fatalf("expected array elements with same hyphenated field to deduplicate to 1 warning, got brk=%v warns=%v", brkArr, warnsArr)
	}
}

func TestSchemaMixedCaseParentCreationStableIdentity(t *testing.T) {
	requireSchemaAtomicWriteSupport(t)
	// T01 / P0-01: Mixed-case parent directories created on first write
	// ("MySchemas/a.schema.json" and "a/ABC/Item.schema.json") must produce the
	// exact same canonical baseline identity before and after directory creation,
	// preserving all merged samples across both single-Runner suites and overlapping Runners.
	for _, relTarget := range []string{"MySchemas/a.schema.json", "a/ABC/Item.schema.json"} {
		t.Run(relTarget, func(t *testing.T) {
			dir := t.TempDir()
			client := memJSONClient(func(req *http.Request) (int, string) {
				if req.URL.Path == "/one" {
					return 200, `{"first":true,"common":1}`
				}
				return 200, `{"second":true,"common":2}`
			})
			entries := []CaseEntry{
				{
					ID:      "c1",
					WorkDir: dir,
					Factory: func() ITestCase {
						return &TestCase{
							Config:    NewConfig("c1").SetBaseURL("https://p001.test"),
							TestSteps: []IStep{NewStep("s1").GET("/one").Validate().AssertSchemaDrift("$", relTarget)},
						}
					},
				},
				{
					ID:      "c2",
					WorkDir: dir,
					Factory: func() ITestCase {
						return &TestCase{
							Config:    NewConfig("c2").SetBaseURL("https://p001.test"),
							TestSteps: []IStep{NewStep("s2").GET("/two").Validate().AssertSchemaDrift("$", relTarget)},
						}
					},
				},
			}
			r := NewRunner(nil).AllowWithoutEnv().WithWorkDir(dir).WithConcurrency(2).WithOutput(&bytes.Buffer{}).WithHTTPClient(client).WithReportFormats(ReportFormatNone).WithUpdateSchemas(true)
			if err := r.RunSuite(entries); err != nil {
				t.Fatalf("RunSuite(%s) failed: %v", relTarget, err)
			}
			raw, err := os.ReadFile(filepath.Join(dir, relTarget))
			if err != nil {
				t.Fatal(err)
			}
			parsed, err := ParseResponseSchemaBytes(raw)
			if err != nil {
				t.Fatal(err)
			}
			for _, wantField := range []string{"first", "second", "common"} {
				if parsed.Root.Fields[wantField] == nil {
					t.Fatalf("target %s lost field %q due to identity split:\n%s", relTarget, wantField, string(raw))
				}
			}
			if !parsed.Root.Fields["first"].Optional || !parsed.Root.Fields["second"].Optional || parsed.Root.Fields["common"].Optional {
				t.Fatalf("unexpected optionality on merged baseline %s:\n%s", relTarget, string(raw))
			}
		})
	}
}

func TestSchemaUnicodeEquivalentPathMerge(t *testing.T) {
	requireSchemaAtomicWriteSupport(t)
	// T02 / P0-01: On Unicode normalization-insensitive filesystems (such as macOS APFS/HFS+),
	// NFC and NFD equivalent directory and baseline filenames must share one canonical
	// identity, merging samples and reclassifying secrets without overwriting prior observations.
	dir := t.TempDir()
	nfcDir := filepath.Join(dir, "probe_\u00e9")
	nfdDir := filepath.Join(dir, "probe_e\u0301")
	if err := os.Mkdir(nfcDir, 0700); err != nil {
		t.Fatal(err)
	}
	i1, e1 := os.Lstat(nfcDir)
	i2, e2 := os.Lstat(nfdDir)
	_ = os.Remove(nfcDir)
	if e1 != nil || e2 != nil || !os.SameFile(i1, i2) {
		t.Skip("filesystem is Unicode normalization-sensitive; NFC and NFD are distinct physical files")
	}

	const (
		nfcRel = "Dir\u00e9/caf\u00e9.schema.json"
		nfdRel = "Dire\u0301/cafe\u0301.schema.json"
		secTok = "violet"
	)
	client := memJSONClient(func(req *http.Request) (int, string) {
		if req.URL.Path == "/nfc" {
			return 200, `{"token":"violet","first":true}`
		}
		return 200, `{"user_violet":true,"second":true}`
	})
	entries := []CaseEntry{
		{
			ID:      "nfc_case",
			WorkDir: dir,
			Factory: func() ITestCase {
				return &TestCase{
					Config:    NewConfig("nfc_case").SetBaseURL("https://uni.test"),
					TestSteps: []IStep{NewStep("s1").GET("/nfc").Validate().AssertSchemaDrift("$", nfcRel)},
				}
			},
		},
		{
			ID:      "nfd_case",
			WorkDir: dir,
			Factory: func() ITestCase {
				return &TestCase{
					Config:    NewConfig("nfd_case").SetBaseURL("https://uni.test"),
					TestSteps: []IStep{NewStep("s2").GET("/nfd").Validate().AssertSchemaDrift("$", nfdRel)},
				}
			},
		},
	}
	// Run sequentially in a 1-worker suite so directory creation happens between Case 1 and Case 2.
	r := NewRunner(nil).AllowWithoutEnv().WithWorkDir(dir).WithConcurrency(1).WithRedact(RedactStrict, false).WithOutput(&bytes.Buffer{}).WithHTTPClient(client).WithReportFormats(ReportFormatNone).WithUpdateSchemas(true)
	if err := r.RunSuite(entries); err != nil {
		t.Fatalf("Unicode NFC/NFD suite failed: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, nfcRel))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte(secTok)) {
		t.Fatalf("NFC/NFD alias leaked secret %q into baseline:\n%s", secTok, string(raw))
	}
	parsed, err := ParseResponseSchemaBytes(raw)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Root.Fields["first"] == nil || parsed.Root.Fields["second"] == nil || parsed.Root.Values == nil {
		t.Fatalf("NFC/NFD baseline failed to merge first/second + Values:\n%s", string(raw))
	}
}

func TestSchemaAliasPreservesPriorSecrets(t *testing.T) {
	requireSchemaAtomicWriteSupport(t)
	// T03 / P0-01: Two cases writing to "MySchemas/a.schema.json" (where Case 1 creates
	// "MySchemas" and harvests {"token":"violet","first":true}, and Case 2 observes
	// {"user_violet":true,"second":true}) must share the same secret set so "first" is
	// preserved and "user_violet" is folded into Values rather than written to baseline.
	dir := t.TempDir()
	const relPath = "MySchemas/a.schema.json"
	client := memJSONClient(func(req *http.Request) (int, string) {
		if req.URL.Path == "/c1" {
			return 200, `{"token":"violet","first":true}`
		}
		return 200, `{"user_violet":true,"second":true}`
	})
	entries := []CaseEntry{
		{
			ID:      "case_one",
			WorkDir: dir,
			Factory: func() ITestCase {
				return &TestCase{
					Config:    NewConfig("case_one").SetBaseURL("https://alias.test"),
					TestSteps: []IStep{NewStep("s1").GET("/c1").Validate().AssertSchemaDrift("$", relPath)},
				}
			},
		},
		{
			ID:      "case_two",
			WorkDir: dir,
			Factory: func() ITestCase {
				return &TestCase{
					Config:    NewConfig("case_two").SetBaseURL("https://alias.test"),
					TestSteps: []IStep{NewStep("s2").GET("/c2").Validate().AssertSchemaDrift("$", relPath)},
				}
			},
		},
	}
	r := NewRunner(nil).AllowWithoutEnv().WithWorkDir(dir).WithConcurrency(1).WithRedact(RedactStrict, false).WithOutput(&bytes.Buffer{}).WithHTTPClient(client).WithReportFormats(ReportFormatNone).WithUpdateSchemas(true)
	if err := r.RunSuite(entries); err != nil {
		t.Fatalf("RunSuite failed: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, relPath))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("violet")) || bytes.Contains(raw, []byte("user_violet")) {
		t.Fatalf("baseline leaked user_violet due to directory-creation secret split:\n%s", string(raw))
	}
	parsed, err := ParseResponseSchemaBytes(raw)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Root.Fields["first"] == nil || parsed.Root.Fields["second"] == nil || parsed.Root.Values == nil {
		t.Fatalf("expected first + second + Values in merged baseline:\n%s", string(raw))
	}
}

func TestRedirectRefererQuerySecretRedaction(t *testing.T) {
	requireSchemaAtomicWriteSupport(t)
	// T04 / P0-02: Multi-hop redirect GET /a -> 302 /b?token=violet -> 302 /c -> 200 OK
	// causes Go's net/http client to attach Referer: https://local.test/b?token=violet
	// on the landed GET /c request. Strict report Request.Headers["Referer"], Response.Body,
	// Schema baseline, and fox.safe-report/v1 must all be 100% free of "violet".
	dir := t.TempDir()
	const (
		tok      = "violet"
		baseFile = "schemas/redirect_ref.schema.json"
	)
	client := &http.Client{
		Transport: concRoundTrip(func(req *http.Request) (*http.Response, error) {
			hdr := make(http.Header)
			switch req.URL.Path {
			case "/a":
				hdr.Set("Location", "/b?token="+tok)
				return &http.Response{StatusCode: 302, Proto: "HTTP/1.1", Header: hdr, Body: io.NopCloser(strings.NewReader("")), Request: req}, nil
			case "/b":
				hdr.Set("Location", "/c")
				return &http.Response{StatusCode: 302, Proto: "HTTP/1.1", Header: hdr, Body: io.NopCloser(strings.NewReader("")), Request: req}, nil
			default:
				hdr.Set("Content-Type", "application/json")
				return &http.Response{
					StatusCode: 200,
					Proto:      "HTTP/1.1",
					Header:     hdr,
					Body:       io.NopCloser(strings.NewReader(`{"user_violet":true,"ok":true}`)),
					Request:    req,
				}, nil
			}
		}),
	}
	tc := &TestCase{
		Config: NewConfig("redirect_referer").SetBaseURL("https://local.test"),
		TestSteps: []IStep{
			NewStep("chain").GET("/a").Validate().
				AssertEqual("status_code", 200).
				AssertSchemaDrift("$", baseFile),
		},
	}
	var logBuf bytes.Buffer
	r := NewRunner(nil).AllowWithoutEnv().WithWorkDir(dir).WithRedact(RedactStrict, false).WithOutput(&logBuf).WithHTTPClient(client).WithReportFormats(ReportFormatNone).WithUpdateSchemas(true)
	if err := r.Run(tc); err != nil {
		t.Fatalf("redirect referer run failed: %v", err)
	}

	baseBytes, err := os.ReadFile(filepath.Join(dir, baseFile))
	if err != nil {
		t.Fatal(err)
	}
	repJSON, err := r.LastReport().MarshalJSONBytes()
	if err != nil {
		t.Fatal(err)
	}
	safeBytes, err := r.LastReport().MarshalSafeReportV1(SafeReportOptions{EnvironmentID: "sit"})
	if err != nil {
		t.Fatal(err)
	}
	for name, blob := range map[string][]byte{
		"schema_baseline": baseBytes,
		"fox_report_json": repJSON,
		"safe_report_v1":  safeBytes,
		"console_log":     logBuf.Bytes(),
	} {
		if bytes.Contains(blob, []byte(tok)) {
			t.Fatalf("%s leaked redirect Referer secret %q:\n%s", name, tok, string(blob))
		}
	}

	// Unparseable URL header value must fail closed by masking the entire header value.
	red := NewRedactor(RedactStrict, false)
	sanitizedHdr := red.RedactHeaderMap(map[string]string{
		"Referer":  "http://[::1/b?token=" + tok,
		"Location": "user:" + tok + "@host/path",
		"Refresh":  "not-a-valid-refresh; url=/b?token=" + tok,
	})
	for hk, hv := range sanitizedHdr {
		if strings.Contains(hv, tok) || !strings.HasPrefix(hv, "[REDACTED len=") {
			t.Fatalf("unparseable URL header %s failed to mask entire value: %q", hk, hv)
		}
	}
}

func TestNoFollowRedirectLocationSecretHarvest(t *testing.T) {
	requireSchemaAtomicWriteSupport(t)
	// T05 / P0-02: Both FollowRedirects(false) and custom CheckRedirect returning
	// http.ErrUseLastResponse must harvest sensitive Location query/userinfo tokens
	// on the 302 response so neither Schema baseline nor Safe Report leaks the secret.
	const tok = "violet"
	mkTransport := func() http.RoundTripper {
		return concRoundTrip(func(req *http.Request) (*http.Response, error) {
			hdr := make(http.Header)
			hdr.Set("Location", "/callback?token="+tok)
			hdr.Set("Content-Type", "application/json")
			return &http.Response{
				StatusCode: 302,
				Proto:      "HTTP/1.1",
				Header:     hdr,
				Body:       io.NopCloser(strings.NewReader(`{"user_violet":true}`)),
				Request:    req,
			}, nil
		})
	}

	t.Run("FollowRedirects_false", func(t *testing.T) {
		dir := t.TempDir()
		baseFile := "schemas/nofollow.schema.json"
		tc := &TestCase{
			Config: NewConfig("nofollow").SetBaseURL("https://local.test"),
			TestSteps: []IStep{
				NewStep("hop").GET("/login").FollowRedirects(false).Validate().
					AssertEqual("status_code", 302).
					AssertSchemaDrift("$", baseFile),
			},
		}
		r := NewRunner(nil).AllowWithoutEnv().WithWorkDir(dir).WithRedact(RedactStrict, false).WithOutput(&bytes.Buffer{}).WithHTTPClient(&http.Client{Transport: mkTransport()}).WithReportFormats(ReportFormatNone).WithUpdateSchemas(true)
		if err := r.Run(tc); err != nil {
			t.Fatalf("FollowRedirects(false) run failed: %v", err)
		}
		baseBytes, _ := os.ReadFile(filepath.Join(dir, baseFile))
		repJSON, _ := r.LastReport().MarshalJSONBytes()
		safeBytes, err := r.LastReport().MarshalSafeReportV1(SafeReportOptions{EnvironmentID: "sit"})
		if err != nil {
			t.Fatal(err)
		}
		for name, blob := range map[string][]byte{"baseline": baseBytes, "report": repJSON, "safe": safeBytes} {
			if bytes.Contains(blob, []byte(tok)) {
				t.Fatalf("FollowRedirects(false) %s leaked %q:\n%s", name, tok, string(blob))
			}
		}
	})

	t.Run("ErrUseLastResponse", func(t *testing.T) {
		dir := t.TempDir()
		baseFile := "schemas/uselast.schema.json"
		customClient := &http.Client{
			Transport: mkTransport(),
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
		tc := &TestCase{
			Config: NewConfig("uselast").SetBaseURL("https://local.test"),
			TestSteps: []IStep{
				NewStep("hop").GET("/login").Validate().
					AssertEqual("status_code", 302).
					AssertSchemaDrift("$", baseFile),
			},
		}
		r := NewRunner(nil).AllowWithoutEnv().WithWorkDir(dir).WithRedact(RedactStrict, false).WithOutput(&bytes.Buffer{}).WithHTTPClient(customClient).WithReportFormats(ReportFormatNone).WithUpdateSchemas(true)
		if err := r.Run(tc); err != nil {
			t.Fatalf("ErrUseLastResponse run failed: %v", err)
		}
		baseBytes, _ := os.ReadFile(filepath.Join(dir, baseFile))
		repJSON, _ := r.LastReport().MarshalJSONBytes()
		safeBytes, err := r.LastReport().MarshalSafeReportV1(SafeReportOptions{EnvironmentID: "sit"})
		if err != nil {
			t.Fatal(err)
		}
		for name, blob := range map[string][]byte{"baseline": baseBytes, "report": repJSON, "safe": safeBytes} {
			if bytes.Contains(blob, []byte(tok)) {
				t.Fatalf("ErrUseLastResponse %s leaked %q:\n%s", name, tok, string(blob))
			}
		}
	})
}

func TestSchemaRawMultipartSensitiveFields(t *testing.T) {
	requireSchemaAtomicWriteSupport(t)
	// T09 / P0-04: Raw multipart/form-data submitted via WithBody must harvest
	// sensitive text fields (skipping binary file payloads) and protect Schema
	// baselines, Strict request/response bodies, and Safe Report; malformed or
	// missing-boundary raw multipart requests must fail closed.
	const (
		tok      = "violet"
		fileTok  = "benign_file_payload_not_secret"
		boundary = "FoxRawBoundary9988"
	)
	rawMultipart := strings.Join([]string{
		"--" + boundary,
		`Content-Disposition: form-data; name="password"`,
		"",
		tok,
		"--" + boundary,
		`Content-Disposition: form-data; name="attachment"; filename="blob.bin"`,
		"Content-Type: application/octet-stream",
		"",
		fileTok + "\xff\x00\xfe",
		"--" + boundary + "--",
		"",
	}, "\r\n")

	client := memJSONClient(func(req *http.Request) (int, string) {
		return 200, `{"user_violet":true,"benign_file_payload_not_secret":true}`
	})

	dir := t.TempDir()
	baseFile := "schemas/raw_mp.schema.json"
	tc := &TestCase{
		Config: NewConfig("raw_mp").SetBaseURL("https://mp.test"),
		TestSteps: []IStep{
			NewStep("submit").POST("/upload").
				WithBody([]byte(rawMultipart), "multipart/form-data; boundary="+boundary).
				Validate().AssertSchemaDrift("$", baseFile),
		},
	}
	r := NewRunner(nil).AllowWithoutEnv().WithWorkDir(dir).WithRedact(RedactStrict, false).WithOutput(&bytes.Buffer{}).WithHTTPClient(client).WithReportFormats(ReportFormatNone).WithUpdateSchemas(true)
	if err := r.Run(tc); err != nil {
		t.Fatalf("raw multipart run failed: %v", err)
	}
	baseBytes, err := os.ReadFile(filepath.Join(dir, baseFile))
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseResponseSchemaBytes(baseBytes)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Root.Fields[fileTok] == nil || parsed.Root.Values == nil {
		t.Fatalf("expected file content not to be harvested as secret while user_violet folds into Values:\n%s", string(baseBytes))
	}
	repJSON, _ := r.LastReport().MarshalJSONBytes()
	safeBytes, err := r.LastReport().MarshalSafeReportV1(SafeReportOptions{EnvironmentID: "sit"})
	if err != nil {
		t.Fatal(err)
	}
	for name, blob := range map[string][]byte{"baseline": baseBytes, "report": repJSON, "safe": safeBytes} {
		if bytes.Contains(blob, []byte(tok)) {
			t.Fatalf("raw multipart %s leaked %q:\n%s", name, tok, string(blob))
		}
	}

	// Structured WithUpload control path
	dirStruct := t.TempDir()
	structBase := "schemas/struct_mp.schema.json"
	tcStruct := &TestCase{
		Config: NewConfig("struct_mp").SetBaseURL("https://mp.test"),
		TestSteps: []IStep{
			NewStep("submit_struct").POST("/upload").
				WithForm(map[string]any{"password": tok}).
				WithUploadBytes("attachment", "blob.bin", "application/octet-stream", []byte(fileTok)).
				Validate().AssertSchemaDrift("$", structBase),
		},
	}
	rStruct := NewRunner(nil).AllowWithoutEnv().WithWorkDir(dirStruct).WithRedact(RedactStrict, false).WithOutput(&bytes.Buffer{}).WithHTTPClient(client).WithReportFormats(ReportFormatNone).WithUpdateSchemas(true)
	if err := rStruct.Run(tcStruct); err != nil {
		t.Fatalf("structured multipart run failed: %v", err)
	}
	structBytes, _ := os.ReadFile(filepath.Join(dirStruct, structBase))
	structSafe, _ := rStruct.LastReport().MarshalSafeReportV1(SafeReportOptions{EnvironmentID: "sit"})
	if bytes.Contains(structBytes, []byte(tok)) || bytes.Contains(structSafe, []byte(tok)) {
		t.Fatalf("structured multipart leaked %q", tok)
	}

	// Fail-closed on missing boundary or truncated raw multipart body
	for label, badReq := range map[string]struct {
		ct   string
		body string
	}{
		"missing_boundary": {"multipart/form-data", rawMultipart},
		"truncated_body":   {"multipart/form-data; boundary=" + boundary, "--" + boundary + "\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\n" + tok},
	} {
		badDir := t.TempDir()
		badBase := "schemas/bad_" + label + ".schema.json"
		badTC := &TestCase{
			Config: NewConfig(label).SetBaseURL("https://mp.test"),
			TestSteps: []IStep{
				NewStep("bad").POST("/upload").WithBody([]byte(badReq.body), badReq.ct).
					Validate().AssertSchemaDrift("$", badBase),
			},
		}
		rBad := NewRunner(nil).AllowWithoutEnv().WithWorkDir(badDir).WithRedact(RedactStrict, false).WithOutput(&bytes.Buffer{}).WithHTTPClient(client).WithReportFormats(ReportFormatNone).WithUpdateSchemas(true)
		if err := rBad.Run(badTC); err == nil {
			t.Fatalf("%s: expected fail-closed error when updating schema on unparseable raw multipart", label)
		}
		if _, statErr := os.Stat(filepath.Join(badDir, badBase)); !os.IsNotExist(statErr) {
			t.Fatalf("%s: must not write baseline file when raw multipart fails closed", label)
		}
		badSafe, sErr := rBad.LastReport().MarshalSafeReportV1(SafeReportOptions{EnvironmentID: "sit"})
		if sErr != nil {
			t.Fatal(sErr)
		}
		if bytes.Contains(badSafe, []byte(tok)) {
			t.Fatalf("%s: Safe Report leaked %q on malformed raw multipart:\n%s", label, tok, string(badSafe))
		}
	}
}

func TestSchemaAssertionDescriptionRedaction(t *testing.T) {
	// T10 / P0-05: Custom assertion descriptions containing a short harvested
	// token ("account violet") must be sanitized across AssertionRecord.Description,
	// Field, Actual, Expected, Message, console logs, returned error, RunReport,
	// JUnit XML, and fox.safe-report/v1.
	const tok = "violet"
	client := memJSONClient(func(req *http.Request) (int, string) {
		return 200, `{"token":"violet","users":{"violet":123}}`
	})
	inlineBase, err := ParseResponseSchemaBytes([]byte(`{"type":"boolean"}`))
	if err != nil {
		t.Fatal(err)
	}
	tc := &TestCase{
		Config: NewConfig("desc_redact").SetBaseURL("https://assert.test"),
		TestSteps: []IStep{
			NewStep("check").GET("/u").Validate().
				AssertSchemaDriftInline("$.users.violet", inlineBase, false, "account violet").
				AssertEqual("$.users.violet", "violet", "equal check violet"),
		},
	}
	var logBuf bytes.Buffer
	r := NewRunner(nil).AllowWithoutEnv().WithRedact(RedactStrict, false).WithOutput(&logBuf).WithHTTPClient(client).WithReportFormats(ReportFormatNone)
	runErr := r.Run(tc)
	if runErr == nil {
		t.Fatal("expected schema_drift type mismatch error")
	}
	if strings.Contains(runErr.Error(), tok) {
		t.Fatalf("returned error leaked %q: %v", tok, runErr)
	}
	if strings.Contains(logBuf.String(), tok) {
		t.Fatalf("console log leaked %q:\n%s", tok, logBuf.String())
	}
	for idx, ar := range r.LastReport().Cases[0].Steps[0].Assertions {
		for fieldName, text := range map[string]string{
			"Description": ar.Description,
			"Field":       ar.Field,
			"Actual":      fmt.Sprint(ar.Actual),
			"Expected":    fmt.Sprint(ar.Expected),
			"Message":     ar.Message,
		} {
			if strings.Contains(text, tok) {
				t.Fatalf("AssertionRecord[%d].%s leaked %q: %q", idx, fieldName, tok, text)
			}
		}
	}
	repJSON, _ := r.LastReport().MarshalJSONBytes()
	junitXML, _ := r.LastReport().MarshalJUnitXML()
	safeBytes, err := r.LastReport().MarshalSafeReportV1(SafeReportOptions{EnvironmentID: "sit"})
	if err != nil {
		t.Fatal(err)
	}
	for name, blob := range map[string][]byte{"json": repJSON, "junit": junitXML, "safe": safeBytes} {
		if bytes.Contains(blob, []byte(tok)) {
			t.Fatalf("%s report leaked %q:\n%s", name, tok, string(blob))
		}
	}
}

func TestSchemaSelectorCompositeSecretRedaction(t *testing.T) {
	// T11 / P0-05: Secrets containing path delimiters (dots "amber.sky", brackets
	// "amber[0]", quotes "amber'sky") used inside JSONPath/GJSON selectors must be
	// matched as intact secrets prior to path segmentation so Field, Actual,
	// Expected, Message, Description, returned error, and Safe Report never leak them.
	for _, secret := range []string{"amber.sky", "amber[0]", "amber'sky"} {
		t.Run(secret, func(t *testing.T) {
			payload, _ := json.Marshal(map[string]any{
				"token": secret,
				"users": map[string]any{
					secret: 99,
				},
			})
			client := memJSONClient(func(req *http.Request) (int, string) {
				return 200, string(payload)
			})
			inlineBase, err := ParseResponseSchemaBytes([]byte(`{"type":"string"}`))
			if err != nil {
				t.Fatal(err)
			}
			selector := "$.users." + secret
			if strings.Contains(secret, "'") {
				selector = fmt.Sprintf(`$["users"][%q]`, secret)
			}
			tc := &TestCase{
				Config: NewConfig("delim_sec").SetBaseURL("https://delim.test"),
				TestSteps: []IStep{
					NewStep("s").GET("/u").Validate().
						AssertSchemaDriftInline(selector, inlineBase, false),
				},
			}
			var logBuf bytes.Buffer
			r := NewRunner(nil).AllowWithoutEnv().WithRedact(RedactStrict, false).WithOutput(&logBuf).WithHTTPClient(client).WithReportFormats(ReportFormatNone)
			runErr := r.Run(tc)
			if runErr == nil {
				t.Fatal("expected assertion failure")
			}
			if strings.Contains(runErr.Error(), secret) {
				t.Fatalf("returned error leaked %q: %v", secret, runErr)
			}
			ar := r.LastReport().Cases[0].Steps[0].Assertions[0]
			for fieldName, text := range map[string]string{
				"Description": ar.Description,
				"Field":       ar.Field,
				"Actual":      fmt.Sprint(ar.Actual),
				"Expected":    fmt.Sprint(ar.Expected),
				"Message":     ar.Message,
			} {
				if strings.Contains(text, secret) {
					t.Fatalf("AssertionRecord.%s leaked %q: %q", fieldName, secret, text)
				}
			}
			repJSON, _ := r.LastReport().MarshalJSONBytes()
			safeBytes, err := r.LastReport().MarshalSafeReportV1(SafeReportOptions{EnvironmentID: "sit"})
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(repJSON, []byte(secret)) || bytes.Contains(safeBytes, []byte(secret)) || bytes.Contains(logBuf.Bytes(), []byte(secret)) {
				t.Fatalf("output carrier leaked delimiter secret %q", secret)
			}
		})
	}
}

func TestStrictCredentialContainingAsterisks(t *testing.T) {
	requireSchemaAtomicWriteSupport(t)
	// T12 / P0-06: Real credentials containing consecutive asterisks ("ki****wi"
	// and "******") must never be misclassified as already-masked placeholders.
	for idx, cred := range []string{"ki****wi", "******"} {
		dir := t.TempDir()
		baseFile := fmt.Sprintf("schemas/stars_%d.schema.json", idx)
		payload, _ := json.Marshal(map[string]any{
			"token": cred,
			"users": map[string]any{
				cred: true,
			},
		})
		client := memJSONClient(func(req *http.Request) (int, string) {
			return 200, string(payload)
		})
		tc := &TestCase{
			Config: NewConfig("stars").SetBaseURL("https://stars.test"),
			TestSteps: []IStep{
				NewStep("s").GET("/auth").Validate().AssertSchemaDrift("$", baseFile),
			},
		}
		r := NewRunner(nil).AllowWithoutEnv().WithWorkDir(dir).WithRedact(RedactStrict, false).WithOutput(&bytes.Buffer{}).WithHTTPClient(client).WithReportFormats(ReportFormatNone).WithUpdateSchemas(true)
		if err := r.Run(tc); err != nil {
			t.Fatalf("cred %q run failed: %v", cred, err)
		}
		baseBytes, _ := os.ReadFile(filepath.Join(dir, baseFile))
		repJSON, _ := r.LastReport().MarshalJSONBytes()
		safeBytes, err := r.LastReport().MarshalSafeReportV1(SafeReportOptions{EnvironmentID: "sit"})
		if err != nil {
			t.Fatal(err)
		}
		for name, blob := range map[string][]byte{"baseline": baseBytes, "report": repJSON, "safe": safeBytes} {
			if bytes.Contains(blob, []byte(cred)) {
				t.Fatalf("cred %q leaked in %s:\n%s", cred, name, string(blob))
			}
		}
	}
}

type lazyBrokenAIChildCase struct {
	called atomic.Bool
}

func (c *lazyBrokenAIChildCase) GetConfig() *Config {
	return NewConfig("lazy_broken_ai_child")
}

func (c *lazyBrokenAIChildCase) GetSteps() []IStep {
	c.called.Store(true)
	panic("lazy child GetSteps() called prematurely before runtime When condition passed")
}

type lazyMissingAIKeyChildCase struct {
	called atomic.Bool
}

func (c *lazyMissingAIKeyChildCase) GetConfig() *Config {
	return NewConfig("lazy_missing_ai_key")
}

func (c *lazyMissingAIKeyChildCase) GetSteps() []IStep {
	c.called.Store(true)
	return []IStep{
		NewStep("ai_eval").UseAI("unconfigured_provider").POST("").WithAIJSON(AIJudge{
			Question: "q",
			Actual:   "a",
		}).Validate().AssertAIScore(85),
	}
}

func TestRefCaseRuntimeWhenLazyGetSteps(t *testing.T) {
	// T13 / P1-01: Sub-case GetSteps() must NOT be called during preflight when
	// the CallRefCase step's When condition depends on runtime extractions,
	// runtime parameter rows, setup hooks, dynamic steps, or nested sub-cases;
	// and when the runtime When condition DOES pass, AI Provider preflight must
	// still fail fast with ErrConfig before sending child HTTP requests.
	t.Run("preceding_extraction_skips_lazy_child", func(t *testing.T) {
		var reqCount atomic.Int32
		client := memJSONClient(func(req *http.Request) (int, string) {
			reqCount.Add(1)
			return 200, `{"flag":"no"}`
		})
		child := &lazyBrokenAIChildCase{}
		nestedWrapper := &TestCase{
			Config: NewConfig("nested_wrapper"),
			TestSteps: []IStep{
				NewStep("nested_second").CallRefCase(child).When(VarEmpty("flag")),
			},
		}
		tc := &TestCase{
			Config: NewConfig("runtime_when").SetBaseURL("https://lazy.test"),
			TestSteps: []IStep{
				NewStep("first").GET("/a").Extract().WithJSONPath("$.flag", "flag"),
				NewStep("second").CallRefCase(child).When(VarEmpty("flag")),
				NewStep("third_nested").CallRefCase(nestedWrapper),
			},
		}
		r := NewRunner(nil).AllowWithoutEnv().WithOutput(&bytes.Buffer{}).WithHTTPClient(client).WithReportFormats(ReportFormatNone)
		if err := r.Run(tc); err != nil {
			t.Fatalf("expected runtime When skip to succeed, got %v", err)
		}
		if reqCount.Load() != 1 {
			t.Fatalf("expected 1 HTTP request, got %d", reqCount.Load())
		}
		if child.called.Load() {
			t.Fatal("lazy child GetSteps() was called despite runtime When skipping step")
		}
		if st := r.LastReport().Cases[0].Steps[1].State; st != "skipped" {
			t.Fatalf("expected second step state=skipped, got %q", st)
		}
	})

	t.Run("setup_hook_and_dynamic_steps_defer_preflight", func(t *testing.T) {
		client := memJSONClient(func(req *http.Request) (int, string) { return 200, `{"ok":true}` })
		child := &lazyBrokenAIChildCase{}
		tc := &TestCase{
			Config: NewConfig("hook_when").SetBaseURL("https://lazy.test"),
			TestSteps: []IStep{
				NewStep("hook_step").GET("/a").SetupHook(func(ctx *HookContext) error {
					ctx.SetSessionVar("hookFlag", "present")
					return nil
				}),
				NewStep("after_hook").CallRefCase(child).When(VarEmpty("hookFlag")),
				NewStep("dyn").DynamicSteps(func(ctx *DynamicContext) ([]IStep, error) {
					return []IStep{
						NewStep("dyn_skip").CallRefCase(child).When(VarEmpty("hookFlag")),
					}, nil
				}),
			},
		}
		r := NewRunner(nil).AllowWithoutEnv().WithOutput(&bytes.Buffer{}).WithHTTPClient(client).WithReportFormats(ReportFormatNone)
		if err := r.Run(tc); err != nil {
			t.Fatalf("expected hook/dynamic When skip to succeed, got %v", err)
		}
		if child.called.Load() {
			t.Fatal("lazy child GetSteps() called prematurely across hook/dynamic steps")
		}
	})

	t.Run("runtime_admitted_subcase_still_validates_ai_provider_config", func(t *testing.T) {
		var reqCount atomic.Int32
		client := memJSONClient(func(req *http.Request) (int, string) {
			reqCount.Add(1)
			return 200, `{"flag":""}`
		})
		aiChild := &lazyMissingAIKeyChildCase{}
		tc := &TestCase{
			Config: NewConfig("runtime_admit_ai").SetBaseURL("https://lazy.test").WithAIEnabled(true),
			TestSteps: []IStep{
				NewStep("first").GET("/a").Extract().WithJSONPath("$.flag", "flag"),
				NewStep("second").CallRefCase(aiChild).When(VarEmpty("flag")),
			},
		}
		r := NewRunner(nil).AllowWithoutEnv().WithOutput(&bytes.Buffer{}).WithHTTPClient(client).WithReportFormats(ReportFormatNone)
		err := r.Run(tc)
		if err == nil || KindOf(err) != ErrConfig {
			t.Fatalf("expected ErrConfig from admitted AI child preflight, got %v (kind=%v)", err, KindOf(err))
		}
		if !aiChild.called.Load() {
			t.Fatal("expected admitted sub-case GetSteps() to run once When evaluated true")
		}
		if reqCount.Load() != 1 {
			t.Fatalf("expected only step 1 HTTP request (0 child HTTP requests), got %d", reqCount.Load())
		}
	})
}

func TestSchemaWideNumericDynamicDictionary(t *testing.T) {
	// T14 / P1-02: Wide dictionaries of 800, 1,500, and 2,000 dynamic outer keys
	// (numeric IDs, UUIDs, and harvested sensitive keys) as well as 2,000-element
	// object arrays rotating across 200 sub-fields must infer in linear time
	// without tripping maxSchemaVisitOps (250,000).
	subName := func(i int) string {
		n := i % 200
		return fmt.Sprintf("sub_%c%c%c", 'a'+(n/676)%26, 'a'+(n/26)%26, 'a'+n%26)
	}

	for _, count := range []int{800, 1500, 2000} {
		numDict := make(map[string]any, count)
		uuidDict := make(map[string]any, count)
		secDict := make(map[string]any, count)
		objArr := make([]any, count)
		for i := 0; i < count; i++ {
			entry := map[string]any{subName(i): true}
			numDict[strconv.Itoa(10000+i)] = entry
			uuidDict[fmt.Sprintf("01234567-89ab-4cde-8f01-%012d", i)] = entry
			secDict[fmt.Sprintf("acct_violet_%04d", i)] = entry
			objArr[i] = entry
		}

		for kind, payload := range map[string]any{
			"numeric_dict":   numDict,
			"uuid_dict":      uuidDict,
			"sensitive_dict": secDict,
		} {
			rs, err := InferResponseSchemaChecked(payload, map[string]bool{"violet": true})
			if err != nil {
				t.Fatalf("count=%d %s inference failed: %v", count, kind, err)
			}
			raw, err := rs.MarshalCanonical()
			if err != nil {
				t.Fatalf("count=%d %s MarshalCanonical failed: %v", count, kind, err)
			}
			parsed, err := ParseResponseSchemaBytes(raw)
			if err != nil {
				t.Fatal(err)
			}
			if len(parsed.Root.Fields) != 0 || parsed.Root.Values == nil || len(parsed.Root.Values.Fields) != 200 {
				t.Fatalf("count=%d %s expected 200 sub-fields under Values, got fields=%d values=%+v",
					count, kind, len(parsed.Root.Fields), parsed.Root.Values)
			}
			for sk, sf := range parsed.Root.Values.Fields {
				if !sf.Optional {
					t.Fatalf("count=%d %s expected sub-field %q to be optional", count, kind, sk)
				}
			}
		}

		rsArr, err := InferResponseSchemaChecked(objArr, nil)
		if err != nil {
			t.Fatalf("count=%d object_array inference failed: %v", count, err)
		}
		if rsArr.Root.Items == nil || len(rsArr.Root.Items.Fields) != 200 {
			t.Fatalf("count=%d object_array expected 200 item fields, got %+v", count, rsArr.Root.Items)
		}
	}
}

func TestSchemaUnicodeNELParity(t *testing.T) {
	// T16 / P2-01: Shared bidirectional table testing Unicode U+0085 (NEL) at
	// start, middle, and end of baseline file paths, check selectors (both array
	// and object syntax), and inline schema fields keys — verifying Go loader,
	// Go builder validation, and docs/fox-case.schema.json reject every case identically.
	caseSchema, schemaName, err := contracttest.LoadSingleSchema(filepath.Join("..", "docs", "fox-case.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()

	nelCases := []struct {
		name string
		val  map[string]any
	}{
		{"file_middle", map[string]any{"schema_drift": map[string]any{"file": "schemas/a\u0085b.json"}}},
		{"file_start", map[string]any{"schema_drift": map[string]any{"file": "\u0085schemas/ab.json"}}},
		{"file_end", map[string]any{"schema_drift": map[string]any{"file": "schemas/ab.json\u0085"}}},
		{"check_obj_middle", map[string]any{"schema_drift": map[string]any{"check": "$.a\u0085b", "file": "schemas/ab.json"}}},
		{"check_obj_start", map[string]any{"schema_drift": map[string]any{"check": "\u0085$.ab", "file": "schemas/ab.json"}}},
		{"check_obj_end", map[string]any{"schema_drift": map[string]any{"check": "$.ab\u0085", "file": "schemas/ab.json"}}},
		{"check_arr_middle", map[string]any{"schema_drift": []any{"$.a\u0085b", "schemas/ab.json"}}},
		{"check_arr_start", map[string]any{"schema_drift": []any{"\u0085$.ab", "schemas/ab.json"}}},
		{"check_arr_end", map[string]any{"schema_drift": []any{"$.ab\u0085", "schemas/ab.json"}}},
		{"fields_middle", map[string]any{"schema_drift": map[string]any{"schema": map[string]any{"type": "object", "fields": map[string]any{"a\u0085b": map[string]any{"type": "string"}}}}}},
		{"fields_start", map[string]any{"schema_drift": map[string]any{"schema": map[string]any{"type": "object", "fields": map[string]any{"\u0085ab": map[string]any{"type": "string"}}}}}},
		{"fields_end", map[string]any{"schema_drift": map[string]any{"schema": map[string]any{"type": "object", "fields": map[string]any{"ab\u0085": map[string]any{"type": "string"}}}}}},
	}

	for idx, tc := range nelCases {
		doc := map[string]any{
			"config": map[string]any{"name": "nel_" + tc.name, "base_url": "https://nel.test"},
			"teststeps": []any{
				map[string]any{
					"name":     "s",
					"request":  map[string]any{"method": "GET", "url": "/x"},
					"validate": []any{tc.val},
				},
			},
		}
		rawJSON, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		sErr := caseSchema.ValidateBytes(schemaName, rawJSON)
		p := filepath.Join(dir, fmt.Sprintf("nel_%02d_%s.json", idx, tc.name))
		if err := os.WriteFile(p, rawJSON, 0600); err != nil {
			t.Fatal(err)
		}
		_, lErr := LoadTestCaseFile(p)
		if sErr == nil || lErr == nil {
			t.Fatalf("NEL case %s must be rejected by BOTH JSON Schema and Go loader: schemaErr=%v loaderErr=%v",
				tc.name, sErr, lErr)
		}
	}
}

func TestStructuredMultipartSummaryPreservedAndNestedSecretsProtected(t *testing.T) {
	// SCHEMA-P0-01: Structured multipart requests (WithMultipartField / WithUploadBytes)
	// must preserve their human-readable summary in StepReport.Request.Body (never wiped
	// to ""), strip absolute upload paths, harvest nested JSON secrets inside non-sensitive
	// fields, and scrub sensitive/identity field names, values, and filenames across
	// schema baselines, Request.Body, MultipartFields, MultipartCurl, JUnit, HTML, and SafeReport v1.
	const (
		uidSec  = "violet"
		jsonSec = "cobalt"
		keySec  = "indigo"
	)
	client := memJSONClient(func(req *http.Request) (int, string) {
		return 200, fmt.Sprintf(`{"token":%q,"user_%s":true,"pwd_%s":true,"file_%s":true}`, keySec, uidSec, jsonSec, keySec)
	})
	dir := t.TempDir()
	reportDir := filepath.Join(dir, "reports")
	baseRel := "schemas/mp_struct.schema.json"

	step := NewStep("upload_profile").
		POST("/upload").
		WithFormField("uid", uidSec).
		WithFormField("metadata", fmt.Sprintf(`{"password":%q,"note":"ok"}`, jsonSec)).
		WithFormField("tag_"+keySec, "non_secret_tag").
		WithUploadBytes("doc_"+keySec, "/private/abs/dir/report_"+uidSec+".txt", "text/plain", []byte("file-payload"))
	if rootfile.SupportsAtomicWrite {
		step.Validate().AssertSchemaDrift("$", baseRel)
	} else {
		step.Validate().AssertEqual("status_code", 200)
	}

	tc := &TestCase{
		Config:    NewConfig("mp_struct").WithID("mp_struct").SetBaseURL("https://mpstruct.test"),
		TestSteps: []IStep{step},
	}
	r := NewRunner(nil).
		AllowWithoutEnv().
		WithWorkDir(dir).
		WithReportDir(reportDir).
		WithReportFormats(ReportFormatAll).
		WithRedact(RedactStrict, true).
		WithOutput(&bytes.Buffer{}).
		WithHTTPClient(client).
		WithUpdateSchemas(rootfile.SupportsAtomicWrite)
	if err := r.Run(tc); err != nil {
		t.Fatalf("structured multipart run failed: %v", err)
	}

	reqRep := r.LastReport().Cases[0].Steps[0].Request
	if reqRep == nil || !strings.HasPrefix(reqRep.Body, "[multipart/form-data;") || !strings.Contains(reqRep.Body, "-- field ") || !strings.Contains(reqRep.Body, "-- file") {
		t.Fatalf("structured multipart summary was lost or corrupted in Request.Body:\n%q", reqRep.Body)
	}
	if strings.Contains(reqRep.Body, "/private/abs/dir") {
		t.Fatalf("Request.Body leaked absolute upload path:\n%s", reqRep.Body)
	}

	secrets := []string{uidSec, jsonSec, keySec, "/private/abs/dir"}
	if rootfile.SupportsAtomicWrite {
		baseBytes, err := os.ReadFile(filepath.Join(dir, baseRel))
		if err != nil {
			t.Fatal(err)
		}
		for _, sec := range secrets {
			if bytes.Contains(baseBytes, []byte(sec)) {
				t.Fatalf("schema baseline leaked structured multipart secret %q:\n%s", sec, string(baseBytes))
			}
		}
	}
	_ = filepath.WalkDir(reportDir, func(path string, d os.DirEntry, wErr error) error {
		if wErr != nil || d.IsDir() {
			return wErr
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, sec := range secrets {
			if bytes.Contains(raw, []byte(sec)) {
				t.Fatalf("report %s leaked structured multipart secret %q:\n%s", filepath.Base(path), sec, string(raw))
			}
		}
		return nil
	})
}

func TestOfflineReportLoopExchangesAndForgedStrictRedaction(t *testing.T) {
	// SCHEMA-P0-02: Offline rendering (MarshalSafeReportV1 / MarshalHTML / MarshalJUnitXML)
	// must harvest secrets that appeared only in non-final polling LoopExchanges AND must
	// not blindly trust a pre-marked/forged RedactMode: "strict" on deserialized reports.
	const pollSecret = "violet"
	pollBodyJSON, _ := json.Marshal(fmt.Sprintf(`{"token":%q}`, pollSecret))
	finalBodyJSON, _ := json.Marshal(fmt.Sprintf(`{"user_%s":true}`, pollSecret))
	forgedJSON := fmt.Sprintf(`{
		"runId": "forged-run-1",
		"env": "sit",
		"redactMode": "strict",
		"redactPii": true,
		"success": true,
		"cases": [{
			"id": "poll_case",
			"name": "poll_case",
			"state": "passed",
			"redactMode": "strict",
			"redactPii": true,
			"startedAtMs": 1000,
			"endedAtMs": 1010,
			"steps": [{
				"stepId": "step-1",
				"name": "poll_status",
				"type": "request",
				"state": "passed",
				"startedAtMs": 1000,
				"endedAtMs": 1010,
				"loopExchanges": [{
					"iteration": 1,
					"request": {"method": "GET", "url": "https://poll.test/job", "wrote": true},
					"response": {"statusCode": 202, "headers": {"Content-Type": ["application/json"]}, "body": %s}
				}],
				"request": {"method": "GET", "url": "https://poll.test/job", "wrote": true},
				"response": {"statusCode": 200, "headers": {"Content-Type": ["application/json"]}, "body": %s}
			}]
		}]
	}`, string(pollBodyJSON), string(finalBodyJSON))

	var rep RunReport
	if err := json.Unmarshal([]byte(forgedJSON), &rep); err != nil {
		t.Fatal(err)
	}

	safeBytes, err := rep.MarshalSafeReportV1(SafeReportOptions{EnvironmentID: "sit", Redactor: NewRedactor(RedactStrict, true)})
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(safeBytes, []byte(pollSecret)) {
		t.Fatalf("SafeReportV1 leaked LoopExchanges secret %q on forged strict report:\n%s", pollSecret, string(safeBytes))
	}

	htmlBytes, err := rep.MarshalHTMLWithOptions(SafeReportOptions{EnvironmentID: "sit", Redactor: NewRedactor(RedactStrict, true)})
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(htmlBytes, []byte(pollSecret)) {
		t.Fatalf("HTML report leaked LoopExchanges secret %q on forged strict report", pollSecret)
	}

	junitBytes, err := rep.MarshalJUnitXMLWithOptions(JUnitReportOptions{Redactor: NewRedactor(RedactStrict, true)})
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(junitBytes, []byte(pollSecret)) {
		t.Fatalf("JUnit XML leaked LoopExchanges secret %q on forged strict report:\n%s", pollSecret, string(junitBytes))
	}
}

func TestSensitiveSelectorExtractionAndSafeReportDeclaredOutputs(t *testing.T) {
	// SCHEMA-P0-03: Extracting from a selector containing a tracked secret ("$.users.violet")
	// into a non-sensitive variable name ("pickedUser") must redact ex.Expr, ex.Error,
	// ex.Value, CaseReport.Exports, and classify declaredOutputs.pickedUser as sensitive
	// (value: null) in fox.safe-report/v1.
	const (
		keySec = "violet"
		valSec = "inner_leaf_secret_value_99"
	)
	client := memJSONClient(func(req *http.Request) (int, string) {
		if req.URL.Path == "/fail" {
			return 200, fmt.Sprintf(`{"token":%q,"users":{%q:{"present":true}}}`, keySec, keySec)
		}
		return 200, fmt.Sprintf(`{"token":%q,"users":{%q:%q}}`, keySec, keySec, valSec)
	})
	dir := t.TempDir()
	reportDir := filepath.Join(dir, "reports")

	tcPass := &TestCase{
		Config: NewConfig("ext_sens_pass").WithID("ext_sens_pass").SetBaseURL("https://extsens.test").ExportVars("pickedUser"),
		TestSteps: []IStep{
			NewStep("s1").GET("/u").Extract().WithJSONPath("$.users."+keySec, "pickedUser").Validate().AssertEqual("status_code", 200),
		},
	}
	tcFail := &TestCase{
		Config: NewConfig("ext_sens_fail").WithID("ext_sens_fail").SetBaseURL("https://extsens.test"),
		TestSteps: []IStep{
			NewStep("s2").GET("/fail").Extract().WithJSONPath("$.users."+keySec+".missing", "missingOut").Validate().AssertEqual("status_code", 200),
		},
	}

	r := NewRunner(nil).
		AllowWithoutEnv().
		WithWorkDir(dir).
		WithReportDir(reportDir).
		WithReportFormats(ReportFormatAll).
		WithRedact(RedactStrict, true).
		WithOutput(&bytes.Buffer{}).
		WithHTTPClient(client)
	runErr := r.Run(tcPass, tcFail)
	if runErr == nil {
		t.Fatal("expected extraction failure on tcFail")
	}
	for _, sec := range []string{keySec, valSec} {
		if strings.Contains(runErr.Error(), sec) {
			t.Fatalf("returned error leaked %q: %v", sec, runErr)
		}
	}

	safeBytes, err := r.LastReport().MarshalSafeReportV1(SafeReportOptions{EnvironmentID: "sit"})
	if err != nil {
		t.Fatal(err)
	}
	for _, sec := range []string{keySec, valSec} {
		if bytes.Contains(safeBytes, []byte(sec)) {
			t.Fatalf("SafeReportV1 leaked %q:\n%s", sec, string(safeBytes))
		}
	}
	if !bytes.Contains(safeBytes, []byte(`"omittedReason":"sensitive_value_omitted"`)) && !bytes.Contains(safeBytes, []byte(`"omittedReason": "sensitive_value_omitted"`)) {
		t.Fatalf("expected SafeReportV1 declaredOutputs to omit sensitive extracted pickedUser:\n%s", string(safeBytes))
	}

	_ = filepath.WalkDir(reportDir, func(path string, d os.DirEntry, wErr error) error {
		if wErr != nil || d.IsDir() {
			return wErr
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, sec := range []string{keySec, valSec} {
			if bytes.Contains(raw, []byte(sec)) {
				t.Fatalf("report %s leaked %q:\n%s", filepath.Base(path), sec, string(raw))
			}
		}
		return nil
	})
}

func TestQuotedAndBackslashEscapedSecretsInDiagnostics(t *testing.T) {
	// SCHEMA-P0-04: Secrets containing quotes or backslashes (which %q formats as \" and \\)
	// must be scrubbed in both raw and Go-quoted forms across AssertionRecord, errors, and reports.
	for _, sec := range []string{`ab"cd`, `xy\zw`, `long"sec\ret_val_12345`} {
		qEsc := strconv.Quote(sec)
		qInner := qEsc[1 : len(qEsc)-1]
		client := memJSONClient(func(req *http.Request) (int, string) {
			b, _ := json.Marshal(map[string]any{"token": sec, "echo": sec})
			return 200, string(b)
		})
		tc := &TestCase{
			Config: NewConfig("quote_esc").SetBaseURL("https://quoteesc.test"),
			TestSteps: []IStep{
				NewStep("s").GET("/q").Validate().AssertEqual("$.echo", "expected_other"),
			},
		}
		r := NewRunner(nil).AllowWithoutEnv().WithRedact(RedactStrict, true).WithOutput(&bytes.Buffer{}).WithHTTPClient(client).WithReportFormats(ReportFormatNone)
		runErr := r.Run(tc)
		if runErr == nil {
			t.Fatal("expected assertion failure")
		}
		rawRep, _ := json.Marshal(r.LastReport())
		safeBytes, err := r.LastReport().MarshalSafeReportV1(SafeReportOptions{EnvironmentID: "sit"})
		if err != nil {
			t.Fatal(err)
		}
		for _, needle := range []string{sec, qInner} {
			if strings.Contains(runErr.Error(), needle) {
				t.Fatalf("runErr leaked %q (from secret %q): %v", needle, sec, runErr)
			}
			if bytes.Contains(rawRep, []byte(needle)) {
				t.Fatalf("RunReport JSON leaked %q (from secret %q):\n%s", needle, sec, string(rawRep))
			}
			if bytes.Contains(safeBytes, []byte(needle)) {
				t.Fatalf("SafeReportV1 leaked %q (from secret %q):\n%s", needle, sec, string(safeBytes))
			}
		}
	}
}

func TestSingularHeaderAndCookieSelectorRedaction(t *testing.T) {
	// SCHEMA-P0-05: Singular and case-varied selector prefixes ("header:X-User-violet",
	// "Header:X-User-violet", "cookie:sid_violet", "cookies:sid_violet") must redact
	// tracked secrets identically to plural "headers:".
	const sec = "violet"
	client := &http.Client{Transport: concRoundTrip(func(req *http.Request) (*http.Response, error) {
		rec := httptest.NewRecorder()
		rec.Header().Set("Content-Type", "application/json")
		rec.Header().Set("X-User-"+sec, "present")
		_, _ = fmt.Fprintf(rec, `{"token":%q}`, sec)
		resp := rec.Result()
		resp.Request = req
		return resp, nil
	})}

	for _, sel := range []string{"header:X-User-" + sec, "Header:X-User-" + sec, "cookie:sid_" + sec, "cookies:sid_" + sec} {
		tc := &TestCase{
			Config: NewConfig("hdr_sel").SetBaseURL("https://hdrsel.test"),
			TestSteps: []IStep{
				NewStep("s").GET("/h").Validate().AssertEqual(sel, "mismatch_expected"),
			},
		}
		r := NewRunner(nil).AllowWithoutEnv().WithRedact(RedactStrict, true).WithOutput(&bytes.Buffer{}).WithHTTPClient(client).WithReportFormats(ReportFormatNone)
		runErr := r.Run(tc)
		if runErr == nil {
			t.Fatalf("selector %q expected assertion failure", sel)
		}
		ar := r.LastReport().Cases[0].Steps[0].Assertions[0]
		if strings.Contains(ar.Field, sec) || strings.Contains(ar.Message, sec) || strings.Contains(runErr.Error(), sec) {
			t.Fatalf("selector %q leaked %q: field=%q msg=%q err=%v", sel, sec, ar.Field, ar.Message, runErr)
		}
	}
}

func TestRFC8288LinkHeaderSecretHarvestAndFailClosedRedaction(t *testing.T) {
	// SCHEMA-P0-06: RFC 8288 Link headers must harvest relative/scheme-relative
	// query, matrix, and userinfo secrets for dynamic-key folding, preserve valid
	// Link structure under RedactStrict, and fail closed when malformed.
	const (
		qSec    = "violet"
		matSec  = "cobalt"
		userSec = "luser"
		passSec = "lpass"
	)
	client := &http.Client{Transport: concRoundTrip(func(req *http.Request) (*http.Response, error) {
		rec := httptest.NewRecorder()
		rec.Header().Set("Content-Type", "application/json")
		rec.Header().Add("Link", fmt.Sprintf(`</items;token=%s?uid=%s>; rel="next", <//%s:%s@api.link.test/v2>; title="next, page"`, matSec, qSec, userSec, passSec))
		rec.Header().Add("Link", `<https://bad.link.test/unclosed?token=amber`)
		_, _ = fmt.Fprintf(rec, `{"u_%s":true,"m_%s":true,"a_%s":true,"p_%s":true}`, qSec, matSec, userSec, passSec)
		resp := rec.Result()
		resp.Request = req
		return resp, nil
	})}

	dir := t.TempDir()
	baseRel := "schemas/link_hdr.schema.json"
	step := NewStep("s").GET("/list")
	if rootfile.SupportsAtomicWrite {
		step.Validate().AssertSchemaDrift("$", baseRel)
	} else {
		step.Validate().AssertEqual("status_code", 200)
	}
	tc := &TestCase{
		Config:    NewConfig("link_hdr").SetBaseURL("https://link.test"),
		TestSteps: []IStep{step},
	}
	r := NewRunner(nil).AllowWithoutEnv().WithWorkDir(dir).WithRedact(RedactStrict, true).WithOutput(&bytes.Buffer{}).WithHTTPClient(client).WithReportFormats(ReportFormatNone).WithUpdateSchemas(rootfile.SupportsAtomicWrite)
	if err := r.Run(tc); err != nil {
		t.Fatalf("Link header run failed: %v", err)
	}
	secrets := []string{qSec, matSec, userSec, passSec, "amber"}
	if rootfile.SupportsAtomicWrite {
		baseBytes, err := os.ReadFile(filepath.Join(dir, baseRel))
		if err != nil {
			t.Fatal(err)
		}
		for _, sec := range secrets[:4] {
			if bytes.Contains(baseBytes, []byte(sec)) {
				t.Fatalf("schema baseline leaked Link header secret %q:\n%s", sec, string(baseBytes))
			}
		}
	}
	linkVals := r.LastReport().Cases[0].Steps[0].Response.Headers.Values("Link")
	if len(linkVals) != 2 || !strings.Contains(linkVals[0], `rel="next"`) || !strings.HasPrefix(linkVals[1], "[REDACTED ") {
		t.Fatalf("unexpected redacted Link headers: %+v", linkVals)
	}
	safeBytes, err := r.LastReport().MarshalSafeReportV1(SafeReportOptions{EnvironmentID: "sit"})
	if err != nil {
		t.Fatal(err)
	}
	for _, sec := range secrets {
		if bytes.Contains(safeBytes, []byte(sec)) {
			t.Fatalf("SafeReportV1 leaked Link secret %q:\n%s", sec, string(safeBytes))
		}
	}
}

func TestSubCaseCustomSensitiveVarsPropagatedAndRedactionIdempotent(t *testing.T) {
	// JUNIT-P0-01 + JUNIT-P0-03 + JUNIT-P1-01:
	// 1. Sub-case custom SensitiveVars ("sub_only_secret", "sub_short_key") must propagate
	//    their tracked values back to the parent Redactor even when parent did not declare those names.
	// 2. Multi-pass URL/diagnostic redaction must be strictly idempotent (including mask -> strict upgrade).
	// 3. Malformed/cut JSON, truncated XML, and RFC 2046 preamble raw multipart must never leak secrets.
	const (
		longSubSec  = "sub_custom_secret_value_9988"
		shortSubSec = "kiwi99"
	)
	client := memJSONClient(func(req *http.Request) (int, string) {
		if req.URL.Path == "/sub" {
			return 200, fmt.Sprintf(`{"sub_only_a":%q,"sub_only_b":%q}`, longSubSec, shortSubSec)
		}
		return 200, fmt.Sprintf(`{"echo_url":"https://cb.test/hook?custom_x=%s","map":{"item_%s":true}}`, longSubSec, shortSubSec)
	})

	subCase := &TestCase{
		Config: NewConfig("sub_sens").AsSubCase().SensitiveVars("sub_only_a", "sub_only_b").ExportVars("sub_only_a", "sub_only_b"),
		TestSteps: []IStep{
			NewStep("sub_get").GET("/sub").
				Extract().
				WithJSONPath("$.sub_only_a", "sub_only_a").
				WithJSONPath("$.sub_only_b", "sub_only_b").
				Validate().AssertEqual("status_code", 200),
		},
	}
	parentCase := &TestCase{
		Config: NewConfig("parent_no_sens_decl").SetBaseURL("https://subsens.test"),
		TestSteps: []IStep{
			NewStep("call").CallRefCase(subCase).Export("sub_only_a", "sub_only_b"),
			NewStep("use").GET("/parent").Validate().AssertEqual("$.echo_url", "mismatch"),
		},
	}

	dir := t.TempDir()
	reportDir := filepath.Join(dir, "reports")
	r := NewRunner(nil).AllowWithoutEnv().WithWorkDir(dir).WithReportDir(reportDir).WithReportFormats(ReportFormatAll).WithRedact(RedactStrict, true).WithOutput(&bytes.Buffer{}).WithHTTPClient(client)
	runErr := r.Run(parentCase)
	if runErr == nil {
		t.Fatal("expected parent assertion failure")
	}
	for _, sec := range []string{longSubSec, shortSubSec} {
		if strings.Contains(runErr.Error(), sec) {
			t.Fatalf("parent runErr leaked sub-case custom SensitiveVar %q: %v", sec, runErr)
		}
	}
	_ = filepath.WalkDir(reportDir, func(path string, d os.DirEntry, wErr error) error {
		if wErr != nil || d.IsDir() {
			return wErr
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, sec := range []string{longSubSec, shortSubSec} {
			if bytes.Contains(raw, []byte(sec)) {
				t.Fatalf("report %s leaked sub-case custom SensitiveVar %q:\n%s", filepath.Base(path), sec, string(raw))
			}
		}
		return nil
	})

	// Multi-pass URL diagnostic idempotency (strict->strict and mask->strict).
	redStrict := NewRedactor(RedactStrict, true)
	redMask := NewRedactor(RedactMask, true)
	diagIn := "transport failed: GET https://api.local/cb?token=my_secret_123&ok=1: EOF"
	pass1 := redStrict.scrubDiagnosticText(diagIn)
	pass2 := redStrict.scrubDiagnosticText(pass1)
	if pass1 != pass2 || strings.Contains(pass1, "my_secret_123") || strings.Contains(pass1, " [REDACTED") {
		t.Fatalf("scrubDiagnosticText not idempotent or corrupted URL:\n pass1=%q\n pass2=%q", pass1, pass2)
	}
	maskPass := redMask.scrubDiagnosticText(diagIn)
	upgraded := redStrict.scrubDiagnosticText(maskPass)
	if upgraded != pass1 {
		t.Fatalf("mask -> strict URL upgrade altered tag:\n got =%q\n want=%q", upgraded, pass1)
	}

	// Malformed JSON, truncated XML, and RFC 2046 preamble raw multipart hardening.
	for name, tcBody := range map[string]struct {
		ct     string
		body   string
		secret string
	}{
		"malformed_json_unclosed_quote": {"application/json", `{"user":"alice","password":"unterminated_secret_val`, "unterminated_secret_val"},
		"malformed_json_numeric_pin":    {"application/json", `{"pin":739124, broken`, "739124"},
		"malformed_json_array_secrets":  {"application/json", `{"tokens":["tok_alpha","tok_beta"`, "tok_alpha"},
		"truncated_xml_unclosed_tag":    {"application/xml", `<auth><user>alice</user><password>cut_xml_secret`, "cut_xml_secret"},
		"preamble_raw_multipart": {
			"text/plain",
			"This is an RFC 2046 MIME preamble.\r\n--pbound\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\npreamble_mp_secret\r\n--pbound--\r\n",
			"preamble_mp_secret",
		},
	} {
		out := redStrict.RedactBody(tcBody.body, tcBody.ct)
		if strings.Contains(out, tcBody.secret) {
			t.Fatalf("%s leaked %q:\n%s", name, tcBody.secret, out)
		}
		if out2 := redStrict.RedactBody(out, tcBody.ct); out2 != out {
			t.Fatalf("%s RedactBody not idempotent:\n p1=%q\n p2=%q", name, out, out2)
		}
	}
}

func TestPreflightRuntimeTaintSubCaseVariablesAndOmittedDefaults(t *testing.T) {
	// SCHEMA-P1-02: Verify all 3 AI preflight runtime taint scenarios never eagerly
	// invoke a skipped sub-case's GetSteps() ahead of runtime evaluation.
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "rows.json"), []byte(`[{"mode":"skip"}]`), 0600); err != nil {
		t.Fatal(err)
	}
	client := memJSONClient(func(req *http.Request) (int, string) {
		return 200, `{"rows_file":"rows.json","flag":""}`
	})

	// 1. Isolated sub-case called with runtime-dependent step parameters ($rows_file).
	lazy1 := &panicOnGetStepsCase{}
	lazy1Cfg := NewConfig("lazy_iso").Isolated().WithAIEnabled(true)
	isoChild := &customConfigLazyCase{cfg: lazy1Cfg, inner: lazy1}
	parent1 := &TestCase{
		Config: NewConfig("p1").SetBaseURL("https://taint.test").WithAIEnabled(true).WithAIProvider("mock", AIProviderConfig{BaseURL: "https://taint.test", APIKey: "k", Model: "m"}),
		TestSteps: []IStep{
			NewStep("fetch_rows").GET("/init").Extract().WithJSONPath("$.rows_file", "rows_file").Validate(),
			NewStep("call_iso").CallRefCase(isoChild).WithParameters("$rows_file").When(VarEquals("mode", "run")),
		},
	}
	if err := NewRunner(nil).AllowWithoutEnv().WithWorkDir(dir).WithOutput(&bytes.Buffer{}).WithHTTPClient(client).WithReportFormats(ReportFormatNone).Run(parent1); err != nil {
		t.Fatalf("scenario 1 failed: %v", err)
	}
	if lazy1.called.Load() {
		t.Fatal("scenario 1 eagerly called GetSteps() on runtime-parameterized isolated sub-case")
	}

	// 2. Outer sub-case derives Config.WithVariable("derived", "$flag") from parent runtime extraction and gates inner lazy sub-case on When(VarNotEmpty("derived")).
	lazy2 := &panicOnGetStepsCase{}
	outerSub := &TestCase{
		Config: NewConfig("outer_sub").WithVariables(map[string]any{"derived": "$flag"}).WithAIEnabled(true),
		TestSteps: []IStep{
			NewStep("inner_call").CallRefCase(lazy2).When(VarNotEmpty("derived")),
		},
	}
	parent2 := &TestCase{
		Config: NewConfig("p2").SetBaseURL("https://taint.test").WithAIEnabled(true).WithAIProvider("mock", AIProviderConfig{BaseURL: "https://taint.test", APIKey: "k", Model: "m"}),
		TestSteps: []IStep{
			NewStep("fetch_flag").GET("/init").Extract().WithJSONPath("$.flag", "flag").Validate(),
			NewStep("call_outer").CallRefCase(outerSub),
		},
	}
	if err := NewRunner(nil).AllowWithoutEnv().WithOutput(&bytes.Buffer{}).WithHTTPClient(client).WithReportFormats(ReportFormatNone).Run(parent2); err != nil {
		t.Fatalf("scenario 2 failed: %v", err)
	}
	if lazy2.called.Load() {
		t.Fatal("scenario 2 eagerly called GetSteps() despite runtime-tainted subCfg.Variables")
	}

	// 3. Disabled/skipped AI step binds default empty string for WithAIReason("ai_note") via bindOmittedStepDefaults; subsequent When(VarNotEmpty("ai_note")) skips lazy3.
	lazy3 := &panicOnGetStepsCase{}
	parent3 := &TestCase{
		Config: NewConfig("p3").SetBaseURL("https://taint.test").WithAIEnabled(false),
		TestSteps: []IStep{
			NewStep("skipped_ai").POST("/ai").UseAI("mock").WithAIJSON(AIJudge{Criteria: "check"}).Extract().WithAIReason("ai_note").Validate(),
			NewStep("after_ai").CallRefCase(lazy3).When(VarNotEmpty("ai_note")),
		},
	}
	if err := NewRunner(nil).AllowWithoutEnv().WithOutput(&bytes.Buffer{}).WithHTTPClient(client).WithReportFormats(ReportFormatNone).Run(parent3); err != nil {
		t.Fatalf("scenario 3 failed: %v", err)
	}
	if lazy3.called.Load() {
		t.Fatal("scenario 3 eagerly called GetSteps() after skipped AI extraction bound default")
	}
}

type customConfigLazyCase struct {
	cfg   *Config
	inner *panicOnGetStepsCase
}

func (c *customConfigLazyCase) GetConfig() *Config { return c.cfg }
func (c *customConfigLazyCase) GetSteps() []IStep  { return c.inner.GetSteps() }

func assertNoSecretAcrossAllReportFormats(t *testing.T, label string, rep *RunReport, forbidden ...string) {
	t.Helper()
	jsonBytes, err := rep.MarshalJSONBytes()
	if err != nil {
		t.Fatalf("%s MarshalJSONBytes: %v", label, err)
	}
	safeBytes, err := rep.MarshalSafeReportV1(SafeReportOptions{})
	if err != nil {
		t.Fatalf("%s MarshalSafeReportV1: %v", label, err)
	}
	htmlBytes, err := rep.MarshalHTML()
	if err != nil {
		t.Fatalf("%s MarshalHTML: %v", label, err)
	}
	junitBytes, err := rep.MarshalJUnitXML()
	if err != nil {
		t.Fatalf("%s MarshalJUnitXML: %v", label, err)
	}
	artifacts := map[string]string{
		"RunReportJSON": string(jsonBytes),
		"SafeReportV1":  string(safeBytes),
		"HTML":          string(htmlBytes),
		"JUnitXML":      string(junitBytes),
	}
	for artName, content := range artifacts {
		for _, secret := range forbidden {
			if secret != "" && strings.Contains(content, secret) {
				t.Fatalf("%s leaked %q in %s:\n%s", label, secret, artName, content)
			}
		}
	}
}

// TestFinalReviewEncodedURLDelimitersAndIdempotency covers FINAL-P0-01.
func TestFinalReviewEncodedURLDelimitersAndIdempotency(t *testing.T) {
	inputs := []struct {
		header string
		val    string
		secret string
	}{
		{"Location", "/p?token=a%26CREDMARKQ1", "CREDMARKQ1"},
		{"Link", "</p#access_token=a%26CREDMARKF1>; rel=next", "CREDMARKF1"},
		{"Location", "/p#access_token=a%3BCREDMARKF2", "CREDMARKF2"},
		{"Location", "/p;token=a%2FCREDMARKP1", "CREDMARKP1"},
		{"Location", "/p;token=a%3BCREDMARKP2", "CREDMARKP2"},
	}
	for _, tc := range inputs {
		for _, mode := range []RedactMode{RedactMask, RedactStrict} {
			red := NewRedactor(mode, true)
			pass1 := red.RedactURLHeaderValue(tc.header, tc.val)
			if strings.Contains(pass1, tc.secret) {
				t.Fatalf("mode=%s header=%s val=%q leaked %q -> %q", mode, tc.header, tc.val, tc.secret, pass1)
			}
			pass2 := red.RedactURLHeaderValue(tc.header, pass1)
			if pass1 != pass2 {
				t.Fatalf("mode=%s header=%s not idempotent:\npass1=%q\npass2=%q", mode, tc.header, pass1, pass2)
			}
			if mode == RedactMask {
				strictRed := NewRedactor(RedactStrict, true)
				upgraded := strictRed.RedactURLHeaderValue(tc.header, pass1)
				directStrict := NewRedactor(RedactStrict, true).RedactURLHeaderValue(tc.header, tc.val)
				if upgraded != directStrict {
					t.Fatalf("Mask->Strict upgrade mismatch for %q:\nupgraded=%q\ndirect  =%q", tc.val, upgraded, directStrict)
				}
			}
		}
	}

	client := &http.Client{Transport: concRoundTrip(func(req *http.Request) (*http.Response, error) {
		h := make(http.Header)
		h.Set("Content-Type", "application/json")
		h.Add("Link", "</p#access_token=a%26CREDMARK_LNK>; rel=next")
		h.Set("Location", "/p;token=a%2FCREDMARK_LOC")
		h.Set("Content-Location", "/p;api_key=a%3BCREDMARK_CL#token=a%3BCREDMARK_FR")
		return &http.Response{
			StatusCode: 200,
			Header:     h,
			Body:       io.NopCloser(strings.NewReader(`{"user_a&CREDMARK_LNK":true,"user_a/CREDMARK_LOC":true,"user_a;CREDMARK_CL":true,"user_a;CREDMARK_FR":true}`)),
			Request:    req,
		}, nil
	})}

	dir := t.TempDir()
	basePath := filepath.Join(dir, "enc_url.schema.json")
	step := NewStep("check_url_enc").GET("/items")
	if rootfile.SupportsAtomicWrite {
		step.Validate().AssertSchemaDrift("$", basePath)
	} else {
		step.Validate().AssertEqual("status_code", 200)
	}
	runner := NewRunner(nil).
		AllowWithoutEnv().
		WithWorkDir(dir).
		WithHTTPClient(client).
		WithRedact(RedactStrict, true).
		WithReportFormats(ReportFormatNone).
		WithOutput(io.Discard)
	if rootfile.SupportsAtomicWrite {
		runner = runner.WithUpdateSchemas(true)
	}
	caseDef := &TestCase{Config: NewConfig("enc_url").SetBaseURL("https://url.test"), TestSteps: []IStep{step}}
	if err := runner.Run(caseDef); err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	forbidden := []string{"CREDMARK_LNK", "CREDMARK_LOC", "CREDMARK_CL", "CREDMARK_FR"}
	assertNoSecretAcrossAllReportFormats(t, "encoded-url-delimiters", runner.LastReport(), forbidden...)
	if rootfile.SupportsAtomicWrite {
		rawSchema, err := os.ReadFile(basePath)
		if err != nil {
			t.Fatal(err)
		}
		for _, sec := range forbidden {
			if strings.Contains(string(rawSchema), sec) {
				t.Fatalf("schema baseline leaked %q:\n%s", sec, string(rawSchema))
			}
		}
	}
}

// TestFinalReviewMultipartLongPreambleAndOversizedFieldTaint covers FINAL-P0-02, FINAL-P0-03, FINAL-P1-02, and FINAL-P2-01.
func TestFinalReviewMultipartLongPreambleAndOversizedFieldTaint(t *testing.T) {
	// 1. FINAL-P0-02: 4,095B, 4,096B, 4,097B, and 64 KiB RFC 2046 preambles with non-standard Content-Type ("text/plain").
	for _, preBytes := range []int{4095, 4096, 4097, 65536} {
		preamble := strings.Repeat("p", preBytes)
		rawMP := preamble +
			"\r\n--abc\r\n" +
			"Content-Disposition: form-data; name=\"password\"\r\n\r\n" +
			"CREDMARK_PRE\r\n" +
			"--abc--\r\n"
		dir := t.TempDir()
		basePath := filepath.Join(dir, "pre.schema.json")
		client := memJSONClient(func(req *http.Request) (int, string) {
			return 200, `{"user_CREDMARK_PRE":true}`
		})
		step := NewStep("upload_pre").POST("/").WithBody([]byte(rawMP), "text/plain")
		if rootfile.SupportsAtomicWrite {
			step.Validate().AssertSchemaDrift("$", basePath)
		} else {
			step.Validate().AssertEqual("status_code", 200)
		}
		runner := NewRunner(nil).
			AllowWithoutEnv().
			WithWorkDir(dir).
			WithHTTPClient(client).
			WithRedact(RedactStrict, true).
			WithReportFormats(ReportFormatNone).
			WithOutput(io.Discard)
		if rootfile.SupportsAtomicWrite {
			runner = runner.WithUpdateSchemas(true)
		}
		err := runner.Run(&TestCase{Config: NewConfig("mp_pre").SetBaseURL("https://mp.test"), TestSteps: []IStep{step}})
		if rootfile.SupportsAtomicWrite {
			if err == nil {
				t.Fatalf("preamble=%d: expected schema baseline rejection for raw multipart disguised as text/plain", preBytes)
			}
			if _, sErr := os.Stat(basePath); !os.IsNotExist(sErr) {
				t.Fatalf("preamble=%d: schema baseline must NOT be written, stat err=%v", preBytes, sErr)
			}
			// FINAL-P2-01: accurate error classification instead of misleading JSON budget message.
			if !strings.Contains(err.Error(), "missing or invalid boundary") {
				t.Fatalf("preamble=%d: expected missing/invalid boundary classification, got: %v", preBytes, err)
			}
		}
		assertNoSecretAcrossAllReportFormats(t, fmt.Sprintf("preamble-%d", preBytes), runner.LastReport(), "CREDMARK_PRE")
	}

	// 2. FINAL-P0-03 & FINAL-P2-01: Oversized non-file field (> 256 KiB) followed by password field.
	oversizedNote := strings.Repeat("n", (256<<10)+1)
	overBudgetMP := "--bnd\r\n" +
		"Content-Disposition: form-data; name=\"note\"\r\n\r\n" +
		oversizedNote + "\r\n" +
		"--bnd\r\n" +
		"Content-Disposition: form-data; name=\"password\"\r\n\r\n" +
		"CREDMARK_BUDGET\r\n" +
		"--bnd--\r\n"
	dir := t.TempDir()
	basePath := filepath.Join(dir, "budget.schema.json")
	client := memJSONClient(func(req *http.Request) (int, string) {
		return 200, `{"user_CREDMARK_BUDGET":true}`
	})
	step := NewStep("upload_budget").POST("/").WithBody([]byte(overBudgetMP), "multipart/form-data; boundary=bnd")
	if rootfile.SupportsAtomicWrite {
		step.Validate().AssertSchemaDrift("$", basePath)
	} else {
		step.Validate().AssertEqual("status_code", 200)
	}
	runner := NewRunner(nil).
		AllowWithoutEnv().
		WithWorkDir(dir).
		WithHTTPClient(client).
		WithRedact(RedactStrict, true).
		WithReportFormats(ReportFormatNone).
		WithOutput(io.Discard)
	if rootfile.SupportsAtomicWrite {
		runner = runner.WithUpdateSchemas(true)
	}
	err := runner.Run(&TestCase{Config: NewConfig("mp_budget").SetBaseURL("https://mp.test"), TestSteps: []IStep{step}})
	if rootfile.SupportsAtomicWrite {
		if err == nil {
			t.Fatal("expected schema update failure on >256 KiB multipart text field")
		}
		if _, sErr := os.Stat(basePath); !os.IsNotExist(sErr) {
			t.Fatalf("schema baseline must not exist on oversized multipart field: %v", sErr)
		}
		if !strings.Contains(err.Error(), "multipart text field exceeds maximum secret-scan size") {
			t.Fatalf("expected classified multipart field size error, got: %v", err)
		}
	}
	assertNoSecretAcrossAllReportFormats(t, "oversized-multipart-taint", runner.LastReport(), "CREDMARK_BUDGET")

	// 3. FINAL-P1-02: Single-pass offline raw multipart path stripping (macOS/Unix + Windows paths).
	rawPathsMP := "--p\r\n" +
		"Content-Disposition: form-data; name=\"u1\"; filename=\"/private/team/dir/report.txt\"\r\n" +
		"Content-Type: text/plain\r\n\r\n" +
		"FILE1\r\n" +
		"--p\r\n" +
		"Content-Disposition: form-data; name=\"u2\"; filename=\"C:\\\\Users\\\\team\\\\dir\\\\win.txt\"\r\n" +
		"Content-Type: text/plain\r\n\r\n" +
		"FILE2\r\n" +
		"--p--\r\n"
	singlePass := NewRedactor(RedactStrict, true).RedactBody(rawPathsMP, "multipart/form-data; boundary=p")
	for _, leakedDir := range []string{"/private", "team", "Users", "FILE1", "FILE2"} {
		if strings.Contains(singlePass, leakedDir) {
			t.Fatalf("single-pass RedactBody retained upload path/payload %q:\n%s", leakedDir, singlePass)
		}
	}
	if !strings.Contains(singlePass, `filename="report.txt"`) || !strings.Contains(singlePass, `filename="win.txt"`) {
		t.Fatalf("expected stripped base filenames in single-pass output:\n%s", singlePass)
	}

	importedRawJSON := fmt.Sprintf(`{
		"runId":"offline-mp-paths",
		"env":"sit",
		"redactMode":"strict",
		"startedAt":"2026-04-12T10:00:00Z",
		"endedAt":"2026-04-12T10:00:01Z",
		"cases":[{
			"id":"c1","name":"c1","state":"failed","redactMode":"strict",
			"steps":[{
				"stepId":"s1","name":"s1","state":"failed",
				"request":{"method":"POST","url":"https://mp.test/up","headers":{"Content-Type":"multipart/form-data; boundary=p"},"body":%q},
				"response":{"statusCode":500,"headers":{"Content-Type":["application/json"]},"body":"{\"ok\":false}"}
			}]
		}]
	}`, rawPathsMP)
	var offlineRep RunReport
	if uErr := json.Unmarshal([]byte(importedRawJSON), &offlineRep); uErr != nil {
		t.Fatal(uErr)
	}
	assertNoSecretAcrossAllReportFormats(t, "offline-raw-mp-paths", &offlineRep, "/private", "team", "Users", "FILE1", "FILE2")
}

// TestFinalReviewForgedPlaceholderMultipartCurlShortSecretsAndXML covers FINAL-P0-04, FINAL-P0-05, FINAL-P0-06, and FINAL-P0-07.
func TestFinalReviewForgedPlaceholderMultipartCurlShortSecretsAndXML(t *testing.T) {
	// 1. FINAL-P0-04: Forged "[redacted ...]" JSON and forged "[redacted ...]" wrapping raw multipart in deserialized "strict" report.
	forgedJSONBody := `[redacted {"password":"CREDMARK_FORGED_JSON"}]`
	forgedMPBody := "[redacted \r\n--f\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nCREDMARK_FORGED_MP\r\n--f--\r\n]"
	red := NewRedactor(RedactStrict, true)
	if out := red.RedactBody(forgedJSONBody, "application/json"); strings.Contains(out, "CREDMARK_FORGED_JSON") {
		t.Fatalf("forged JSON placeholder bypassed RedactBody: %s", out)
	}
	if out := red.RedactBody(forgedMPBody, "text/plain"); strings.Contains(out, "CREDMARK_FORGED_MP") {
		t.Fatalf("forged multipart placeholder bypassed RedactBody: %s", out)
	}

	// 2. FINAL-P0-07: XML CDATA, mixed text+CDATA, nested sensitive parent subtree, sensitive attributes, plus benign HTML error page preservation.
	xmlCDATA := `<auth><password><![CDATA[CREDMARK_XML_CDATA]]></password></auth>`
	xmlMixed := `<auth><password>PRE_<![CDATA[CREDMARK_XML_MIX]]>_SUF</password></auth>`
	xmlNested := `<envelope><tokens><item>CREDMARK_XML_NEST1</item><item><![CDATA[CREDMARK_XML_NEST2]]></item></tokens><secret attr="CREDMARK_XML_ATTR"/></envelope>`
	benignHTML := `<html><head><meta charset="utf-8"></head><body><h1>502 Bad Gateway</h1><hr><p>nginx upstream error</p></body></html>`

	for _, sample := range []struct {
		xml    string
		secret string
	}{
		{xmlCDATA, "CREDMARK_XML_CDATA"},
		{xmlMixed, "CREDMARK_XML_MIX"},
		{xmlNested, "CREDMARK_XML_NEST1"},
		{xmlNested, "CREDMARK_XML_NEST2"},
		{xmlNested, "CREDMARK_XML_ATTR"},
	} {
		rXML := NewRedactor(RedactStrict, true)
		got := rXML.RedactBody(sample.xml, "application/xml")
		if strings.Contains(got, sample.secret) {
			t.Fatalf("XML RedactBody leaked %q:\n%s", sample.secret, got)
		}
	}
	gotHTML := NewRedactor(RedactStrict, true).RedactBody(benignHTML, "text/html")
	if !strings.Contains(gotHTML, "502 Bad Gateway") || strings.Contains(gotHTML, "[redacted malformed xml body:") {
		t.Fatalf("benign non-sensitive HTML error page was unexpectedly masked:\n%s", gotHTML)
	}

	// Verify deserialized offline report claiming redactMode="strict" across all 4 report formats.
	offlinePayload := fmt.Sprintf(`{
		"runId":"offline-forged-xml",
		"env":"sit",
		"redactMode":"strict",
		"startedAt":"2026-04-12T10:00:00Z",
		"endedAt":"2026-04-12T10:00:01Z",
		"cases":[{
			"id":"c_forged","name":"c_forged","state":"failed","redactMode":"strict",
			"steps":[
				{
					"stepId":"s1","name":"forged_step","state":"failed",
					"request":{"method":"POST","url":"https://x.test/a","headers":{"Content-Type":"text/plain"},"body":%q},
					"response":{"statusCode":500,"headers":{"Content-Type":["application/json"]},"body":%q}
				},
				{
					"stepId":"s2","name":"xml_step","state":"failed",
					"request":{"method":"POST","url":"https://x.test/b","headers":{"Content-Type":"application/xml"},"body":%q},
					"response":{"statusCode":500,"headers":{"Content-Type":["text/xml"]},"body":%q}
				}
			]
		}]
	}`, forgedMPBody, forgedJSONBody, xmlCDATA, xmlNested)
	var forgedRep RunReport
	if err := json.Unmarshal([]byte(offlinePayload), &forgedRep); err != nil {
		t.Fatal(err)
	}
	assertNoSecretAcrossAllReportFormats(t, "offline-forged-and-xml", &forgedRep,
		"CREDMARK_FORGED_JSON", "CREDMARK_FORGED_MP", "CREDMARK_XML_CDATA", "CREDMARK_XML_NEST1", "CREDMARK_XML_NEST2", "CREDMARK_XML_ATTR")

	// 3. FINAL-P0-05 ("@cobalt" password in MultipartCurl) & FINAL-P0-06 (short credentials "123" and "abc" in field/file metadata).
	for _, shortPin := range []string{"123", "abc"} {
		client := memJSONClient(func(req *http.Request) (int, string) {
			return 200, fmt.Sprintf(`{"user_%s":true,"ok":true}`, shortPin)
		})
		tc := &TestCase{
			Config: NewConfig("mp_struct_" + shortPin).SetBaseURL("https://mp.test"),
			TestSteps: []IStep{
				NewStep("upload_at_pwd").
					POST("/up1").
					WithFormField("password", "@cobaltSecret").
					WithUploadBytes("file", "id.txt", "text/plain", []byte("FILEMARK_PAYLOAD")).
					Validate().
					AssertEqual("status_code", 200),
				NewStep("upload_short_pwd").
					POST("/up2").
					WithFormField("password", shortPin).
					WithUploadBytes("file_"+shortPin, "/tmp/localdir/id_"+shortPin+".txt", "text/plain", []byte("FILEMARK_PAYLOAD")).
					Validate().
					AssertEqual("status_code", 200),
			},
		}
		runner := NewRunner(nil).
			AllowWithoutEnv().
			WithHTTPClient(client).
			WithRedact(RedactStrict, true).
			WithReportFormats(ReportFormatNone).
			WithOutput(io.Discard)
		if err := runner.Run(tc); err != nil {
			t.Fatalf("shortPin=%s Run failed: %v", shortPin, err)
		}
		assertNoSecretAcrossAllReportFormats(t, "structured-mp-"+shortPin, runner.LastReport(),
			"@cobaltSecret", "cobaltSecret", "FILEMARK_PAYLOAD", "/tmp/localdir",
			"file_"+shortPin, "id_"+shortPin+".txt", "user_"+shortPin)
	}
}

// TestFinalReviewUnicodeSpecialCaseFoldBaselineMerge covers FINAL-P1-01 in Schema baseline updates.
func TestFinalReviewUnicodeSpecialCaseFoldBaselineMerge(t *testing.T) {
	if !rootfile.SupportsAtomicWrite {
		t.Skip("atomic schema updates require Go 1.25+")
	}
	pairs := [][2]string{
		{"\u03a3.schema.json", "\u03c2.schema.json"}, // Σ vs ς
		{"\u017f.schema.json", "s.schema.json"},      // ſ vs s
	}
	for idx, pair := range pairs {
		dir := t.TempDir()
		call := 0
		client := memJSONClient(func(req *http.Request) (int, string) {
			call++
			if call == 1 {
				return 200, `{"token":"violet_uni","first":true}`
			}
			return 200, `{"user_violet_uni":true,"second":true}`
		})
		tc := &TestCase{
			Config: NewConfig(fmt.Sprintf("uni_fold_%d", idx)).SetBaseURL("https://uni.test"),
			TestSteps: []IStep{
				NewStep("s1").GET("/1").Validate().AssertSchemaDrift("$", pair[0]),
				NewStep("s2").GET("/2").Validate().AssertSchemaDrift("$", pair[1]),
			},
		}
		runner := NewRunner(nil).
			AllowWithoutEnv().
			WithWorkDir(dir).
			WithHTTPClient(client).
			WithUpdateSchemas(true).
			WithRedact(RedactStrict, true).
			WithReportFormats(ReportFormatNone).
			WithOutput(io.Discard)
		if err := runner.Run(tc); err != nil {
			t.Fatalf("pair=%v failed: %v", pair, err)
		}
		p0 := filepath.Join(dir, pair[0])
		p1 := filepath.Join(dir, pair[1])
		i0, e0 := os.Stat(p0)
		i1, e1 := os.Stat(p1)
		if e0 == nil && e1 == nil && os.SameFile(i0, i1) {
			raw, err := os.ReadFile(p1)
			if err != nil {
				t.Fatal(err)
			}
			s := string(raw)
			if strings.Contains(s, "violet_uni") {
				t.Fatalf("pair=%v leaked cross-step secret into merged baseline:\n%s", pair, s)
			}
			if !strings.Contains(s, `"first"`) || !strings.Contains(s, `"second"`) {
				t.Fatalf("pair=%v failed to merge both samples into physical baseline:\n%s", pair, s)
			}
		}
	}
}

// TestFinalReviewSecondOrderRedTeamRegressions locks in all 6 second-order adversarial edge cases:
//  1. Literal '+' Base64 tokens in URL query strings (?access_token=eyJ+SEC/xy%3D%3D) & double-encoded URL delimiters (%252F).
//  2. RFC 6838 media-type character class tightening (rejecting +-^ ASCII range ':', ';', '=', '@', '[', '\', ']').
//  3. Recursive key=value scanning inside quoted non-sensitive diagnostic labels (detail="upstream failed; password=SEC").
//  4. Near-miss forged "[redacted malformed json body: bytes=10 sha256=NOTHEX12]" and unbalanced-bracket forged spans.
//  5. Offline deserialized reports with empty MultipartFields and out-of-order short secrets in MultipartCurl.
//  6. XML Processing Instructions (<?pi ...?>) and XML Directives (<!NOTATION ...>) inside sensitive XML subtrees.
func TestFinalReviewSecondOrderRedTeamRegressions(t *testing.T) {
	dir := t.TempDir()
	schBase := "second_order.schema.json"

	client := memJSONClient(func(req *http.Request) (int, string) {
		switch req.URL.Path {
		case "/qplus":
			return 200, `{"echo":"eyJ+CREDMARK_QPLUS/xy==","user_eyJ+CREDMARK_QPLUS/xy==":true}`
		default:
			return 200, `{"user_c/CREDMARK_DBL":true}`
		}
	})

	s1 := NewStep("s_qplus").GET("/qplus?access_token=eyJ+CREDMARK_QPLUS/xy%3D%3D")
	s2 := NewStep("s_dbl").GET("/dbl;token=c%252FCREDMARK_DBL")
	if rootfile.SupportsAtomicWrite {
		s1.Validate().AssertSchemaDrift("$", schBase)
		s2.Validate().AssertSchemaDrift("$", schBase)
	} else {
		s1.Validate().AssertEqual("status_code", 200)
		s2.Validate().AssertEqual("status_code", 200)
	}
	tc := &TestCase{
		Config:    NewConfig("second_order_live").SetBaseURL("https://rt.test"),
		TestSteps: []IStep{s1, s2},
	}

	runner := NewRunner(nil).
		AllowWithoutEnv().
		WithWorkDir(dir).
		WithHTTPClient(client).
		WithUpdateSchemas(rootfile.SupportsAtomicWrite).
		WithRedact(RedactStrict, true).
		WithReportFormats(ReportFormatNone).
		WithOutput(io.Discard)
	if err := runner.Run(tc); err != nil {
		t.Fatalf("second-order live run failed: %v", err)
	}
	assertNoSecretAcrossAllReportFormats(t, "second-order-live-urls", runner.LastReport(),
		"CREDMARK_QPLUS", "CREDMARK_DBL")
	if rootfile.SupportsAtomicWrite {
		rawSch, err := os.ReadFile(filepath.Join(dir, schBase))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(rawSch), "CREDMARK_QPLUS") || strings.Contains(string(rawSch), "CREDMARK_DBL") {
			t.Fatalf("schema baseline leaked query '+' or double-encoded token:\n%s", string(rawSch))
		}
	}

	// Media-type sanitizer must reject ':', ';', '=', '@' that previously slipped through +-^.
	for _, badCT := range []string{
		"multipart/form-data:secret=CREDMARK_CT1",
		"text/plain=CREDMARK_CT2",
		"application/json@CREDMARK_CT3",
	} {
		if got := sanitizePlaceholderMediaType(badCT); got != "unknown" {
			t.Fatalf("sanitizePlaceholderMediaType(%q) = %q, want \"unknown\"", badCT, got)
		}
	}

	// Offline deserialized report exercising forged near-miss placeholders, nested quoted KV diagnostics,
	// MultipartCurl-only short secrets, and XML ProcInst/Directive inside sensitive elements.
	xmlPI := `<auth><password><?pi CREDMARK_XML_PI?></password><secret><?CREDMARK_XML_PITARGET?></secret></auth>`
	xmlDir := `<envelope><password><!NOTATION CREDMARK_XML_DIR SYSTEM "http://x.invalid"></password></envelope>`
	forgedNearMiss := `[redacted malformed json body: bytes=10 sha256=CREDMARK_HEXFAKE]`
	forgedSplitBracket := `[redacted trick ] sha256=CREDMARK_SPLITBRK]`
	forgedBadCT := `[redacted unparseable multipart body: content-type="text/plain:CREDMARK_BADCT" bytes=10 sha256=1234abcd]`

	respWithForgedMsg, _ := json.Marshal(map[string]any{
		"user_7": true,
		"msg":    forgedNearMiss,
	})
	offlineDoc := map[string]any{
		"runId":      "offline-second-order",
		"env":        "sit",
		"redactMode": "strict",
		"startedAt":  "2026-04-12T10:00:00Z",
		"endedAt":    "2026-04-12T10:00:01Z",
		"cases": []any{
			map[string]any{
				"id": "c_rt", "name": "c_rt", "state": "failed", "redactMode": "strict",
				"error": forgedSplitBracket,
				"steps": []any{
					map[string]any{
						"stepId": "s1", "name": "curl_only", "state": "failed",
						"error": `upstream detail="retry failed; password=CREDMARK_QUOTED_KV" extra="token=\"CREDMARK_ESC_KV\""`,
						"request": map[string]any{
							"method":        "POST",
							"url":           "https://rt.test/upload",
							"headers":       map[string]any{"Content-Type": "multipart/form-data; boundary=x"},
							"multipartCurl": []string{"file_7=@/Users/" + "alice/id_7.txt;type=text/plain", "password=7"},
							"body":          forgedBadCT,
						},
						"response": map[string]any{
							"statusCode": 500,
							"headers":    map[string]any{"Content-Type": []string{"application/json"}},
							"body":       string(respWithForgedMsg),
						},
					},
					map[string]any{
						"stepId": "s2", "name": "xml_pi_dir", "state": "failed",
						"error":   forgedNearMiss,
						"request": map[string]any{"method": "POST", "url": "https://rt.test/xml", "headers": map[string]any{"Content-Type": "application/xml"}, "body": xmlPI},
						"response": map[string]any{
							"statusCode": 500,
							"headers":    map[string]any{"Content-Type": []string{"text/xml"}},
							"body":       xmlDir,
						},
					},
				},
			},
		},
	}
	offlineJSON, _ := json.Marshal(offlineDoc)

	var offlineRep RunReport
	if err := json.Unmarshal(offlineJSON, &offlineRep); err != nil {
		t.Fatal(err)
	}
	assertNoSecretAcrossAllReportFormats(t, "second-order-offline", &offlineRep,
		"CREDMARK_HEXFAKE", "CREDMARK_SPLITBRK", "CREDMARK_BADCT",
		"CREDMARK_QUOTED_KV", "CREDMARK_ESC_KV",
		"CREDMARK_XML_PI", "CREDMARK_XML_PITARGET", "CREDMARK_XML_DIR",
		"/Users/alice", "file_7", "id_7.txt", "user_7")
}

func TestMixedEscapeCredentialEcho(t *testing.T) {
	for _, source := range []string{"URL", "Referer", "Refresh", "Location", "Content-Location", "Link"} {
		t.Run(source, func(t *testing.T) {
			const path = "/p?access_token=a%ZZCREDMARK%26b"
			const reply = `{"user_a%ZZCREDMARK&b":true,"safe":true}`
			client := &http.Client{Transport: concRoundTrip(func(req *http.Request) (*http.Response, error) {
				h := http.Header{"Content-Type": {"application/json"}}
				switch source {
				case "URL", "Referer":
				case "Link":
					h.Set(source, "<"+path+">; rel=next")
				case "Refresh":
					h.Set(source, "0; url="+path)
				default:
					h.Set(source, path)
				}
				return &http.Response{Request: req, StatusCode: 200, Header: h, Body: io.NopCloser(strings.NewReader(reply))}, nil
			})}
			u := "/"
			if source == "URL" {
				u = path
			}
			s := NewStep("echo").GET(u)
			if source == "Referer" {
				s.WithHeader(source, path)
			}
			if rootfile.SupportsAtomicWrite {
				s.Validate().AssertSchemaDrift("$", "echo.schema.json")
			}
			dir := t.TempDir()
			r := NewRunner(nil).AllowWithoutEnv().WithHTTPClient(client).WithOutput(io.Discard).WithWorkDir(dir).WithUpdateSchemas(rootfile.SupportsAtomicWrite).WithReportFormats(ReportFormatNone).WithRedact(RedactStrict, true)
			if err := r.Run(&TestCase{Config: NewConfig("echo").SetBaseURL("https://echo.invalid"), TestSteps: []IStep{s}}); err != nil {
				t.Fatal(err)
			}
			if strings.Contains(r.LastReport().Cases[0].Steps[0].Response.Body, "CREDMARK") {
				t.Error("response retained credential")
			}
			if rootfile.SupportsAtomicWrite {
				b, err := os.ReadFile(filepath.Join(dir, "echo.schema.json"))
				if err != nil || !bytes.Contains(b, []byte(`"safe"`)) || bytes.Contains(b, []byte("CREDMARK")) {
					t.Errorf("unsafe or missing baseline: %v", err)
				}
			}
			assertNoSecretAcrossAllReportFormats(t, source, r.LastReport(), "CREDMARK")
		})
	}
}
