package fox_test

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/eastsheen-dev/fox-runner/fox"
	"github.com/eastsheen-dev/fox-runner/fox/catalog"
	"github.com/eastsheen-dev/fox-runner/fox/internal/contracttest"
	"gopkg.in/yaml.v3"
)

func TestDynamicHeadersPatchMergeAndDeleteGoDSL(t *testing.T) {
	type capturedReq struct {
		headers http.Header
	}
	var captured []capturedReq
	client := &http.Client{Transport: rtFunc(func(req *http.Request) (*http.Response, error) {
		captured = append(captured, capturedReq{headers: req.Header.Clone()})
		return memResp(200, `{"code":0}`, nil), nil
	})}

	tc := &fox.TestCase{
		Config: fox.NewConfig("dyn_headers_patch").
			SetBaseURL("https://mock.invalid").
			WithHeaders(map[string]string{
				"X-Device-ID": "default-dev-001",
				"X-Keep":      "keep-me",
			}).
			WithVariables(map[string]any{
				"token": "live_tok_abcdef123456",
			}),
		TestSteps: []fox.IStep{
			fox.NewStep("hdr-$name").
				POST("/save").
				WithHeaders("$extraHeaders").
				WithJSON(map[string]any{"ok": true}).
				WithParameters([]map[string]any{
					{
						"name": "patch_two_keys",
						"extraHeaders": map[string]any{
							"X-Auth-Token":  "expired_token_123",
							"X-App-Version": "1.0.0",
						},
					},
					{
						"name": "delete_device_and_scalars",
						"extraHeaders": map[string]any{
							"X-Auth-Token": "$token",
							"X-Device-ID":  nil,
							"X-Num":        42,
							"X-Flag":       true,
						},
					},
					{
						"name":         "nil_patch_noop",
						"extraHeaders": nil,
					},
				}).
				Validate().AssertEqual("status_code", 200),
		},
	}

	r := fox.NewRunner(nil).WithEnv("sit").WithRedact(fox.RedactMask, false).WithOutput(io.Discard).WithHTTPClient(client)
	if err := r.Run(tc); err != nil {
		t.Fatalf("dynamic headers run failed: %v", err)
	}
	if len(captured) != 3 {
		t.Fatalf("expected 3 requests, got %d", len(captured))
	}

	// Row 1: merged listed keys, preserved config headers.
	h1 := captured[0].headers
	if h1.Get("X-Keep") != "keep-me" || h1.Get("X-Device-ID") != "default-dev-001" {
		t.Fatalf("row 1 should preserve inherited config headers: %+v", h1)
	}
	if h1.Get("X-Auth-Token") != "expired_token_123" || h1.Get("X-App-Version") != "1.0.0" {
		t.Fatalf("row 1 missing patched headers: %+v", h1)
	}

	// Row 2: deleted X-Device-ID via nil, expanded $token, formatted scalar values, preserved X-Keep.
	h2 := captured[1].headers
	if h2.Get("X-Keep") != "keep-me" {
		t.Fatalf("row 2 should preserve X-Keep: %+v", h2)
	}
	if len(h2.Values("X-Device-ID")) != 0 {
		t.Fatalf("row 2 should completely omit nil-deleted X-Device-ID, got %+v", h2.Values("X-Device-ID"))
	}
	if h2.Get("X-Auth-Token") != "live_tok_abcdef123456" || h2.Get("X-Num") != "42" || h2.Get("X-Flag") != "true" {
		t.Fatalf("row 2 unexpected patched headers: %+v", h2)
	}

	// Row 3: nil patch is a no-op; config headers preserved.
	h3 := captured[2].headers
	if h3.Get("X-Keep") != "keep-me" || h3.Get("X-Device-ID") != "default-dev-001" {
		t.Fatalf("row 3 nil patch should keep config headers: %+v", h3)
	}

	// Redaction must still mask dynamically patched sensitive headers in report.
	rawRep, _ := r.LastReport().MarshalJSONBytes()
	if strings.Contains(string(rawRep), "live_tok_abcdef123456") || strings.Contains(string(rawRep), "expired_token_123") {
		t.Fatalf("report leaked dynamically patched sensitive headers:\n%s", string(rawRep))
	}
}

func TestWithoutHeadersAndDeterministicCallOrder(t *testing.T) {
	var got http.Header
	client := &http.Client{Transport: rtFunc(func(req *http.Request) (*http.Response, error) {
		got = req.Header.Clone()
		return memResp(200, `{"code":0}`, nil), nil
	})}

	tc := &fox.TestCase{
		Config: fox.NewConfig("order_and_delete").
			SetBaseURL("https://mock.invalid").
			WithHeaders(map[string]string{
				"X-Device-ID": "dev-1",
				"X-A":         "from-cfg",
			}),
		TestSteps: []fox.IStep{
			fox.NewStep("order").
				POST("/check").
				WithHeaders(map[string]string{"x-token": "v1"}).
				WithHeader("X-Token", "v2").
				WithoutHeaders("x-device-id", "Content-Type", "X-A").
				WithHeader("x-a", "restored").
				WithJSON(map[string]any{"n": 1}).
				Validate().AssertEqual("status_code", 200),
		},
	}

	if err := fox.NewRunner(nil).WithEnv("sit").WithOutput(io.Discard).WithHTTPClient(client).Run(tc); err != nil {
		t.Fatalf("order/delete run failed: %v", err)
	}
	if got.Get("X-Token") != "v2" {
		t.Fatalf("expected deterministic later-call override X-Token=v2, got %+v", got)
	}
	if len(got.Values("X-Device-ID")) != 0 {
		t.Fatalf("expected WithoutHeaders to delete X-Device-ID, got %+v", got)
	}
	if len(got.Values("Content-Type")) != 0 {
		t.Fatalf("expected WithoutHeaders(Content-Type) to omit default JSON Content-Type, got %+v", got)
	}
	if got.Get("X-A") != "restored" {
		t.Fatalf("expected WithHeader after WithoutHeaders to restore X-A, got %+v", got)
	}

	// Invalid WithHeaders argument type must return ErrConfig.
	badTC := &fox.TestCase{
		Config:    fox.NewConfig("bad_hdr").SetBaseURL("https://mock.invalid").WithVariables(map[string]any{"notMap": 123}),
		TestSteps: []fox.IStep{fox.NewStep("bad").GET("/check").WithHeaders("$notMap")},
	}
	if err := fox.NewRunner(nil).WithEnv("sit").WithOutput(io.Discard).WithHTTPClient(client).Run(badTC); err == nil || fox.KindOf(err) != fox.ErrConfig {
		t.Fatalf("expected ErrConfig when headers var resolves to non-map, got %v (kind=%s)", err, fox.KindOf(err))
	}
}

func TestDynamicHeadersDeclarativeYAMLAndSchema(t *testing.T) {
	yamlSpec := `
config:
  id: DEMO_yaml_dynamic_headers
  name: YAML动态Headers补丁与删除
  base_url: https://mock.invalid
  headers:
    X-Device-ID: default-dev
    X-Keep: keep-val
  variables:
    tok: tok_from_yaml_123456

teststeps:
  - name: "hdr-$caseName"
    parameters:
      - name: H01_patch_var
        caseName: H01_patch_var
        extraHeaders:
          X-Auth-Token: "$tok"
          X-Version: 2
      - name: H02_delete_device
        caseName: H02_delete_device
        extraHeaders:
          X-Device-ID: null
          X-Flag: true
    continue_on_error: true
    request:
      method: POST
      url: /save
      headers: "$extraHeaders"
      json:
        ok: true
    validate:
      - eq: [status_code, 200]
  - name: static-null-delete
    request:
      method: GET
      url: /ping
      headers:
        X-Device-ID: null
        X-Custom: 99
    validate:
      - eq: [status_code, 200]
`
	// 1. Validate YAML spec against docs/fox-case.schema.json.
	schemas, err := contracttest.LoadSchemaDir("../docs")
	if err != nil {
		t.Fatalf("LoadSchemaDir: %v", err)
	}
	var parsed any
	if err := yaml.Unmarshal([]byte(yamlSpec), &parsed); err != nil {
		t.Fatalf("yaml.Unmarshal: %v", err)
	}
	rawJSON, err := json.Marshal(parsed)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	if err := schemas.ValidateBytes("fox-case.schema.json", rawJSON); err != nil {
		t.Fatalf("YAML dynamic headers failed fox-case.schema.json validation: %v", err)
	}

	// 2. Execute YAML case and verify headers on all 3 requests.
	var seen []http.Header
	client := &http.Client{Transport: rtFunc(func(req *http.Request) (*http.Response, error) {
		seen = append(seen, req.Header.Clone())
		return memResp(200, `{"code":0}`, nil), nil
	})}
	tmp := t.TempDir()
	yamlPath := filepath.Join(tmp, "dyn_headers.yaml")
	if err := os.WriteFile(yamlPath, []byte(yamlSpec), 0o600); err != nil {
		t.Fatal(err)
	}
	tc, err := fox.LoadTestCaseFile(yamlPath)
	if err != nil {
		t.Fatalf("LoadTestCaseFile: %v", err)
	}
	if err := fox.NewRunner(nil).WithEnv("sit").WithOutput(io.Discard).WithHTTPClient(client).Run(tc); err != nil {
		t.Fatalf("YAML dynamic headers run failed: %v", err)
	}
	if len(seen) != 3 {
		t.Fatalf("expected 3 HTTP calls, got %d", len(seen))
	}
	if seen[0].Get("X-Auth-Token") != "tok_from_yaml_123456" || seen[0].Get("X-Version") != "2" || seen[0].Get("X-Device-ID") != "default-dev" {
		t.Fatalf("YAML row 1 headers mismatch: %+v", seen[0])
	}
	if len(seen[1].Values("X-Device-ID")) != 0 || seen[1].Get("X-Keep") != "keep-val" || seen[1].Get("X-Flag") != "true" {
		t.Fatalf("YAML row 2 headers mismatch: %+v", seen[1])
	}
	if len(seen[2].Values("X-Device-ID")) != 0 || seen[2].Get("X-Keep") != "keep-val" || seen[2].Get("X-Custom") != "99" {
		t.Fatalf("YAML static null delete headers mismatch: %+v", seen[2])
	}

	// 3. Static catalog scan handles string request.headers cleanly.
	tcDir := filepath.Join(tmp, "tcroot")
	caseDir := filepath.Join(tcDir, "demo", "app")
	_ = os.MkdirAll(caseDir, 0o755)
	_ = os.WriteFile(filepath.Join(tcDir, "envs.json"), []byte(`{"envs":["sit"]}`), 0o600)
	_ = os.WriteFile(filepath.Join(caseDir, "dyn_headers.yaml"), []byte(yamlSpec), 0o600)
	cat, err := catalog.ScanEntrypoints(tcDir, catalog.CatalogOptions{})
	if err != nil || len(cat.Interfaces) != 1 {
		t.Fatalf("ScanEntrypoints failed on YAML dynamic headers: err=%v cat=%+v", err, cat)
	}

	// 4. Invalid YAML request.headers must fail statically during ScanEntrypoints (not only at runtime).
	badDir := filepath.Join(tmp, "tcbad")
	badCaseDir := filepath.Join(badDir, "demo", "app")
	_ = os.MkdirAll(badCaseDir, 0o755)
	_ = os.WriteFile(filepath.Join(badDir, "envs.json"), []byte(`{"envs":["sit"]}`), 0o600)
	_ = os.WriteFile(filepath.Join(badCaseDir, "bad_hdr.yaml"), []byte("config:\n  id: BAD_hdr\n  name: bad\nteststeps:\n  - name: s\n    request:\n      method: GET\n      url: /ok\n      headers: 123\n"), 0o600)
	if _, err := catalog.ScanEntrypoints(badDir, catalog.CatalogOptions{}); err == nil {
		t.Fatalf("expected ScanEntrypoints to reject non-object/non-string request.headers")
	}
}

func TestDynamicHeadersEdgeCases_NoDoubleEvalAndCookieAndUploadSuppress(t *testing.T) {
	var seen []http.Header
	client := &http.Client{Transport: rtFunc(func(req *http.Request) (*http.Response, error) {
		seen = append(seen, req.Header.Clone())
		switch req.URL.Path {
		case "/seed-cookie":
			return memResp(200, `{"tok":"raw$dollar$notavar"}`, map[string]string{
				"Set-Cookie": "sid=jar_cookie_secret; Path=/",
			}), nil
		default:
			return memResp(200, `{"code":0}`, nil), nil
		}
	})}

	tc := &fox.TestCase{
		Config: fox.NewConfig("hdr_edge_cases").
			SetBaseURL("https://mock.invalid").
			WithCookie("cfg_c", "cfg_cookie_val").
			WithHeaders(map[string]string{
				"X-Foo": "from-cfg",
			}),
		TestSteps: []fox.IStep{
			// Step 1: Receive Set-Cookie into sessionJar AND extract token containing literal `$`.
			fox.NewStep("seed").GET("/seed-cookie").
				Extract().WithJSONPath("$.tok", "rawTok").
				Validate().AssertEqual("status_code", 200),

			// Step 2: Variable headers map with `$`-containing token MUST NOT be double-evaluated,
			//         and WithoutHeaders(" Cookie ", " X-Foo ") MUST suppress jar + case cookies and X-Foo.
			fox.NewStep("no-double-eval-and-no-cookie").
				POST("/check").
				WithVariables(map[string]any{
					"dynHdrs": map[string]any{
						"X-Raw-Token": "$rawTok",
					},
				}).
				WithHeaders("$dynHdrs").
				WithoutHeaders(" Cookie ", " X-Foo ").
				Validate().AssertEqual("status_code", 200),

			// Step 3: Multipart upload with WithoutHeaders("Content-Type") MUST omit Content-Type.
			fox.NewStep("upload-no-ct").
				POST("/upload").
				WithUploadBytes("file", "a.txt", "text/plain", []byte("hello")).
				WithoutHeaders("Content-Type").
				Validate().AssertEqual("status_code", 200),
		},
	}

	if err := fox.NewRunner(nil).WithEnv("sit").WithOutput(io.Discard).WithHTTPClient(client).Run(tc); err != nil {
		t.Fatalf("header edge cases run failed: %v", err)
	}
	if len(seen) != 3 {
		t.Fatalf("expected 3 requests, got %d", len(seen))
	}
	if seen[1].Get("X-Raw-Token") != "raw$dollar$notavar" {
		t.Fatalf("expected literal token with $ preserved without double evaluation, got %q", seen[1].Get("X-Raw-Token"))
	}
	if len(seen[1].Values("Cookie")) != 0 {
		t.Fatalf("expected WithoutHeaders(Cookie) to suppress jar and case cookies, got %+v", seen[1].Values("Cookie"))
	}
	if len(seen[1].Values("X-Foo")) != 0 {
		t.Fatalf("expected padded WithoutHeaders(' X-Foo ') to remove X-Foo, got %+v", seen[1].Values("X-Foo"))
	}
	if len(seen[2].Values("Content-Type")) != 0 {
		t.Fatalf("expected upload WithoutHeaders(Content-Type) to omit Content-Type, got %+v", seen[2].Values("Content-Type"))
	}
}

func TestReReviewFix_P1_07_DeleteCookiePlusStepCookieDoesNotReviveInherited(t *testing.T) {
	runScenario := func(jarEnabled bool) {
		var seenCookies []string
		client := &http.Client{Transport: rtFunc(func(req *http.Request) (*http.Response, error) {
			seenCookies = append(seenCookies, req.Header.Get("Cookie"))
			if req.URL.Path == "/seed" {
				return memResp(200, `{"code":0}`, map[string]string{
					"Set-Cookie": "jar_tok=secret_jar; Path=/",
				}), nil
			}
			return memResp(200, `{"code":0}`, nil), nil
		})}

		cfg := fox.NewConfig("cookie_delete_plus_step").
			SetBaseURL("https://mock.invalid").
			WithCookieJar(jarEnabled).
			WithCookie("cfg_tok", "secret_cfg")

		tc := &fox.TestCase{
			Config: cfg,
			TestSteps: []fox.IStep{
				fox.NewStep("seed").GET("/seed").Validate().AssertEqual("status_code", 200),
				fox.NewStep("without-plus-step").
					POST("/check1").
					WithoutHeaders("Cookie").
					WithCookie("ab", "1").
					Validate().AssertEqual("status_code", 200),
				fox.NewStep("nil-patch-plus-step").
					POST("/check2").
					WithHeaders(map[string]any{"Cookie": nil}).
					WithCookie("ab", "2").
					Validate().AssertEqual("status_code", 200),
			},
		}

		if err := fox.NewRunner(nil).WithEnv("sit").WithOutput(io.Discard).WithHTTPClient(client).Run(tc); err != nil {
			t.Fatalf("jar=%v run failed: %v", jarEnabled, err)
		}
		if len(seenCookies) != 3 {
			t.Fatalf("jar=%v expected 3 requests, got %d", jarEnabled, len(seenCookies))
		}
		for i, want := range []string{"ab=1", "ab=2"} {
			got := seenCookies[i+1]
			if got != want {
				t.Fatalf("jar=%v step %d expected ONLY %q (no revived jar_tok/cfg_tok), got %q", jarEnabled, i+2, want, got)
			}
		}
	}

	runScenario(true)
	runScenario(false)
}
