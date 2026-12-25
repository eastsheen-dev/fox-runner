package fox_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/eastsheen-dev/fox-runner/fox"
	"github.com/eastsheen-dev/fox-runner/fox/catalog"
)

type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func memResp(status int, body string, headers map[string]string) *http.Response {
	rec := httptest.NewRecorder()
	for k, v := range headers {
		rec.Header().Set(k, v)
	}
	if rec.Header().Get("Content-Type") == "" {
		rec.Header().Set("Content-Type", "application/json")
	}
	rec.WriteHeader(status)
	_, _ = rec.WriteString(body)
	return rec.Result()
}

func TestBatch1_WP2_SafeRetryAndCookieIdempotency(t *testing.T) {
	// 1. Non-idempotent POST after WroteHeaders MUST NOT retry.
	var postWroteCalls atomic.Int32
	clientWrote := &http.Client{Transport: rtFunc(func(req *http.Request) (*http.Response, error) {
		postWroteCalls.Add(1)
		if tr := httptrace.ContextClientTrace(req.Context()); tr != nil && tr.WroteHeaders != nil {
			tr.WroteHeaders()
		}
		return nil, io.ErrUnexpectedEOF
	})}
	tcNoReplay := &fox.TestCase{
		Config: fox.NewConfig("post_wrote_no_retry").
			SetBaseURL("https://mock.invalid").
			WithRetryPolicy(fox.RetryPolicy{Max: 2, Backoff: time.Millisecond}),
		TestSteps: []fox.IStep{
			fox.NewStep("create").POST("/orders").WithJSON(map[string]any{"n": 1}),
		},
	}
	err := fox.NewRunner(nil).WithEnv("sit").WithOutput(io.Discard).WithHTTPClient(clientWrote).Run(tcNoReplay)
	if err == nil || postWroteCalls.Load() != 1 {
		t.Fatalf("expected non-idempotent POST to stop after 1 written attempt, calls=%d err=%v", postWroteCalls.Load(), err)
	}

	// 2. Non-idempotent POST failing BEFORE write (e.g. dial error) + Idempotent() POST after write MUST retry,
	//    and Cookie header must never duplicate across retries.
	var preWriteCalls atomic.Int32
	var seenCookies []string
	clientPreWrite := &http.Client{Transport: rtFunc(func(req *http.Request) (*http.Response, error) {
		n := preWriteCalls.Add(1)
		seenCookies = append(seenCookies, req.Header.Get("Cookie"))
		if n == 1 {
			dialErr := errors.New("dial connect refused before write")
			if tr := httptrace.ContextClientTrace(req.Context()); tr != nil && tr.ConnectDone != nil {
				tr.ConnectDone("tcp", "mock.invalid:443", dialErr)
			}
			return nil, dialErr
		}
		return memResp(200, `{"ok":true}`, nil), nil
	})}
	tcPreWrite := &fox.TestCase{
		Config: fox.NewConfig("post_prewrite_retry").
			SetBaseURL("https://mock.invalid").
			WithCookie("sid", "abc").
			WithRetryPolicy(fox.RetryPolicy{Max: 2, Backoff: time.Millisecond}),
		TestSteps: []fox.IStep{
			fox.NewStep("create").POST("/orders").WithCookie("step_c", "1").Validate().AssertEqual("status_code", 200),
		},
	}
	rPre := fox.NewRunner(nil).WithEnv("sit").WithOutput(io.Discard).WithHTTPClient(clientPreWrite)
	if err := rPre.Run(tcPreWrite); err != nil {
		t.Fatalf("expected pre-write POST retry to succeed: %v", err)
	}
	if preWriteCalls.Load() != 2 || len(seenCookies) != 2 || seenCookies[0] != seenCookies[1] {
		t.Fatalf("cookie duplication or wrong retry count: calls=%d cookies=%q", preWriteCalls.Load(), seenCookies)
	}
	if len(rPre.LastReport().Cases[0].Steps[0].Attempts) != 2 {
		t.Fatalf("expected 2 attempt records, got %+v", rPre.LastReport().Cases[0].Steps[0].Attempts)
	}

	// 3. Idempotent() POST retries even after WroteRequest, while platform mode forces 0 retries.
	var idemCalls atomic.Int32
	clientIdem := &http.Client{Transport: rtFunc(func(req *http.Request) (*http.Response, error) {
		n := idemCalls.Add(1)
		if tr := httptrace.ContextClientTrace(req.Context()); tr != nil && tr.WroteRequest != nil {
			tr.WroteRequest(httptrace.WroteRequestInfo{})
		}
		if n == 1 {
			return nil, io.ErrUnexpectedEOF
		}
		return memResp(200, `{"ok":true}`, nil), nil
	})}
	tcIdem := &fox.TestCase{
		Config: fox.NewConfig("post_idempotent").
			SetBaseURL("https://mock.invalid").
			WithRetryPolicy(fox.RetryPolicy{Max: 1, Backoff: time.Millisecond}),
		TestSteps: []fox.IStep{
			fox.NewStep("put-like").POST("/idempotent").Idempotent().Validate().AssertEqual("status_code", 200),
		},
	}
	if err := fox.NewRunner(nil).WithEnv("sit").WithOutput(io.Discard).WithHTTPClient(clientIdem).Run(tcIdem); err != nil || idemCalls.Load() != 2 {
		t.Fatalf("expected Idempotent() POST to retry and pass: calls=%d err=%v", idemCalls.Load(), err)
	}

	// Platform mode forces automaticRetries=0.
	idemCalls.Store(0)
	suite := fox.NewSuite()
	_ = suite.Register(fox.CaseEntry{ID: "plat_no_retry", Factory: func() fox.ITestCase { return tcIdem }})
	var logBuf bytes.Buffer
	_, pErr := fox.NewRunner(nil).WithOutput(&logBuf).WithHTTPClient(clientIdem).RunPlatform(fox.PlatformRunConfig{
		Env:              "sit",
		TenantID:         "t1",
		ProjectID:        "p1",
		BusinessModuleID: "m1",
	}, suite.List())
	if pErr == nil || idemCalls.Load() != 1 || !strings.Contains(logBuf.String(), "automaticRetries=0") {
		t.Fatalf("expected platform mode to force 0 retries: calls=%d err=%v log=%s", idemCalls.Load(), pErr, logBuf.String())
	}
}

func TestBatch1_WP4_EnvGuardsAndSkippedCaseReports(t *testing.T) {
	t.Setenv("FOX_ENV", "")
	t.Setenv("FOX_CONFIRM_ENV", "")

	// Config.WithEnv("sit") must NOT bypass unset FOX_ENV!
	tc := &fox.TestCase{
		Config: fox.NewConfig("cfg_env_no_bypass").SetBaseURL("https://mock.invalid").WithEnv("sit"),
		TestSteps: []fox.IStep{
			fox.NewStep("ping").GET("/ping"),
		},
	}
	err := fox.NewRunner(nil).WithOutput(io.Discard).Run(tc)
	if err == nil || fox.KindOf(err) != fox.ErrGate {
		t.Fatalf("expected ErrGate when FOX_ENV is unset despite Config.WithEnv, got: %v", err)
	}

	// Protected env requires confirmation.
	fox.RegisterEnvPolicy("pro")
	t.Cleanup(func() { fox.RegisterEnvPolicy() })

	err = fox.NewRunner(nil).WithEnv("pro").WithOutput(io.Discard).Run(tc)
	if err == nil || fox.KindOf(err) != fox.ErrGate {
		t.Fatalf("expected ErrGate for unconfirmed protected env pro, got: %v", err)
	}

	// Confirmed pro runs, and sit-only case is marked skipped with 0 HTTP calls,
	// JUnit <skipped>, and safe-report top-level state == "passed".
	var calls atomic.Int32
	client := &http.Client{Transport: rtFunc(func(req *http.Request) (*http.Response, error) {
		calls.Add(1)
		return memResp(200, `{}`, nil), nil
	})}
	repDir := t.TempDir()
	r := fox.NewRunner(nil).WithEnv("pro").WithConfirmEnv("pro").WithReportDir(repDir).WithOutput(io.Discard).WithHTTPClient(client)
	if err := r.Run(tc); err != nil {
		t.Fatalf("expected sit-only case to skip cleanly on confirmed pro: %v", err)
	}
	if calls.Load() != 0 {
		t.Fatalf("expected 0 HTTP calls for skipped case, got %d", calls.Load())
	}
	rep := r.LastReport()
	if len(rep.Cases) != 1 || rep.Cases[0].State != "skipped" {
		t.Fatalf("expected skipped CaseReport, got %+v", rep.Cases)
	}
	junitRaw, err := os.ReadFile(rep.ArtifactPath(repDir, ".junit.xml"))
	if err != nil || !strings.Contains(string(junitRaw), "<skipped") {
		t.Fatalf("expected <skipped> in JUnit XML: err=%v xml=%s", err, string(junitRaw))
	}
	safeRaw, err := rep.MarshalSafeReportV1(fox.SafeReportOptions{EnvironmentID: "pro"})
	if err != nil {
		t.Fatalf("MarshalSafeReportV1 failed: %v", err)
	}
	var safeDoc map[string]any
	if err := json.Unmarshal(safeRaw, &safeDoc); err != nil || safeDoc["state"] != "passed" {
		t.Fatalf("top-level safe-report state must be passed when all cases skipped/passed, got %v (err=%v)", safeDoc["state"], err)
	}
}

func TestBatch1_WP5_WP6_VariablesAndSubCaseContracts(t *testing.T) {
	// Custom V2 function receiving native map & slice values.
	fox.RegisterFuncV2("batch1_sum_len", func(ctx *fox.FuncContext, args ...any) (any, error) {
		if len(args) != 2 {
			return nil, errors.New("want 2 args")
		}
		m, ok1 := args[0].(map[string]any)
		arr, ok2 := args[1].([]any)
		if !ok1 || !ok2 {
			return nil, errors.New("expected native map and slice")
		}
		envVal, _ := ctx.Get("envTag")
		return len(m) + len(arr) + len(envVal.(string)), nil
	})

	var gotPayload map[string]any
	client := &http.Client{Transport: rtFunc(func(req *http.Request) (*http.Response, error) {
		switch req.URL.Path {
		case "/step1":
			return memResp(200, `{"body":{"token":"not-stripped"},"a.b":{"c":"quoted-dot"},"a*b":[{"d":99}],"shared":"from-extract"}`, nil), nil
		case "/sub":
			raw, _ := io.ReadAll(req.Body)
			_ = json.Unmarshal(raw, &gotPayload)
			return memResp(200, `{"subOut":"ok"}`, nil), nil
		default:
			return memResp(404, `{}`, nil), nil
		}
	})}

	sub := &fox.TestCase{
		Config: fox.NewConfig("contract_sub").
			AsSubCase().
			RequireVars("reqInput").
			OptionalVars(map[string]any{"optLimit": 25}).
			ExportVars("subOut"),
		TestSteps: []fox.IStep{
			fox.NewStep("sub-call").POST("/sub").WithJSON(map[string]any{
				"req":       "$reqInput",
				"opt":       "$optLimit",
				"implicit":  "$undeclaredParent",
				"plat":      "${PLATFORM(shared)}",
				"over":      "$shared",
				"escaped":   "$$100",
				"dollar":    "$$",
				"jsonArr":   "arr=$arrVal",
				"v2Typed":   "${batch1_sum_len($objVal, $arrVal)}",
				"bodyField": "$exactBodyTok",
				"dotKey":    "$dotKeyVal",
				"wildKey":   "$wildKeyVal",
			}).Extract().WithJSONPath("$.subOut", "subOut").Validate().AssertEqual("status_code", 200),
		},
	}

	// Missing RequireVars must fail fast with 0 HTTP requests to /sub and call chain in error.
	badMain := &fox.TestCase{
		Config: fox.NewConfig("parent_missing_req").SetBaseURL("https://mock.invalid"),
		TestSteps: []fox.IStep{
			fox.NewStep("call-sub").CallRefCase(sub),
		},
	}
	err := fox.NewRunner(nil).WithEnv("sit").WithOutput(io.Discard).WithHTTPClient(client).Run(badMain)
	if err == nil || fox.KindOf(err) != fox.ErrConfig || !strings.Contains(err.Error(), "parent_missing_req -> contract_sub") || !strings.Contains(err.Error(), "reqInput") {
		t.Fatalf("expected RequireVars error with call chain, got: %v", err)
	}

	// Full run exercising precedence (Step > Session > Platform > Config), OptionalVars shielding,
	// nested DynamicSteps var stack, $$ escape, $.body.token, $['a.b'].c, RegisterFuncV2, and implicit read warning.
	var outerVarAfterInner string
	var hookSawStepVar string
	goodMain := &fox.TestCase{
		Config: fox.NewConfig("parent_ok").
			SetBaseURL("https://mock.invalid").
			WithVariables(map[string]any{
				"shared":           "from-config",
				"optLimit":         999, // must be shielded by sub-case OptionalVars default (25)!
				"undeclaredParent": "leaked-val",
				"envTag":           "sit",
				"objVal":           map[string]any{"k1": 1, "k2": 2},
				"arrVal":           []any{"x", "y"},
			}),
		TestSteps: []fox.IStep{
			fox.NewStep("s1").POST("/step1").
				Extract().
				WithJSONPath("$.body.token", "exactBodyTok").
				WithJSONPath("$['a.b'].c", "dotKeyVal").
				WithJSONPath(`$["a*b"][0].d`, "wildKeyVal").
				WithJSONPath("$.shared", "shared"),
			fox.NewStep("dyn").WithVariables(map[string]any{"outerStep": "keep-me"}).DynamicSteps(func(_ *fox.DynamicContext) ([]fox.IStep, error) {
				return []fox.IStep{
					fox.NewStep("call-sub").
						WithVariables(map[string]any{"reqInput": "passed-req"}).
						CallRefCase(sub).
						TeardownHook(func(ctx *fox.HookContext) error {
							hookSawStepVar, _ = ctx.Vars["reqInput"].(string)
							return nil
						}),
					fox.NewStep("verify-outer").DynamicSteps(func(dctx *fox.DynamicContext) ([]fox.IStep, error) {
						outerVarAfterInner = dctx.GetString("outerStep")
						return nil, nil
					}),
				}, nil
			}),
		},
	}

	var logBuf bytes.Buffer
	r := fox.NewRunner(nil).
		WithEnv("sit").
		WithPlatformVars(map[string]any{"shared": "from-platform"}).
		WithOutput(&logBuf).
		WithHTTPClient(client)
	if err := r.Run(goodMain); err != nil {
		t.Fatalf("goodMain failed: %v", err)
	}
	if outerVarAfterInner != "keep-me" || hookSawStepVar != "passed-req" {
		t.Fatalf("step var stack broken: outer=%q hook=%q", outerVarAfterInner, hookSawStepVar)
	}
	if gotPayload["over"] != "from-extract" || gotPayload["plat"] != "from-platform" {
		t.Fatalf("expected Session > Platform and ${PLATFORM(...)} bypass, got payload=%+v", gotPayload)
	}
	if gotPayload["opt"] != float64(25) {
		t.Fatalf("expected OptionalVars default 25 to shield parent optLimit=999, got %v", gotPayload["opt"])
	}
	if gotPayload["escaped"] != "$100" || gotPayload["dollar"] != "$" {
		t.Fatalf("$$ escape mismatch: %+v", gotPayload)
	}
	if gotPayload["bodyField"] != "not-stripped" || gotPayload["dotKey"] != "quoted-dot" || gotPayload["wildKey"] != float64(99) {
		t.Fatalf("JSONPath fixes mismatch: %+v", gotPayload)
	}
	if gotPayload["jsonArr"] != `arr=["x","y"]` || gotPayload["v2Typed"] != float64(7) {
		t.Fatalf("formatScalar / RegisterFuncV2 mismatch: %+v", gotPayload)
	}
	subStepWarnings := r.LastReport().Cases[0].Steps[1].SubCase.Steps[0].Warnings
	joinedWarnings := strings.Join(subStepWarnings, "\n")
	if !strings.Contains(joinedWarnings, `"undeclaredParent"`) || strings.Contains(joinedWarnings, `"reqInput"`) || strings.Contains(joinedWarnings, `"optLimit"`) {
		t.Fatalf("expected opt-in implicit parent read warning for undeclaredParent (and not declared reqInput/optLimit), got %+v", subStepWarnings)
	}

	// Isolated() sub-case + Levenshtein suggestion on undefined variable.
	isoSub := &fox.TestCase{
		Config: fox.NewConfig("iso_sub").AsSubCase().Isolated(),
		TestSteps: []fox.IStep{
			fox.NewStep("use-typo").POST("/sub").WithJSON(map[string]any{"x": "$reqInpt"}),
		},
	}
	isoMain := &fox.TestCase{
		Config: fox.NewConfig("iso_parent").SetBaseURL("https://mock.invalid").WithVariables(map[string]any{"reqInpt": "parent-hidden"}),
		TestSteps: []fox.IStep{
			fox.NewStep("call-iso").WithVariables(map[string]any{"reqInput": "explicit"}).CallRefCase(isoSub),
		},
	}
	err = fox.NewRunner(nil).WithEnv("sit").WithOutput(io.Discard).WithHTTPClient(client).Run(isoMain)
	if err == nil || !strings.Contains(err.Error(), "did you mean: reqInput?") {
		t.Fatalf("expected Isolated() block + Levenshtein suggestion for reqInput, got: %v", err)
	}

	// Typed assertion failure message ("200"(string) vs 200(number)).
	typeClient := &http.Client{Transport: rtFunc(func(req *http.Request) (*http.Response, error) {
		return memResp(200, `{"code":"200"}`, nil), nil
	})}
	tcTypeMismatch := &fox.TestCase{
		Config: fox.NewConfig("type_msg").SetBaseURL("https://mock.invalid"),
		TestSteps: []fox.IStep{
			fox.NewStep("check").GET("/x").Validate().AssertEqual("$.code", 200),
		},
	}
	err = fox.NewRunner(nil).WithEnv("sit").WithOutput(io.Discard).WithHTTPClient(typeClient).Run(tcTypeMismatch)
	if err == nil || !strings.Contains(err.Error(), `200(number)`) || !strings.Contains(err.Error(), `"200"(string)`) {
		t.Fatalf("expected typed value diff in assertion error, got: %v", err)
	}
}

func TestBatch1_WP7_WP8_CatalogAndPanicIsolation(t *testing.T) {
	// 1. --check and --stdout together must return exit 2.
	var out, errBuf bytes.Buffer
	if code := catalog.CatalogMain([]string{"sync", "--check", "--stdout"}, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 for --check --stdout, got %d", code)
	}

	// 2. Duplicate ID in Suite.Register must return error; Suite.Replace succeeds.
	suite := fox.NewSuite()
	if err := suite.Register(fox.CaseEntry{ID: "dup_1", Factory: func() fox.ITestCase { return &fox.TestCase{Config: fox.NewConfig("dup_1")} }}); err != nil {
		t.Fatal(err)
	}
	if err := suite.Register(fox.CaseEntry{ID: "dup_1", Factory: func() fox.ITestCase { return &fox.TestCase{Config: fox.NewConfig("dup_1")} }}); err == nil {
		t.Fatal("expected duplicate ID error from Suite.Register")
	}
	if err := suite.Replace(fox.CaseEntry{ID: "dup_1", Factory: func() fox.ITestCase { return &fox.TestCase{Config: fox.NewConfig("dup_1")} }}); err != nil {
		t.Fatalf("expected Suite.Replace to succeed: %v", err)
	}

	// 3. Unresolvable URL in exported 0-arg TestCase fails ScanEntrypoints with file:line,
	//    while //fox:url directive, constant folding, dot-import, inline CallRefCase isolation,
	//    ExportVars filtering, RequireVars/OptionalVars/SensitiveVars, and root testcase/*.go succeed.
	badDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(badDir, "bad.go"), []byte(`package testcase
import "github.com/eastsheen-dev/fox-runner/fox"
func dynURL() string { return "/x" }
func NewBad() *fox.TestCase {
	return &fox.TestCase{
		Config: fox.NewConfig("bad"),
		TestSteps: []fox.IStep{fox.NewStep("s").POST(dynURL())},
	}
}
`), 0o600)
	if _, err := catalog.ScanEntrypoints(badDir, catalog.CatalogOptions{}); err == nil || !strings.Contains(err.Error(), "bad.go:") {
		t.Fatalf("expected file:line error for unresolvable URL, got: %v", err)
	}

	// Malformed YAML containing teststeps must surface parse error instead of silent skip.
	badYAMLDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(badYAMLDir, "broken.yaml"), []byte("config:\n  name: x\nteststeps:\n  - name: [unclosed\n"), 0o600)
	if _, err := catalog.ScanEntrypoints(badYAMLDir, catalog.CatalogOptions{}); err == nil || !strings.Contains(err.Error(), "broken.yaml") {
		t.Fatalf("expected YAML syntax error from ScanEntrypoints, got: %v", err)
	}

	goodDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(goodDir, "root_case.go"), []byte(`package testcase
import (
	"fmt"
	. "github.com/eastsheen-dev/fox-runner/fox"
)

const apiVer = "v2"
const basePrefix = "/api/" + apiVer

func dynHelper(u string) string { return u }

//fox:url GET /directive/health
func NewDirectiveCase() *TestCase {
	return &TestCase{
		Config: NewConfig("Dir_case"),
		TestSteps: []IStep{NewStep("s").GET(dynHelper("/health"))},
	}
}

func NewFoldedAndScopedCase() *TestCase {
	endpoint := fmt.Sprintf("%s/%s", basePrefix, "items")
	return &TestCase{
		Config: NewConfig("Folded_case").
			WithID("Folded_ID").
			RequireVars("mustId").
			OptionalVars(map[string]any{"optPage": 1}).
			SensitiveVars("customPin").
			ExportVars("publicId"),
		TestSteps: []IStep{
			NewStep("inline-sub").CallRefCase(&TestCase{
				Config: NewConfig("Inline_pollution").WithID("WRONG_ID").AsSubCase(),
				TestSteps: []IStep{NewStep("sub").DELETE("/wrong")},
			}),
			NewStep("main").POST(endpoint).
				WithJSON(map[string]any{"pin": "$customPin", "price": "$$9.99", "opt": "$optPage"}).
				Extract().
				WithJSONPath("$.data.public_id", "publicId").
				WithJSONPath("$.data.internal_tmp", "internalTmp"),
		},
	}
}
`), 0o600)

	m, err := catalog.ScanEntrypoints(goodDir, catalog.CatalogOptions{DefaultEnvs: []string{"sit"}})
	if err != nil {
		t.Fatalf("ScanEntrypoints(goodDir) failed: %v", err)
	}
	if len(m.Interfaces) != 2 {
		t.Fatalf("expected 2 interfaces, got %+v", m.Interfaces)
	}
	byID := map[string]catalog.EntrypointInterface{}
	for _, it := range m.Interfaces {
		byID[it.InterfaceID] = it
	}
	dirIt := byID["Dir_case"]
	if dirIt.Method != "GET" || dirIt.URLPath != "/directive/health" {
		t.Fatalf("//fox:url directive failed: %+v", dirIt)
	}
	foldIt := byID["Folded_ID"]
	if foldIt.SubCase || foldIt.Method != "POST" || foldIt.URLPath != "/api/v2/items" {
		t.Fatalf("folded/scoped extraction failed: %+v", foldIt)
	}
	if len(foldIt.Outputs) != 1 || foldIt.Outputs[0].Name != "publicId" {
		t.Fatalf("expected ExportVars to filter outputs to [publicId], got %+v", foldIt.Outputs)
	}
	inMap := map[string]catalog.EntrypointInput{}
	for _, in := range foldIt.Inputs {
		inMap[in.Name] = in
	}
	if len(inMap) != 3 || !inMap["mustId"].Required || inMap["optPage"].Required || !inMap["customPin"].Sensitive {
		t.Fatalf("unexpected contract/sensitive/$$ inputs: %+v", foldIt.Inputs)
	}
	regGo, err := m.MarshalRegisterGo("example.invalid/runner", "testcase")
	if err != nil || !strings.Contains(string(regGo), "NewFoldedAndScopedCase()") {
		t.Fatalf("expected root testcase/*.go function in zz_register_gen.go: err=%v\n%s", err, string(regGo))
	}

	// 4. Panic isolation: panicking factory, panicking hook, and panicking AssertCustom
	//    must record internal_error without crashing the batch suite, allowing healthy cases to pass!
	pSuite := fox.NewSuite()
	_ = pSuite.Register(fox.CaseEntry{
		ID: "01_factory_panic",
		Factory: func() fox.ITestCase {
			panic("boom in factory")
		},
	})
	_ = pSuite.Register(fox.CaseEntry{
		ID: "02_hook_panic",
		Factory: func() fox.ITestCase {
			return &fox.TestCase{
				Config: fox.NewConfig("02_hook_panic").SetBaseURL("https://mock.invalid"),
				TestSteps: []fox.IStep{
					fox.NewStep("s").GET("/ok").SetupHook(func(_ *fox.HookContext) error {
						panic("boom in setup hook")
					}),
				},
			}
		},
	})
	_ = pSuite.Register(fox.CaseEntry{
		ID: "03_healthy_after_panics",
		Factory: func() fox.ITestCase {
			return &fox.TestCase{
				Config: fox.NewConfig("03_healthy_after_panics").SetBaseURL("https://mock.invalid"),
				TestSteps: []fox.IStep{
					fox.NewStep("s").GET("/ok").Validate().AssertEqual("status_code", 200),
				},
			}
		},
	})
	okClient := &http.Client{Transport: rtFunc(func(req *http.Request) (*http.Response, error) {
		return memResp(200, `{"ok":true}`, nil), nil
	})}
	rPanic := fox.NewRunner(nil).WithEnv("sit").WithOutput(io.Discard).WithHTTPClient(okClient)
	err = rPanic.RunSuite(pSuite.List())
	if err == nil || fox.KindOf(err) != fox.ErrInternal {
		t.Fatalf("expected ErrInternal from panicking suite, got: %v", err)
	}
	pRep := rPanic.LastReport()
	if len(pRep.Cases) != 3 || pRep.Cases[0].State != "internal_error" || pRep.Cases[1].State != "internal_error" || pRep.Cases[2].State != "passed" {
		t.Fatalf("expected panic isolation with 3rd case passing, got: %+v", pRep.Cases)
	}
}
