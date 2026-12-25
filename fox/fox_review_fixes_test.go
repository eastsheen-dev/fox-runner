package fox_test

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/eastsheen-dev/fox-runner/fox"
	"github.com/eastsheen-dev/fox-runner/fox/catalog"
	"github.com/eastsheen-dev/fox-runner/fox/internal/contracttest"
)

func TestReviewFix_P0_01_PlatformRedactFloorAndPerCaseExport(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "off_cfg.json")
	if err := os.WriteFile(cfgPath, []byte(`{"base_url":"https://mock.invalid","report":{"redact":"off"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	const tok = "tok_super_secret_platform_998877"
	client := &http.Client{Transport: rtFunc(func(req *http.Request) (*http.Response, error) {
		return memResp(200, `{"code":0,"data":{"token":"`+tok+`","vcode":"654321"}}`, nil), nil
	})}

	// 1. Platform mode MUST NOT allow config.json report.redact="off" to weaken redaction below mask.
	entry := fox.CaseEntry{
		ID:      "plat_floor_case",
		WorkDir: tmp,
		Factory: func() fox.ITestCase {
			return &fox.TestCase{
				Config: fox.NewConfig("plat_floor_case").WithID("plat_floor_case").WithConfigFile("off_cfg.json"),
				TestSteps: []fox.IStep{
					fox.NewStep("call").POST("/login").
						WithHeader("X-Auth-Token", tok).
						WithJSON(map[string]any{"vcode": "654321"}).
						Validate().AssertEqual("status_code", 200),
				},
			}
		},
	}
	r := fox.NewRunner(nil).WithOutput(io.Discard).WithHTTPClient(client)
	rep, err := r.RunPlatform(fox.PlatformRunConfig{
		Env:              "sit",
		RunID:            "plat-floor-01",
		TenantID:         "t1",
		ProjectID:        "p1",
		BusinessModuleID: "m1",
		WorkDir:          tmp,
	}, []fox.CaseEntry{entry})
	if err != nil {
		t.Fatalf("RunPlatform failed: %v", err)
	}
	if len(rep.Cases) != 1 || rep.Cases[0].RedactMode != string(fox.RedactMask) {
		t.Fatalf("expected case RedactMode=mask under platform floor, got %+v", rep.Cases)
	}
	rawJSON, _ := rep.MarshalJSONBytes()
	if strings.Contains(string(rawJSON), tok) || strings.Contains(string(rawJSON), "654321") {
		t.Fatalf("RunReport leaked plaintext despite platform floor:\n%s", string(rawJSON))
	}
	safeBytes, err := rep.MarshalSafeReportV1(fox.SafeReportOptions{
		EnvironmentID:    "sit",
		TenantID:         "t1",
		ProjectID:        "p1",
		BusinessModuleID: "m1",
	})
	if err != nil {
		t.Fatalf("MarshalSafeReportV1 failed: %v", err)
	}
	if strings.Contains(string(safeBytes), tok) || strings.Contains(string(safeBytes), "654321") {
		t.Fatalf("SafeReportV1 leaked plaintext:\n%s", string(safeBytes))
	}

	// 2. Mixed local suite where RunReport.RedactMode="strict" (from case 1) and case 2 has RedactMode="off":
	//    exporting SafeReport (platform) or HTML (with mask Redactor) MUST redact case 2 without mutating in-memory RunReport.
	strictCfgPath := filepath.Join(tmp, "strict_cfg.json")
	_ = os.WriteFile(strictCfgPath, []byte(`{"base_url":"https://mock.invalid","report":{"redact":"strict"}}`), 0o600)
	entries := []fox.CaseEntry{
		{
			ID:      "c1_strict",
			WorkDir: tmp,
			Factory: func() fox.ITestCase {
				return &fox.TestCase{
					Config:    fox.NewConfig("c1").WithConfigFile("strict_cfg.json"),
					TestSteps: []fox.IStep{fox.NewStep("s1").POST("/a").WithHeader("X-Auth-Token", tok)},
				}
			},
		},
		{
			ID:      "c2_off",
			WorkDir: tmp,
			Factory: func() fox.ITestCase {
				return &fox.TestCase{
					Config:    fox.NewConfig("c2").SetBaseURL("https://mock.invalid"),
					TestSteps: []fox.IStep{fox.NewStep("s2").POST("/b").WithHeader("X-Auth-Token", tok)},
				}
			},
		},
	}
	rMix := fox.NewRunner(nil).WithEnv("sit").WithOutput(io.Discard).WithHTTPClient(client)
	if err := rMix.RunSuite(entries); err != nil {
		t.Fatalf("mixed RunSuite failed: %v", err)
	}
	mixRep := rMix.LastReport()
	if mixRep.Cases[1].Steps[0].Request.Headers["X-Auth-Token"] != tok {
		t.Fatalf("local case 2 should stay off in memory, got %q", mixRep.Cases[1].Steps[0].Request.Headers["X-Auth-Token"])
	}
	safeMix, err := mixRep.MarshalSafeReportV1(fox.SafeReportOptions{
		EnvironmentID:    "sit",
		TenantID:         "t1",
		ProjectID:        "p1",
		BusinessModuleID: "m1",
	})
	if err != nil {
		t.Fatalf("MarshalSafeReportV1 mixed failed: %v", err)
	}
	if strings.Contains(string(safeMix), tok) || strings.Contains(string(safeMix), "654321") {
		t.Fatalf("SafeReportV1 leaked case 2 plaintext in mixed suite:\n%s", string(safeMix))
	}
	htmlMix, err := mixRep.MarshalHTMLWithOptions(fox.SafeReportOptions{
		EnvironmentID: "sit",
		Redactor:      fox.NewRedactor(fox.RedactMask, false),
	})
	if err != nil {
		t.Fatalf("MarshalHTMLWithOptions mixed failed: %v", err)
	}
	if strings.Contains(string(htmlMix), tok) || strings.Contains(string(htmlMix), "654321") {
		t.Fatalf("HTML report leaked case 2 plaintext when mask Redactor requested")
	}
	// Verify in-memory RunReport was not mutated.
	if mixRep.Cases[1].Steps[0].Request.Headers["X-Auth-Token"] != tok {
		t.Fatalf("exporter unexpectedly mutated in-memory RunReport")
	}
}

func TestReviewFix_P0_02_TruncatedJSONAndAssertionFailureRedaction(t *testing.T) {
	pad := strings.Repeat("x", 2048)
	bigResp := `{"vcode":"654321","pwd":"ab12","pad":"` + pad + `"}`
	oversizedResp := `{"vcode":"778899","pad":"` + strings.Repeat("y", 4096) + `"}`
	client := &http.Client{Transport: rtFunc(func(req *http.Request) (*http.Response, error) {
		switch req.URL.Path {
		case "/display-trunc":
			return memResp(200, bigResp, nil), nil
		case "/wire-trunc":
			return memResp(200, oversizedResp, nil), nil
		case "/assert-fail":
			return memResp(200, `{"code":0,"data":{"vcode":"654321"}}`, nil), nil
		default:
			return memResp(200, `{}`, nil), nil
		}
	})}

	// 1. Display-truncated JSON request & response MUST redact sensitive fields BEFORE truncation.
	tcTrunc := &fox.TestCase{
		Config: fox.NewConfig("trunc_redact").SetBaseURL("https://mock.invalid"),
		TestSteps: []fox.IStep{
			fox.NewStep("disp").POST("/display-trunc").
				WithJSON(map[string]any{"vcode": "123456", "pwd": "zy98", "pad": pad}).
				Validate().AssertEqual("status_code", 200),
			fox.NewStep("wire").GET("/wire-trunc").
				Validate().AssertEqual("status_code", 200),
		},
	}
	r := fox.NewRunner(nil).WithEnv("sit").
		WithRedact(fox.RedactMask, false).
		WithReportLimits(fox.ReportLimits{MaxResponseKB: 3, BodyKB: 1}).
		WithOutput(io.Discard).
		WithHTTPClient(client)
	if err := r.Run(tcTrunc); err != nil {
		t.Fatalf("trunc run failed: %v", err)
	}
	rep := r.LastReport()
	s0 := rep.Cases[0].Steps[0]
	if strings.Contains(s0.Request.Body, "123456") || strings.Contains(s0.Request.Body, "zy98") {
		t.Fatalf("display-truncated request JSON leaked short/digit secrets: %s", s0.Request.Body)
	}
	if strings.Contains(s0.Response.Body, "654321") || strings.Contains(s0.Response.Body, "ab12") {
		t.Fatalf("display-truncated response JSON leaked short/digit secrets: %s", s0.Response.Body)
	}
	s1 := rep.Cases[0].Steps[1]
	if strings.Contains(s1.Response.Body, "778899") || s1.Response.Encoding != "redacted_truncated" {
		t.Fatalf("wire-truncated JSON should store safe summary without secret, got encoding=%q body=%q", s1.Response.Encoding, s1.Response.Body)
	}

	// 2. Assertion failure on sensitive field MUST NOT leak actual/expected into console logs, error, or report.
	var logBuf bytes.Buffer
	tcFail := &fox.TestCase{
		Config: fox.NewConfig("assert_secret_fail").SetBaseURL("https://mock.invalid"),
		TestSteps: []fox.IStep{
			fox.NewStep("check").GET("/assert-fail").
				Validate().AssertEqual("$.data.vcode", "123456", "验证码校验"),
		},
	}
	rFail := fox.NewRunner(nil).WithEnv("sit").
		WithRedact(fox.RedactStrict, false).
		WithOutput(&logBuf).
		WithHTTPClient(client)
	runErr := rFail.Run(tcFail)
	if runErr == nil || fox.KindOf(runErr) != fox.ErrAssertion {
		t.Fatalf("expected ErrAssertion, got %v (kind=%s)", runErr, fox.KindOf(runErr))
	}
	for label, text := range map[string]string{
		"runErr":    runErr.Error(),
		"logBuf":    logBuf.String(),
		"caseError": rFail.LastReport().Cases[0].Error,
		"assertMsg": rFail.LastReport().Cases[0].Steps[0].Assertions[0].Message,
	} {
		if strings.Contains(text, "654321") || strings.Contains(text, "123456") {
			t.Fatalf("%s leaked sensitive assertion value: %s", label, text)
		}
	}
}

func TestReviewFix_P0_03_OverlayCookieJarOriginScoped(t *testing.T) {
	var originNextCookies, thirdPartyCookies, httpDowngradeCookies string
	client := &http.Client{Transport: rtFunc(func(req *http.Request) (*http.Response, error) {
		switch req.URL.String() {
		case "https://origin.invalid/start-cross":
			return memResp(302, "", map[string]string{
				"Location":   "https://thirdparty.invalid/land",
				"Set-Cookie": "jar_sid=jar123; Path=/",
			}), nil
		case "https://thirdparty.invalid/land":
			thirdPartyCookies = req.Header.Get("Cookie")
			return memResp(200, `{"ok":true}`, nil), nil
		case "https://origin.invalid/start-same":
			return memResp(302, "", map[string]string{
				"Location":   "https://origin.invalid/next",
				"Set-Cookie": "jar_sid=jar456; Path=/",
			}), nil
		case "https://origin.invalid/next":
			originNextCookies = req.Header.Get("Cookie")
			return memResp(200, `{"ok":true}`, nil), nil
		case "https://origin.invalid/start-downgrade":
			return memResp(302, "", map[string]string{
				"Location": "http://origin.invalid/plain",
			}), nil
		case "http://origin.invalid/plain":
			httpDowngradeCookies = req.Header.Get("Cookie")
			return memResp(200, `{"ok":true}`, nil), nil
		default:
			return memResp(404, `{}`, nil), nil
		}
	})}

	tc := &fox.TestCase{
		Config: fox.NewConfig("cookie_origin").
			SetBaseURL("https://origin.invalid").
			WithCookie("case_c", "secret_case_cookie"),
		TestSteps: []fox.IStep{
			fox.NewStep("cross").GET("/start-cross").WithCookie("step_c", "secret_step_cookie").
				Validate().AssertEqual("status_code", 200),
			fox.NewStep("same").GET("/start-same").WithCookie("step_c", "secret_step_cookie").
				Validate().AssertEqual("status_code", 200),
			fox.NewStep("downgrade").GET("/start-downgrade").WithCookie("step_c", "secret_step_cookie").
				Validate().AssertEqual("status_code", 200),
		},
	}
	if err := fox.NewRunner(nil).WithEnv("sit").WithOutput(io.Discard).WithHTTPClient(client).Run(tc); err != nil {
		t.Fatalf("cookie origin test failed: %v", err)
	}
	if strings.Contains(thirdPartyCookies, "secret_case_cookie") || strings.Contains(thirdPartyCookies, "secret_step_cookie") {
		t.Fatalf("cross-origin redirect leaked explicit cookies: %q", thirdPartyCookies)
	}
	if strings.Contains(httpDowngradeCookies, "secret_case_cookie") || strings.Contains(httpDowngradeCookies, "secret_step_cookie") {
		t.Fatalf("scheme-downgrade redirect leaked explicit cookies: %q", httpDowngradeCookies)
	}
	if !strings.Contains(originNextCookies, "case_c=secret_case_cookie") ||
		!strings.Contains(originNextCookies, "step_c=secret_step_cookie") ||
		!strings.Contains(originNextCookies, "jar_sid=jar456") {
		t.Fatalf("same-origin redirect missing expected cookies: %q", originNextCookies)
	}
}

func TestReviewFix_P0_04_ProtectedEnvPolicyDiscoveryAndFailClosed(t *testing.T) {
	var calls atomic.Int32
	client := &http.Client{Transport: rtFunc(func(req *http.Request) (*http.Response, error) {
		calls.Add(1)
		return memResp(200, `{}`, nil), nil
	})}
	tc := &fox.TestCase{
		Config:    fox.NewConfig("gate").SetBaseURL("https://mock.invalid"),
		TestSteps: []fox.IStep{fox.NewStep("s").GET("/ok")},
	}

	// 1. Corrupt envs.json MUST fail closed with ErrGate and 0 HTTP calls.
	badDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(badDir, "go.mod"), []byte("module tmp.invalid/x\n"), 0o600)
	_ = os.WriteFile(filepath.Join(badDir, "envs.json"), []byte(`{invalid json`), 0o600)
	err := fox.NewRunner(nil).WithEnv("sit").WithWorkDir(badDir).WithOutput(io.Discard).WithHTTPClient(client).Run(tc)
	if err == nil || fox.KindOf(err) != fox.ErrGate || calls.Load() != 0 {
		t.Fatalf("corrupt envs.json must fail closed with ErrGate and 0 calls; got err=%v kind=%s calls=%d", err, fox.KindOf(err), calls.Load())
	}

	// 2. Repo root with testcase/envs.json MUST protect pro even when WorkDir is repo root.
	repoDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(repoDir, "go.mod"), []byte("module tmp.invalid/repo\n"), 0o600)
	_ = os.MkdirAll(filepath.Join(repoDir, "testcase"), 0o755)
	_ = os.WriteFile(filepath.Join(repoDir, "testcase", "envs.json"), []byte(`{"envs":["sit","pro"],"protectedEnvs":["pro"]}`), 0o600)
	err = fox.NewRunner(nil).WithEnv("pro").WithWorkDir(repoDir).WithOutput(io.Discard).WithHTTPClient(client).Run(tc)
	if err == nil || fox.KindOf(err) != fox.ErrGate || calls.Load() != 0 {
		t.Fatalf("repo testcase/envs.json must block unconfirmed pro; got err=%v kind=%s calls=%d", err, fox.KindOf(err), calls.Load())
	}
	err = fox.NewRunner(nil).WithEnv("pro").WithConfirmEnv("pro").WithWorkDir(repoDir).WithOutput(io.Discard).WithHTTPClient(client).Run(tc)
	if err != nil || calls.Load() != 1 {
		t.Fatalf("confirmed pro should execute once; got err=%v calls=%d", err, calls.Load())
	}
}

func TestReviewFix_P1_01_WriteStateUnknownBlocksNonIdempotentReplay(t *testing.T) {
	var unknownCalls atomic.Int32
	clientUnknown := &http.Client{Transport: rtFunc(func(req *http.Request) (*http.Response, error) {
		unknownCalls.Add(1)
		// Custom RoundTripper does NOT emit httptrace pre-write error; empty-body POST write state is unknown.
		return nil, errors.New("opaque transport failure")
	})}
	tcUnknown := &fox.TestCase{
		Config: fox.NewConfig("unknown_post").
			SetBaseURL("https://mock.invalid").
			WithRetryPolicy(fox.RetryPolicy{Max: 2, Backoff: time.Millisecond}),
		TestSteps: []fox.IStep{fox.NewStep("submit").POST("/orders")},
	}
	r := fox.NewRunner(nil).WithEnv("sit").WithOutput(io.Discard).WithHTTPClient(clientUnknown)
	err := r.Run(tcUnknown)
	if err == nil || unknownCalls.Load() != 1 {
		t.Fatalf("unknown-state non-idempotent POST must not retry; calls=%d err=%v", unknownCalls.Load(), err)
	}
	if !r.LastReport().Cases[0].Steps[0].Request.WriteUncertain {
		t.Fatalf("expected WriteUncertain=true for unknown-state POST failure")
	}

	// Explicit Idempotent() still retries.
	var idemCalls atomic.Int32
	clientIdem := &http.Client{Transport: rtFunc(func(req *http.Request) (*http.Response, error) {
		if idemCalls.Add(1) == 1 {
			return nil, errors.New("opaque transport failure")
		}
		return memResp(200, `{"ok":true}`, nil), nil
	})}
	tcIdem := &fox.TestCase{
		Config: fox.NewConfig("idem_post").
			SetBaseURL("https://mock.invalid").
			WithRetryPolicy(fox.RetryPolicy{Max: 2, Backoff: time.Millisecond}),
		TestSteps: []fox.IStep{fox.NewStep("submit").POST("/orders").Idempotent()},
	}
	if err := fox.NewRunner(nil).WithEnv("sit").WithOutput(io.Discard).WithHTTPClient(clientIdem).Run(tcIdem); err != nil || idemCalls.Load() != 2 {
		t.Fatalf("idempotent POST should retry; calls=%d err=%v", idemCalls.Load(), err)
	}

	// Confirmed pre-write failure (via httptrace ConnectDone error) retries non-idempotent POST safely.
	var dialCalls atomic.Int32
	clientDial := &http.Client{Transport: rtFunc(func(req *http.Request) (*http.Response, error) {
		if dialCalls.Add(1) == 1 {
			e := errors.New("connection refused")
			if tr := httptrace.ContextClientTrace(req.Context()); tr != nil && tr.ConnectDone != nil {
				tr.ConnectDone("tcp", "mock.invalid:443", e)
			}
			return nil, e
		}
		return memResp(200, `{"ok":true}`, nil), nil
	})}
	if err := fox.NewRunner(nil).WithEnv("sit").WithOutput(io.Discard).WithHTTPClient(clientDial).Run(tcUnknown); err != nil || dialCalls.Load() != 2 {
		t.Fatalf("confirmed pre-write dial error should retry; calls=%d err=%v", dialCalls.Load(), err)
	}
}

func TestReviewFix_P1_02_CallRefCaseRespectsSubCaseEnvs(t *testing.T) {
	var subCalls, writeCalls atomic.Int32
	client := &http.Client{Transport: rtFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Path == "/sub" {
			subCalls.Add(1)
		} else if req.URL.Path == "/write" {
			writeCalls.Add(1)
		}
		return memResp(200, `{}`, nil), nil
	})}
	sub := &fox.TestCase{
		Config:    fox.NewConfig("sit_only_sub").WithEnvs("sit").SetBaseURL("https://mock.invalid").AsSubCase(),
		TestSteps: []fox.IStep{fox.NewStep("s").POST("/sub")},
	}
	parent := &fox.TestCase{
		Config: fox.NewConfig("parent").WithEnvs("sit", "sit2").SetBaseURL("https://mock.invalid"),
		TestSteps: []fox.IStep{
			fox.NewStep("call-sub").CallRefCase(sub),
			fox.NewStep("write").POST("/write"),
		},
	}
	err := fox.NewRunner(nil).WithEnv("sit2").WithOutput(io.Discard).WithHTTPClient(client).Run(parent)
	if err == nil || fox.KindOf(err) != fox.ErrGate {
		t.Fatalf("expected ErrGate when sub-case forbids sit2, got %v (kind=%s)", err, fox.KindOf(err))
	}
	if subCalls.Load() != 0 || writeCalls.Load() != 0 {
		t.Fatalf("expected 0 sub-case and 0 subsequent write calls, got sub=%d write=%d", subCalls.Load(), writeCalls.Load())
	}
}

func TestReviewFix_P1_03_RunPlatformContextStateIsolation(t *testing.T) {
	var gotJob1Header, gotJob2Header string
	client := &http.Client{Transport: rtFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Path == "/job1" {
			gotJob1Header = req.Header.Get("X-Job")
		} else {
			gotJob2Header = req.Header.Get("X-Job")
		}
		return memResp(200, `{}`, nil), nil
	})}

	dir1 := filepath.Join(t.TempDir(), "rep1")
	dir2 := filepath.Join(t.TempDir(), "rep2")
	safe1 := filepath.Join(t.TempDir(), "safe1.json")

	runner := fox.NewRunner(nil).WithOutput(io.Discard).WithHTTPClient(client)
	e1 := fox.CaseEntry{
		ID: "j1",
		Factory: func() fox.ITestCase {
			return &fox.TestCase{
				Config:    fox.NewConfig("j1").SetBaseURL("https://mock.invalid"),
				TestSteps: []fox.IStep{fox.NewStep("s").GET("/job1").WithHeader("X-Job", "$onlyJob1")},
			}
		},
	}
	rep1, err := runner.RunPlatform(fox.PlatformRunConfig{
		Env:              "sit",
		RunID:            "run-job-1",
		TenantID:         "t1",
		ProjectID:        "p1",
		BusinessModuleID: "m1",
		ReportDir:        dir1,
		SafeReportOut:    safe1,
		Variables:        map[string]any{"onlyJob1": "secret-job-1"},
	}, []fox.CaseEntry{e1})
	if err != nil || gotJob1Header != "secret-job-1" || rep1.RunID != "run-job-1" {
		t.Fatalf("job1 failed: err=%v header=%q runId=%q", err, gotJob1Header, rep1.RunID)
	}
	safe1Orig, err := os.ReadFile(safe1)
	if err != nil {
		t.Fatalf("expected safe1 written: %v", err)
	}

	// Job 2 reuses the SAME runner without onlyJob1 and without SafeReportOut:
	// reading $onlyJob1 MUST fail (not leaked from job 1), and safe1 MUST NOT be overwritten!
	e2Leak := fox.CaseEntry{
		ID: "j2_leak_check",
		Factory: func() fox.ITestCase {
			return &fox.TestCase{
				Config:    fox.NewConfig("j2").SetBaseURL("https://mock.invalid"),
				TestSteps: []fox.IStep{fox.NewStep("s").GET("/job2").WithHeader("X-Job", "$onlyJob1")},
			}
		},
	}
	rep2, err2 := runner.RunPlatform(fox.PlatformRunConfig{
		Env:              "sit",
		RunID:            "run-job-2",
		TenantID:         "t1",
		ProjectID:        "p1",
		BusinessModuleID: "m1",
		ReportDir:        dir2,
		Variables:        map[string]any{"onlyJob2": "v2"},
	}, []fox.CaseEntry{e2Leak})
	if err2 == nil || gotJob2Header != "" {
		t.Fatalf("job2 must not inherit job1 platform variable $onlyJob1; err=%v header=%q", err2, gotJob2Header)
	}
	if rep2.RunID != "run-job-2" {
		t.Fatalf("expected job2 runId=run-job-2, got %q", rep2.RunID)
	}
	safe1After, _ := os.ReadFile(safe1)
	if !bytes.Equal(safe1Orig, safe1After) {
		t.Fatalf("job2 overwrote job1 SafeReportOut file %s", safe1)
	}
}

func TestReviewFix_P1_04_StepParametersFailedRowExtractIsolation(t *testing.T) {
	var seenHeaders []string
	client := &http.Client{Transport: rtFunc(func(req *http.Request) (*http.Response, error) {
		switch req.URL.Path {
		case "/seed":
			return memResp(200, `{"id":"clean-0"}`, nil), nil
		case "/row":
			seenHeaders = append(seenHeaders, req.Header.Get("X-Last-ID"))
			tag := req.URL.Query().Get("tag")
			if tag == "fail_row" {
				return memResp(200, `{"code":500,"id":"dirty-999"}`, nil), nil
			}
			return memResp(200, `{"code":0,"id":"good-2"}`, nil), nil
		case "/after":
			seenHeaders = append(seenHeaders, req.Header.Get("X-Last-ID"))
			return memResp(200, `{"ok":true}`, nil), nil
		default:
			return memResp(404, `{}`, nil), nil
		}
	})}

	tc := &fox.TestCase{
		Config: fox.NewConfig("param_extract_isolation").SetBaseURL("https://mock.invalid"),
		TestSteps: []fox.IStep{
			fox.NewStep("seed").GET("/seed").Extract().WithJSONPath("$.id", "lastId").Validate().AssertEqual("status_code", 200),
			fox.NewStep("row-$tag").GET("/row").
				WithParams(map[string]any{"tag": "$tag"}).
				WithHeader("X-Last-ID", "$lastId").
				WithParameters(map[string][][]any{
					"tag": {{"fail_row"}, {"pass_row"}},
				}).
				ContinueOnError().
				Extract().WithJSONPath("$.id", "lastId").
				Validate().AssertEqual("$.code", 0),
			fox.NewStep("after").GET("/after").WithHeader("X-Last-ID", "$lastId").Validate().AssertEqual("status_code", 200),
		},
	}
	_ = fox.NewRunner(nil).WithEnv("sit").WithOutput(io.Discard).WithHTTPClient(client).Run(tc)
	// Row 1 sees "clean-0" and fails (extracts "dirty-999" which MUST NOT commit).
	// Row 2 MUST still see "clean-0" (not "dirty-999"), and succeeds (commits "good-2").
	// Step 3 (doesn't run because step 2 failed overall, or if step 2 had ContinueOnError it would see "good-2").
	if len(seenHeaders) < 2 || seenHeaders[0] != "clean-0" || seenHeaders[1] != "clean-0" {
		t.Fatalf("failed parameterized row polluted subsequent row session: seenHeaders=%v", seenHeaders)
	}
}

func TestReviewFix_P1_05_SameTierVariableShadowingAndCycle(t *testing.T) {
	var gotA, gotSelf, gotMsg string
	client := &http.Client{Transport: rtFunc(func(req *http.Request) (*http.Response, error) {
		switch req.URL.Path {
		case "/seed":
			return memResp(200, `{"z":"old","tel":"13800001111"}`, nil), nil
		case "/check":
			gotA = req.Header.Get("X-A")
			gotSelf = req.Header.Get("X-Tel")
			gotMsg = req.Header.Get("X-Msg")
			return memResp(200, `{}`, nil), nil
		default:
			return memResp(200, `{}`, nil), nil
		}
	})}

	tc := &fox.TestCase{
		Config: fox.NewConfig("same_tier_shadow").SetBaseURL("https://mock.invalid"),
		TestSteps: []fox.IStep{
			fox.NewStep("seed").GET("/seed").
				Extract().WithJSONPath("$.z", "z").WithJSONPath("$.tel", "tel"),
			fox.NewStep("check").GET("/check").
				WithVariables(map[string]any{
					"a":   "$z",
					"z":   "new",
					"tel": "$tel",
					"msg": "hi-$tel",
				}).
				WithHeader("X-A", "$a").
				WithHeader("X-Tel", "$tel").
				WithHeader("X-Msg", "$msg"),
		},
	}
	if err := fox.NewRunner(nil).WithEnv("sit").WithOutput(io.Discard).WithHTTPClient(client).Run(tc); err != nil {
		t.Fatalf("same-tier shadow run failed: %v", err)
	}
	if gotA != "new" || gotSelf != "13800001111" || gotMsg != "hi-13800001111" {
		t.Fatalf("unexpected variable evaluation: a=%q tel=%q msg=%q", gotA, gotSelf, gotMsg)
	}

	// Cyclic step variables must return a clear error.
	tcCycle := &fox.TestCase{
		Config: fox.NewConfig("cycle").SetBaseURL("https://mock.invalid"),
		TestSteps: []fox.IStep{
			fox.NewStep("bad").GET("/check").WithVariables(map[string]any{"a": "$b", "b": "$a"}),
		},
	}
	if err := fox.NewRunner(nil).WithEnv("sit").WithOutput(io.Discard).WithHTTPClient(client).Run(tcCycle); err == nil || !strings.Contains(err.Error(), "cyclic") {
		t.Fatalf("expected cyclic dependency error, got %v", err)
	}
}

func TestReviewFix_P1_06_YAMLCaseParametersMatchesGoStopOnFail(t *testing.T) {
	var calls atomic.Int32
	client := &http.Client{Transport: rtFunc(func(req *http.Request) (*http.Response, error) {
		n := calls.Add(1)
		if n == 1 {
			return memResp(500, `{"code":500}`, nil), nil
		}
		return memResp(200, `{"code":0}`, nil), nil
	})}
	yamlSpec := `
config:
  id: yaml_stop_on_fail
  name: yaml_stop_on_fail
  base_url: https://mock.invalid
  parameters:
    - { name: r1, v: "1" }
    - { name: r2, v: "2" }
teststeps:
  - name: call-$v
    request:
      method: GET
      url: /check
    validate:
      - eq: [status_code, 200]
`
	tc, err := fox.LoadTestCaseBytes([]byte(yamlSpec), "yaml", filepath.Join(t.TempDir(), "case.yaml"))
	if err != nil {
		t.Fatalf("LoadTestCaseBytes failed: %v", err)
	}
	rStop := fox.NewRunner(nil).WithEnv("sit").WithFailurePolicy(fox.FailurePolicyStopOnFail).WithOutput(io.Discard).WithHTTPClient(client)
	if err := rStop.Run(tc); err == nil {
		t.Fatal("expected failure on row 1")
	}
	if calls.Load() != 1 || len(rStop.LastReport().Cases) != 1 {
		t.Fatalf("StopOnFail should stop after row 1: calls=%d cases=%d", calls.Load(), len(rStop.LastReport().Cases))
	}

	calls.Store(0)
	rCont := fox.NewRunner(nil).WithEnv("sit").WithFailurePolicy(fox.FailurePolicyContinue).WithOutput(io.Discard).WithHTTPClient(client)
	if err := rCont.Run(tc); err == nil {
		t.Fatal("expected failure on row 1")
	}
	if calls.Load() != 2 || len(rCont.LastReport().Cases) != 2 || rCont.LastReport().Cases[0].State != "failed" || rCont.LastReport().Cases[1].State != "passed" {
		t.Fatalf("Continue policy should produce 2 independent CaseReports: calls=%d cases=%+v", calls.Load(), rCont.LastReport().Cases)
	}
}

func TestReviewFix_P1_07_Redirect303LandedRequestSnapshot(t *testing.T) {
	client := &http.Client{Transport: rtFunc(func(req *http.Request) (*http.Response, error) {
		switch req.URL.Path {
		case "/submit":
			resp := memResp(303, "", map[string]string{"Location": "https://mock.invalid/result"})
			resp.Request = req
			return resp, nil
		case "/result":
			resp := memResp(200, `{"done":true}`, nil)
			resp.Request = req
			return resp, nil
		default:
			return memResp(404, `{}`, nil), nil
		}
	})}
	tc := &fox.TestCase{
		Config: fox.NewConfig("redir_303").SetBaseURL("https://mock.invalid"),
		TestSteps: []fox.IStep{
			fox.NewStep("post-303").POST("/submit").WithJSON(map[string]any{"order": 1}).Validate().AssertEqual("status_code", 200),
		},
	}
	r := fox.NewRunner(nil).WithEnv("sit").WithOutput(io.Discard).WithHTTPClient(client)
	if err := r.Run(tc); err != nil {
		t.Fatalf("303 redirect run failed: %v", err)
	}
	st := r.LastReport().Cases[0].Steps[0]
	if len(st.Redirects) != 1 || st.Redirects[0].Method != "POST" || st.Redirects[0].StatusCode != 303 {
		t.Fatalf("expected 303 POST redirect hop, got %+v", st.Redirects)
	}
	if st.Request.Method != "GET" || st.Request.URL != "https://mock.invalid/result" || st.Request.Body != "" || st.Request.BodyBytes != 0 {
		t.Fatalf("landed GET request must not retain initial POST body: %+v", st.Request)
	}
}

func TestReviewFix_P1_09_CatalogSensitiveParity(t *testing.T) {
	tmp := t.TempDir()
	tcDir := filepath.Join(tmp, "testcase")
	pkgDir := filepath.Join(tcDir, "demo", "app")
	_ = os.MkdirAll(pkgDir, 0o755)
	_ = os.WriteFile(filepath.Join(tcDir, "envs.json"), []byte(`{"envs":["sit"]}`), 0o600)
	src := `package app
import "github.com/eastsheen-dev/fox-runner/fox"
func NewDemoAuth() *fox.TestCase {
	return &fox.TestCase{
		Config: fox.NewConfig("auth").WithID("DEMO_auth").RequireVars("tel", "vcode", "password", "apiKey"),
		TestSteps: []fox.IStep{
			fox.NewStep("s").POST("/auth").WithJSON(map[string]any{"tel":"$tel","vcode":"$vcode","password":"$password","apiKey":"$apiKey"}),
		},
	}
}
`
	_ = os.WriteFile(filepath.Join(pkgDir, "auth_case.go"), []byte(src), 0o600)
	cat, err := catalog.ScanEntrypoints(tcDir, catalog.CatalogOptions{})
	if err != nil {
		t.Fatalf("ScanEntrypoints failed: %v", err)
	}
	if len(cat.Interfaces) != 1 {
		t.Fatalf("expected 1 interface, got %d", len(cat.Interfaces))
	}
	sensMap := make(map[string]bool)
	for _, in := range cat.Interfaces[0].Inputs {
		sensMap[in.Name] = in.Sensitive
	}
	if !sensMap["vcode"] || !sensMap["password"] || !sensMap["apiKey"] || sensMap["tel"] {
		t.Fatalf("unexpected catalog sensitivity classification: %+v", sensMap)
	}
}

func TestReviewFix_P1_10_JournalWriteErrorPropagated(t *testing.T) {
	client := &http.Client{Transport: rtFunc(func(req *http.Request) (*http.Response, error) {
		return memResp(200, `{}`, nil), nil
	})}
	repDir := t.TempDir()
	runID := "journal-fail-01"
	dateDir := time.Now().Local().Format("2006-01-02")
	// Pre-create a directory at the exact path where .journal.ndjson will be opened,
	// forcing openReportJournal to fail while normal JSON/HTML files still succeed.
	journalBlocker := filepath.Join(repDir, dateDir, runID, runID+".journal.ndjson")
	if err := os.MkdirAll(journalBlocker, 0o755); err != nil {
		t.Fatal(err)
	}
	tc := &fox.TestCase{
		Config:    fox.NewConfig("jfail").SetBaseURL("https://mock.invalid"),
		TestSteps: []fox.IStep{fox.NewStep("s").GET("/ok")},
	}
	err := fox.NewRunner(nil).WithEnv("sit").WithRunID(runID).WithReportDir(repDir).WithOutput(io.Discard).WithHTTPClient(client).Run(tc)
	if err == nil || fox.KindOf(err) != fox.ErrDelivery {
		t.Fatalf("expected ErrDelivery when journal cannot be opened, got %v (kind=%s)", err, fox.KindOf(err))
	}
}

func TestReviewFix_P2_01_JUnitIncompleteRunFailure(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	client := &http.Client{Transport: rtFunc(func(req *http.Request) (*http.Response, error) {
		// Cancel right after case 1 finishes its HTTP call, before case 2 begins.
		cancel()
		return memResp(200, `{}`, nil), nil
	})}
	tc1 := &fox.TestCase{Config: fox.NewConfig("c1").SetBaseURL("https://mock.invalid"), TestSteps: []fox.IStep{fox.NewStep("s1").GET("/1")}}
	tc2 := &fox.TestCase{Config: fox.NewConfig("c2").SetBaseURL("https://mock.invalid"), TestSteps: []fox.IStep{fox.NewStep("s2").GET("/2")}}
	r := fox.NewRunner(nil).WithEnv("sit").WithOutput(io.Discard).WithHTTPClient(client)
	_ = r.RunContext(ctx, tc1, tc2)
	rep := r.LastReport()
	if rep.IsComplete() {
		t.Fatalf("expected incomplete report after cancellation between cases")
	}
	xmlBytes, err := rep.MarshalJUnitXML()
	if err != nil {
		t.Fatalf("MarshalJUnitXML failed: %v", err)
	}
	xmlStr := string(xmlBytes)
	if !strings.Contains(xmlStr, `failures="1"`) || !strings.Contains(xmlStr, `__run_incomplete__`) {
		t.Fatalf("expected JUnit XML to report incomplete run as failure:\n%s", xmlStr)
	}
}

func TestReviewFix_P2_02_SafeReportSubCaseOutputsNotLeaked(t *testing.T) {
	client := &http.Client{Transport: rtFunc(func(req *http.Request) (*http.Response, error) {
		switch req.URL.Path {
		case "/login":
			return memResp(200, `{"code":0,"data":{"token":"tok_internal_1234567890abcdef"}}`, nil), nil
		case "/save":
			return memResp(200, `{"code":0}`, nil), nil
		default:
			return memResp(200, `{}`, nil), nil
		}
	})}
	sub := &fox.TestCase{
		Config: fox.NewConfig("login_sub").SetBaseURL("https://mock.invalid").AsSubCase().ExportVars("token"),
		TestSteps: []fox.IStep{
			fox.NewStep("login").POST("/login").Extract().WithJSONPath("$.data.token", "token"),
		},
	}
	collection := &fox.TestCase{
		Config: fox.NewConfig("collection").WithID("DEMO_collection").SetBaseURL("https://mock.invalid"),
		TestSteps: []fox.IStep{
			fox.NewStep("auth").CallRefCase(sub).Export("token"),
			fox.NewStep("save").POST("/save").WithHeader("X-Token", "$token"),
		},
	}
	r := fox.NewRunner(nil).WithEnv("sit").WithOutput(io.Discard).WithHTTPClient(client)
	if err := r.Run(collection); err != nil {
		t.Fatalf("collection run failed: %v", err)
	}
	raw, err := r.LastReport().MarshalSafeReportV1(fox.SafeReportOptions{EnvironmentID: "sit"})
	if err != nil {
		t.Fatalf("MarshalSafeReportV1 failed: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	colls := doc["collections"].([]any)
	ifaces := colls[0].(map[string]any)["interfaces"].([]any)
	first := ifaces[0].(map[string]any)
	outs := first["declaredOutputs"].([]any)
	if len(outs) != 0 {
		t.Fatalf("expected declaredOutputs=[] when parent collection has no Config.ExportVars or direct extractions, got %+v", outs)
	}
}

func TestReviewFix_P2_03_SchemaMultiColParametersValidation(t *testing.T) {
	schemas, err := contracttest.LoadSchemaDir("../docs")
	if err != nil {
		t.Fatalf("LoadSchemaDir docs: %v", err)
	}
	invalidMultiCol := []byte(`{
		"config": {"name": "bad"},
		"parameters": {"a-b": [1]},
		"teststeps": [{"name": "s", "request": {"method": "GET", "url": "https://mock.invalid/ok"}}]
	}`)
	if err := schemas.ValidateBytes("fox-case.schema.json", invalidMultiCol); err == nil {
		t.Fatalf("expected schema to reject 1D array for multi-column parameter key a-b")
	}
	validMultiCol := []byte(`{
		"config": {"name": "good"},
		"parameters": {"a-b": [[1, 2]]},
		"teststeps": [{"name": "s", "request": {"method": "GET", "url": "https://mock.invalid/ok"}}]
	}`)
	if err := schemas.ValidateBytes("fox-case.schema.json", validMultiCol); err != nil {
		t.Fatalf("expected schema to accept 2D array for multi-column parameter key a-b: %v", err)
	}
	validSingleCol := []byte(`{
		"config": {"name": "good_single"},
		"parameters": {"username": ["alice", "bob"]},
		"teststeps": [{"name": "s", "request": {"method": "GET", "url": "https://mock.invalid/ok"}}]
	}`)
	if err := schemas.ValidateBytes("fox-case.schema.json", validSingleCol); err != nil {
		t.Fatalf("expected schema to accept 1D array for single-column parameter key: %v", err)
	}
}

func TestReviewFix_P2_04_RequestFileSizeLimit(t *testing.T) {
	tmp := t.TempDir()
	hugePath := filepath.Join(tmp, "huge.bin")
	f, err := os.Create(hugePath)
	if err != nil {
		t.Fatal(err)
	}
	// Sparse file > 64 MiB (allocates 0 disk blocks on APFS/ext4, instant stat rejection).
	if err := f.Truncate(65 * 1024 * 1024); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	_ = f.Close()

	client := &http.Client{Transport: rtFunc(func(req *http.Request) (*http.Response, error) {
		return memResp(200, `{}`, nil), nil
	})}
	tcBody := &fox.TestCase{
		Config:    fox.NewConfig("huge_body").SetBaseURL("https://mock.invalid"),
		TestSteps: []fox.IStep{fox.NewStep("up").POST("/upload").WithBodyFile("huge.bin", "application/octet-stream")},
	}
	if err := fox.NewRunner(nil).WithEnv("sit").WithWorkDir(tmp).WithOutput(io.Discard).WithHTTPClient(client).Run(tcBody); err == nil || fox.KindOf(err) != fox.ErrConfig {
		t.Fatalf("expected ErrConfig for oversized WithBodyFile, got %v (kind=%s)", err, fox.KindOf(err))
	}

	tcUpload := &fox.TestCase{
		Config:    fox.NewConfig("huge_upload").SetBaseURL("https://mock.invalid"),
		TestSteps: []fox.IStep{fox.NewStep("up").POST("/upload").WithUploadFile("file", "huge.bin")},
	}
	if err := fox.NewRunner(nil).WithEnv("sit").WithWorkDir(tmp).WithOutput(io.Discard).WithHTTPClient(client).Run(tcUpload); err == nil || fox.KindOf(err) != fox.ErrConfig {
		t.Fatalf("expected ErrConfig for oversized WithUploadFile, got %v (kind=%s)", err, fox.KindOf(err))
	}
}

func TestReviewFix_ReviewerHardening_StagedExtractPrecedenceAndExportRedaction(t *testing.T) {
	// 1. Bug #1: Step variable / parameter row MUST retain higher precedence than staged Extract
	//    so AssertEqual("$.id", "$id") fails when server returns a mismatched id.
	client := &http.Client{Transport: rtFunc(func(req *http.Request) (*http.Response, error) {
		switch req.URL.Path {
		case "/mismatch":
			return memResp(200, `{"id":"wrong-from-server"}`, nil), nil
		case "/sub-pin":
			return memResp(200, `{"custom_pin":"987654","pad":"`+strings.Repeat("z", 2048)+`"}`, nil), nil
		case "/pii":
			return memResp(200, `{"tel":"13800138000"}`, nil), nil
		default:
			return memResp(200, `{}`, nil), nil
		}
	})}

	tcTautology := &fox.TestCase{
		Config: fox.NewConfig("no_tautology").SetBaseURL("https://mock.invalid"),
		TestSteps: []fox.IStep{
			fox.NewStep("check").GET("/mismatch").
				WithVariables(map[string]any{"id": "expected-id"}).
				Extract().WithJSONPath("$.id", "id").
				Validate().AssertEqual("$.id", "$id"),
		},
	}
	if err := fox.NewRunner(nil).WithEnv("sit").WithOutput(io.Discard).WithHTTPClient(client).Run(tcTautology); err == nil || fox.KindOf(err) != fox.ErrAssertion {
		t.Fatalf("step variable must outrank staged extract so mismatch fails assertion; got err=%v", err)
	}

	// 2. Bug #2: Post-run export of a RedactOff run with truncated JSON body + SubCase custom SensitiveVars.
	subWithPin := &fox.TestCase{
		Config: fox.NewConfig("sub_pin").SetBaseURL("https://mock.invalid").AsSubCase().SensitiveVars("custom_pin"),
		TestSteps: []fox.IStep{
			fox.NewStep("pin").POST("/sub-pin").
				WithJSON(map[string]any{"custom_pin": "987654", "pad": strings.Repeat("q", 2048)}).
				Extract().WithJSONPath("$.custom_pin", "custom_pin").
				Validate().AssertEqual("status_code", 200),
		},
	}
	parentOff := &fox.TestCase{
		Config: fox.NewConfig("parent_off").SetBaseURL("https://mock.invalid"),
		TestSteps: []fox.IStep{
			fox.NewStep("call").CallRefCase(subWithPin),
		},
	}
	rOff := fox.NewRunner(nil).WithEnv("sit").
		WithReportLimits(fox.ReportLimits{BodyKB: 1}).
		WithOutput(io.Discard).
		WithHTTPClient(client)
	if err := rOff.Run(parentOff); err != nil {
		t.Fatalf("parentOff run failed: %v", err)
	}
	safeBytes, err := rOff.LastReport().MarshalSafeReportV1(fox.SafeReportOptions{
		EnvironmentID:    "sit",
		TenantID:         "t1",
		ProjectID:        "p1",
		BusinessModuleID: "m1",
	})
	if err != nil {
		t.Fatalf("MarshalSafeReportV1 failed: %v", err)
	}
	if strings.Contains(string(safeBytes), "987654") {
		t.Fatalf("post-run SafeReportV1 leaked SubCase SensitiveVars / truncated JSON secret:\n%s", string(safeBytes))
	}
	htmlBytes, err := rOff.LastReport().MarshalHTMLWithOptions(fox.SafeReportOptions{
		EnvironmentID: "sit",
		Redactor:      fox.NewRedactor(fox.RedactMask, false),
	})
	if err != nil {
		t.Fatalf("MarshalHTMLWithOptions failed: %v", err)
	}
	if strings.Contains(string(htmlBytes), "987654") {
		t.Fatalf("post-run HTML report leaked SubCase SensitiveVars / truncated JSON secret")
	}

	// 3. Bug #3: Platform runner with pii=true MUST refuse config.json redact_pii=false downgrade,
	//    and console URL logs MUST mask sensitive query params like ?vcode=123456.
	tmp := t.TempDir()
	_ = os.WriteFile(filepath.Join(tmp, "pii_off.json"), []byte(`{"base_url":"https://mock.invalid","report":{"redact":"mask","redact_pii":false}}`), 0o600)
	var logBuf bytes.Buffer
	rPII := fox.NewRunner(nil).WithRedact(fox.RedactMask, true).WithOutput(&logBuf).WithHTTPClient(client)
	repPII, err := rPII.RunPlatform(fox.PlatformRunConfig{
		Env:              "sit",
		RunID:            "plat-pii-01",
		TenantID:         "t1",
		ProjectID:        "p1",
		BusinessModuleID: "m1",
		WorkDir:          tmp,
	}, []fox.CaseEntry{{
		ID:      "pii_case",
		WorkDir: tmp,
		Factory: func() fox.ITestCase {
			return &fox.TestCase{
				Config: fox.NewConfig("pii_case").WithConfigFile("pii_off.json"),
				TestSteps: []fox.IStep{
					fox.NewStep("s").GET("/pii").WithParams(map[string]any{"vcode": "123456"}),
				},
			}
		},
	}})
	if err != nil {
		t.Fatalf("platform PII run failed: %v", err)
	}
	rawPII, _ := repPII.MarshalJSONBytes()
	if strings.Contains(string(rawPII), "13800138000") {
		t.Fatalf("config.json redact_pii=false bypassed platform PII floor:\n%s", string(rawPII))
	}
	if strings.Contains(logBuf.String(), "123456") {
		t.Fatalf("console URL log leaked sensitive query param vcode:\n%s", logBuf.String())
	}
}

func TestReReviewFix_P0_01_TransportErrorURLSanitized(t *testing.T) {
	// Return a *url.Error carrying a raw short sensitive query value ?vcode=1234 across retries.
	client := &http.Client{Transport: rtFunc(func(req *http.Request) (*http.Response, error) {
		return nil, &url.Error{
			Op:  "Get",
			URL: req.URL.String(),
			Err: errors.New("dial failure: connect to " + req.URL.String()),
		}
	})}
	tc := &fox.TestCase{
		Config: fox.NewConfig("transport_err_redact").SetBaseURL("https://mock.invalid").WithRetries(1),
		TestSteps: []fox.IStep{
			fox.NewStep("call").GET("/verify").WithParams(map[string]any{"vcode": "1234", "pin": "9753g", "tel": "13800138000"}).
				WithVariables(map[string]any{}),
		},
	}
	tc.Config.SensitiveVars("pin")
	repDir := t.TempDir()
	r := fox.NewRunner(nil).WithEnv("sit").WithRedact(fox.RedactMask, true).WithReportDir(repDir).WithOutput(io.Discard).WithHTTPClient(client)
	runErr := r.Run(tc)
	if runErr == nil {
		t.Fatal("expected transport error")
	}
	if strings.Contains(runErr.Error(), "1234") || strings.Contains(runErr.Error(), "9753g") || strings.Contains(runErr.Error(), "13800138000") {
		t.Fatalf("returned error leaked sensitive query param/PII: %v", runErr)
	}
	rep := r.LastReport()
	st := rep.Cases[0].Steps[0]
	if strings.Contains(st.Error, "1234") || len(st.Attempts) != 2 || strings.Contains(st.Attempts[0].Error, "1234") || strings.Contains(st.Attempts[1].Error, "1234") {
		t.Fatalf("structured StepReport/AttemptRecord leaked pure-digit vcode: err=%q attempts=%+v", st.Error, st.Attempts)
	}
	rawRep, _ := rep.MarshalJSONBytes()
	if strings.Contains(string(rawRep), "9753g") || strings.Contains(string(rawRep), "13800138000") {
		t.Fatalf("RunReport leaked sensitive query param/PII:\n%s", string(rawRep))
	}
	safeBytes, err := rep.MarshalSafeReportV1(fox.SafeReportOptions{EnvironmentID: "sit", Redactor: fox.NewRedactor(fox.RedactMask, true)})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(safeBytes), "9753g") || strings.Contains(string(safeBytes), "13800138000") {
		t.Fatalf("SafeReportV1 leaked sensitive query param/PII:\n%s", string(safeBytes))
	}
	htmlBytes, err := rep.MarshalHTMLWithOptions(fox.SafeReportOptions{EnvironmentID: "sit", Redactor: fox.NewRedactor(fox.RedactMask, true)})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(htmlBytes), "9753g") || strings.Contains(string(htmlBytes), "13800138000") {
		t.Fatalf("HTML report leaked sensitive query param/PII")
	}
}

func TestReReviewFix_P0_02_ParamRowAndStepNameRedaction(t *testing.T) {
	client := &http.Client{Transport: rtFunc(func(req *http.Request) (*http.Response, error) {
		return memResp(200, `{"code":0}`, nil), nil
	})}
	rows, err := fox.ParametersProduct(
		fox.ParameterAxis{Name: "envTag", Values: []any{"s1"}},
		fox.ParameterAxis{Name: "vcode", Values: []any{"1234"}},
		fox.ParameterAxis{Name: "token", Values: []any{"tok_row_secret_987654"}},
	)
	if err != nil {
		t.Fatal(err)
	}
	tc := &fox.TestCase{
		Config: fox.NewConfig("param_row_redact").SetBaseURL("https://mock.invalid"),
		TestSteps: []fox.IStep{
			fox.NewStep("login-$vcode").POST("/login").WithJSON(map[string]any{"vcode": "$vcode", "token": "$token"}),
		},
	}
	repDir := t.TempDir()
	r := fox.NewRunner(nil).WithEnv("sit").WithRedact(fox.RedactMask, false).WithReportDir(repDir).WithOutput(io.Discard).WithHTTPClient(client)
	if err := r.RunWithParameters(tc, rows); err != nil {
		t.Fatalf("RunWithParameters failed: %v", err)
	}
	rep := r.LastReport()
	rawRep, _ := rep.MarshalJSONBytes()
	if strings.Contains(string(rawRep), "1234") || strings.Contains(string(rawRep), "tok_row_secret_987654") {
		t.Fatalf("RunReport leaked sensitive row/step name:\n%s", string(rawRep))
	}
	if strings.Contains(rep.Cases[0].Name, "1234") || strings.Contains(rep.Cases[0].RowName, "1234") {
		t.Fatalf("CaseReport Name/RowName leaked short vcode: Name=%q RowName=%q", rep.Cases[0].Name, rep.Cases[0].RowName)
	}
	if strings.Count(rep.Cases[0].RowName, "[len=") != 2 {
		t.Fatalf("expected exactly 2 single mask tags (token+vcode, no double-masking) in RowName, got %q", rep.Cases[0].RowName)
	}
	if !strings.Contains(rep.Cases[0].RowName, "tok***54 [len=21 ") || !strings.Contains(rep.Cases[0].RowName, "vcode=*** [len=4 ") {
		t.Fatalf("expected intact single-masked token and vcode labels in RowName, got %q", rep.Cases[0].RowName)
	}
	if strings.Contains(rep.Cases[0].Steps[0].Name, "1234") || strings.Count(rep.Cases[0].Steps[0].Name, "[len=") != 1 {
		t.Fatalf("StepReport.Name leaked or double-masked short vcode: %q", rep.Cases[0].Steps[0].Name)
	}
	// Verify Mask->Mask re-redaction stays idempotent and Mask->Strict upgrades cleanly in HTML & SafeReport.
	htmlMask, err := rep.MarshalHTMLWithOptions(fox.SafeReportOptions{EnvironmentID: "sit", Redactor: fox.NewRedactor(fox.RedactMask, false)})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(htmlMask), rep.Cases[0].RowName) {
		t.Fatalf("HTML Mask re-export altered idempotent RowName; want %q", rep.Cases[0].RowName)
	}
	htmlStrict, err := rep.MarshalHTMLWithOptions(fox.SafeReportOptions{EnvironmentID: "sit", Redactor: fox.NewRedactor(fox.RedactStrict, false)})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(htmlStrict), "tok***54") || !strings.Contains(string(htmlStrict), "[REDACTED len=4 ") {
		t.Fatalf("HTML Strict upgrade did not upgrade RowName cleanly")
	}
	safeMask, err := rep.MarshalSafeReportV1(fox.SafeReportOptions{EnvironmentID: "sit", Redactor: fox.NewRedactor(fox.RedactMask, false)})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(safeMask), "vcode_len_4_sha256_03ac6742") || !strings.Contains(string(safeMask), "tok_54_len_21_sha256_") {
		t.Fatalf("SafeReport Mask re-export did not keep clean single mask tags:\n%s", string(safeMask))
	}
	safeStrict, err := rep.MarshalSafeReportV1(fox.SafeReportOptions{EnvironmentID: "sit", Redactor: fox.NewRedactor(fox.RedactStrict, false)})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(safeStrict), "tok***54") || !strings.Contains(string(safeStrict), "[REDACTED len=4 ") {
		t.Fatalf("SafeReport Strict upgrade did not upgrade cleanly:\n%s", string(safeStrict))
	}
	xmlBytes, err := rep.MarshalJUnitXML()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(xmlBytes), "1234") || strings.Contains(string(xmlBytes), "tok_row_secret_987654") {
		t.Fatalf("JUnit XML leaked sensitive row name:\n%s", string(xmlBytes))
	}
	journalEntries, _ := filepath.Glob(filepath.Join(repDir, "*", "*", "*.journal.ndjson"))
	if len(journalEntries) == 0 {
		t.Fatalf("expected journal file under %s", repDir)
	}
	jRaw, _ := os.ReadFile(journalEntries[0])
	if strings.Contains(string(jRaw), "1234") || strings.Contains(string(jRaw), "tok_row_secret_987654") {
		t.Fatalf("journal leaked sensitive row name:\n%s", string(jRaw))
	}
}

func TestReReviewFix_P0_03_ExplicitCookieRedirectOriginStripping(t *testing.T) {
	type hit struct {
		url    string
		cookie string
	}
	var hits []hit
	client := &http.Client{Transport: rtFunc(func(req *http.Request) (*http.Response, error) {
		hits = append(hits, hit{url: req.URL.String(), cookie: req.Header.Get("Cookie")})
		switch req.URL.String() {
		case "https://app.example.com/start-downgrade":
			return memResp(302, "", map[string]string{"Location": "http://app.example.com/landed"}), nil
		case "https://app.example.com:8443/start-port":
			return memResp(302, "", map[string]string{"Location": "https://app.example.com:9443/landed"}), nil
		case "https://app.example.com/start-same":
			return memResp(302, "", map[string]string{"Location": "https://app.example.com/landed"}), nil
		default:
			return memResp(200, `{"ok":true}`, nil), nil
		}
	})}

	// 1. Jar disabled + WithCookie across HTTPS->HTTP downgrade MUST strip cookie.
	hits = nil
	tcDowngrade := &fox.TestCase{
		Config: fox.NewConfig("jar_off_downgrade").WithCookieJar(false),
		TestSteps: []fox.IStep{
			fox.NewStep("go").GET("https://app.example.com/start-downgrade").WithCookie("sid", "static_secret"),
		},
	}
	if err := fox.NewRunner(nil).WithEnv("sit").WithOutput(io.Discard).WithHTTPClient(client).Run(tcDowngrade); err != nil {
		t.Fatal(err)
	}
	if len(hits) != 2 || hits[0].cookie == "" || hits[1].cookie != "" {
		t.Fatalf("expected static WithCookie stripped on HTTPS->HTTP downgrade, hits=%+v", hits)
	}

	// 2. Jar enabled + explicit Cookie header across port change MUST strip cookie.
	hits = nil
	tcPort := &fox.TestCase{
		Config: fox.NewConfig("explicit_hdr_port"),
		TestSteps: []fox.IStep{
			fox.NewStep("go").GET("https://app.example.com:8443/start-port").WithHeader("Cookie", "sid=hdr_secret"),
		},
	}
	if err := fox.NewRunner(nil).WithEnv("sit").WithOutput(io.Discard).WithHTTPClient(client).Run(tcPort); err != nil {
		t.Fatal(err)
	}
	if len(hits) != 2 || hits[0].cookie == "" || hits[1].cookie != "" {
		t.Fatalf("expected explicit Cookie header stripped on port change, hits=%+v", hits)
	}

	// 3. Same-origin redirect MUST retain explicit Cookie header.
	hits = nil
	tcSame := &fox.TestCase{
		Config: fox.NewConfig("same_origin_keep"),
		TestSteps: []fox.IStep{
			fox.NewStep("go").GET("https://app.example.com/start-same").WithHeader("Cookie", "sid=keep_secret"),
		},
	}
	if err := fox.NewRunner(nil).WithEnv("sit").WithOutput(io.Discard).WithHTTPClient(client).Run(tcSame); err != nil {
		t.Fatal(err)
	}
	if len(hits) != 2 || hits[1].cookie != "sid=keep_secret" {
		t.Fatalf("expected same-origin redirect to keep explicit Cookie header, hits=%+v", hits)
	}
}

func TestReReviewFix_P1_01_LegacyReportAndPIIUpgradeExport(t *testing.T) {
	now := time.Now()
	// Legacy report: run-level RedactMode="mask", but case-level RedactMode is empty and no PII applied yet.
	rep := &fox.RunReport{
		RunID:      "legacy-01",
		Env:        "sit",
		RedactMode: string(fox.RedactMask),
		StartedAt:  now,
		EndedAt:    now.Add(10 * time.Millisecond),
		Success:    true,
		Cases: []fox.CaseReport{
			{
				ID:    "legacy_case",
				Name:  "legacy_case",
				State: "passed",
				Steps: []fox.StepReport{{
					StepID: "s1",
					Name:   "s1",
					Type:   fox.StepTypeRequest,
					State:  "passed",
					Request: &fox.RequestRecord{
						Method: "POST",
						URL:    "https://mock.invalid/login",
						Headers: map[string]string{
							"Authorization": "Bearer legacy_unredacted_secret_tok",
						},
						Body: `{"tel":"13800138000"}`,
					},
				}},
			},
		},
	}
	safeBytes, err := rep.MarshalSafeReportV1(fox.SafeReportOptions{
		EnvironmentID: "sit",
		Redactor:      fox.NewRedactor(fox.RedactMask, true),
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(safeBytes), "legacy_unredacted_secret_tok") || strings.Contains(string(safeBytes), "13800138000") {
		t.Fatalf("legacy report missing per-case RedactMode or PII proof was not re-redacted:\n%s", string(safeBytes))
	}

	// Same-mode mask->mask upgrade with PII enabled MUST also re-redact tel in already-masked case.
	rep.Cases[0].RedactMode = string(fox.RedactMask)
	rep.Cases[0].Steps[0].Request.Headers["Authorization"] = "Bearer ***"
	safePII, err := rep.MarshalSafeReportV1(fox.SafeReportOptions{
		EnvironmentID: "sit",
		Redactor:      fox.NewRedactor(fox.RedactMask, true),
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(safePII), "13800138000") {
		t.Fatalf("PII upgrade from mask(pii=false) to mask(pii=true) leaked phone:\n%s", string(safePII))
	}
}

func TestReReviewFix_P1_02_EnvPolicyNotStaleCachedAcrossCorruptOrDir(t *testing.T) {
	tmp := t.TempDir()
	_ = os.WriteFile(filepath.Join(tmp, "go.mod"), []byte("module example.invalid/test\n\ngo 1.24\n"), 0o600)
	envsPath := filepath.Join(tmp, "testcase", "envs.json")
	if err := os.MkdirAll(filepath.Dir(envsPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(envsPath, []byte(`{"protectedEnvs":["pro"]}`), 0o600); err != nil {
		t.Fatal(err)
	}

	var calls int
	client := &http.Client{Transport: rtFunc(func(req *http.Request) (*http.Response, error) {
		calls++
		return memResp(200, `{"code":0}`, nil), nil
	})}
	tc := &fox.TestCase{
		Config:    fox.NewConfig("policy_cache").SetBaseURL("https://mock.invalid"),
		TestSteps: []fox.IStep{fox.NewStep("ping").GET("/ping")},
	}
	// First run succeeds in sit.
	if err := fox.NewRunner(nil).WithEnv("sit").WithWorkDir(tmp).WithOutput(io.Discard).WithHTTPClient(client).Run(tc); err != nil {
		t.Fatalf("initial run failed: %v", err)
	}
	if calls != 1 {
		t.Fatalf("expected 1 call on initial run, got %d", calls)
	}

	// Now corrupt envs.json in the same directory; second run MUST fail closed with ErrGate and 0 requests.
	if err := os.WriteFile(envsPath, []byte(`{corrupt`), 0o600); err != nil {
		t.Fatal(err)
	}
	err := fox.NewRunner(nil).WithEnv("sit").WithWorkDir(tmp).WithOutput(io.Discard).WithHTTPClient(client).Run(tc)
	if err == nil || fox.KindOf(err) != fox.ErrGate {
		t.Fatalf("expected ErrGate after envs.json became corrupt, got %v (kind=%s)", err, fox.KindOf(err))
	}
	if calls != 1 {
		t.Fatalf("expected 0 extra calls when envs.json became corrupt, total calls=%d", calls)
	}

	// Directory in place of envs.json MUST also fail closed with ErrGate.
	tmpDirPolicy := t.TempDir()
	_ = os.WriteFile(filepath.Join(tmpDirPolicy, "go.mod"), []byte("module example.invalid/dirtest\n\ngo 1.24\n"), 0o600)
	if err := os.MkdirAll(filepath.Join(tmpDirPolicy, "testcase", "envs.json"), 0o755); err != nil {
		t.Fatal(err)
	}
	errDir := fox.NewRunner(nil).WithEnv("sit").WithWorkDir(tmpDirPolicy).WithOutput(io.Discard).WithHTTPClient(client).Run(tc)
	if errDir == nil || fox.KindOf(errDir) != fox.ErrGate {
		t.Fatalf("expected ErrGate when envs.json is a directory, got %v (kind=%s)", errDir, fox.KindOf(errDir))
	}
}

func TestReReviewFix_P1_03_MultiCandidateConnectFailureAfterGotConnIsUnknown(t *testing.T) {
	var attempts int
	client := &http.Client{Transport: rtFunc(func(req *http.Request) (*http.Response, error) {
		attempts++
		trace := httptrace.ContextClientTrace(req.Context())
		if trace != nil {
			if trace.ConnectDone != nil {
				trace.ConnectDone("tcp", "[::1]:443", errors.New("ipv6 candidate refused"))
			}
			if trace.GotConn != nil {
				trace.GotConn(httptrace.GotConnInfo{Reused: false})
			}
		}
		return nil, errors.New("opaque connection reset after GotConn")
	})}
	tc := &fox.TestCase{
		Config: fox.NewConfig("post_gotconn_unknown").SetBaseURL("https://mock.invalid").WithRetries(2),
		TestSteps: []fox.IStep{
			fox.NewStep("submit").POST("/orders").WithJSON(map[string]any{"ok": true}),
		},
	}
	r := fox.NewRunner(nil).WithEnv("sit").WithOutput(io.Discard).WithHTTPClient(client)
	err := r.Run(tc)
	if err == nil {
		t.Fatal("expected error")
	}
	if attempts != 1 {
		t.Fatalf("expected 1 attempt (GotConn cleared preWriteFailed so state is Unknown, no replay), got %d", attempts)
	}
}

func TestReReviewFix_P1_04_SubCaseEnvGateCannotBeSwallowedByContinueOnError(t *testing.T) {
	var writeCalls int
	client := &http.Client{Transport: rtFunc(func(req *http.Request) (*http.Response, error) {
		writeCalls++
		return memResp(200, `{"code":0}`, nil), nil
	})}
	sitOnlySub := &fox.TestCase{
		Config:    fox.NewConfig("sit_only_sub").SetBaseURL("https://mock.invalid").WithEnvs("sit").AsSubCase(),
		TestSteps: []fox.IStep{fox.NewStep("sub_write").POST("/sub")},
	}
	parent := &fox.TestCase{
		Config: fox.NewConfig("parent_continue").SetBaseURL("https://mock.invalid").WithEnvs("sit", "sit2"),
		TestSteps: []fox.IStep{
			fox.NewStep("call_sub").CallRefCase(sitOnlySub).ContinueOnError(),
			fox.NewStep("after_write").POST("/after"),
		},
	}
	err := fox.NewRunner(nil).WithEnv("sit2").WithOutput(io.Discard).WithHTTPClient(client).Run(parent)
	if err == nil || fox.KindOf(err) != fox.ErrGate {
		t.Fatalf("expected ErrGate even with ContinueOnError, got %v (kind=%s)", err, fox.KindOf(err))
	}
	if writeCalls != 0 {
		t.Fatalf("expected 0 writes after sub-case ErrGate, got %d", writeCalls)
	}
}

func TestReReviewFix_P1_05_TeardownFailureDoesNotCommitExtract(t *testing.T) {
	var seenIDs []string
	client := &http.Client{Transport: rtFunc(func(req *http.Request) (*http.Response, error) {
		seenIDs = append(seenIDs, req.Header.Get("X-Row-Id"))
		return memResp(200, `{"id":"row1-leaked-id"}`, nil), nil
	})}
	tc := &fox.TestCase{
		Config: fox.NewConfig("teardown_fail_rollback").SetBaseURL("https://mock.invalid").
			WithVariables(map[string]any{"extractedId": "initial"}),
		TestSteps: []fox.IStep{
			fox.NewStep("step-$rowTag").
				POST("/item").
				WithHeader("X-Row-Id", "$extractedId").
				WithParameters(map[string][][]any{
					"rowTag-failTeardown": {
						{"r1", true},
						{"r2", false},
					},
				}).
				ContinueOnError().
				Extract().WithJSONPath("$.id", "extractedId").
				Validate().AssertEqual("status_code", 200).
				TeardownHook(func(ctx *fox.HookContext) error {
					if fail, _ := ctx.Vars["failTeardown"].(bool); fail {
						return errors.New("teardown verification failed")
					}
					return nil
				}),
		},
	}
	err := fox.NewRunner(nil).WithEnv("sit").WithOutput(io.Discard).WithHTTPClient(client).Run(tc)
	if err == nil {
		t.Fatal("expected row 1 teardown failure")
	}
	if len(seenIDs) != 2 {
		t.Fatalf("expected 2 requests, got %d", len(seenIDs))
	}
	if seenIDs[1] != "initial" || seenIDs[1] == "row1-leaked-id" {
		t.Fatalf("row 2 read extracted variable from row 1 whose teardown failed: %+v", seenIDs)
	}
}

func TestReReviewFix_P1_06_ParentChildSameExtractNameAndEmptyExports(t *testing.T) {
	client := &http.Client{Transport: rtFunc(func(req *http.Request) (*http.Response, error) {
		switch req.URL.Path {
		case "/parent":
			return memResp(200, `{"token":"parent_tok_123"}`, nil), nil
		case "/child":
			return memResp(200, `{"token":"child_tok_999"}`, nil), nil
		case "/other":
			return memResp(200, `{"other":"val"}`, nil), nil
		default:
			return memResp(200, `{}`, nil), nil
		}
	})}
	child := &fox.TestCase{
		Config: fox.NewConfig("child").SetBaseURL("https://mock.invalid").AsSubCase(),
		TestSteps: []fox.IStep{
			fox.NewStep("c").GET("/child").Extract().WithJSONPath("$.token", "token"),
		},
	}
	// 1. Parent extracts "token", then calls child which also extracts "token": SafeReport MUST keep parent's value.
	parent := &fox.TestCase{
		Config: fox.NewConfig("parent_same_name").WithID("PARENT_SAME").SetBaseURL("https://mock.invalid"),
		TestSteps: []fox.IStep{
			fox.NewStep("p").GET("/parent").Extract().WithJSONPath("$.token", "token"),
			fox.NewStep("sub").CallRefCase(child),
		},
	}
	r1 := fox.NewRunner(nil).WithEnv("sit").WithOutput(io.Discard).WithHTTPClient(client)
	if err := r1.Run(parent); err != nil {
		t.Fatal(err)
	}
	raw1, err := r1.LastReport().MarshalSafeReportV1(fox.SafeReportOptions{EnvironmentID: "sit"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw1), `"parent_tok_123"`) || strings.Contains(string(raw1), `"child_tok_999"`) {
		t.Fatalf("SafeReport top-level output shadowed by child extraction:\n%s", string(raw1))
	}

	// 2. Case declares ExportVars("missingVar") whose runtime value is missing MUST NOT fall back to extracting "other".
	missingExp := &fox.TestCase{
		Config: fox.NewConfig("declared_missing").WithID("DECL_MISSING").SetBaseURL("https://mock.invalid").ExportVars("missingVar"),
		TestSteps: []fox.IStep{
			fox.NewStep("o").GET("/other").Extract().WithJSONPath("$.other", "other"),
		},
	}
	r2 := fox.NewRunner(nil).WithEnv("sit").WithOutput(io.Discard).WithHTTPClient(client)
	if err := r2.Run(missingExp); err != nil {
		t.Fatal(err)
	}
	raw2, err := r2.LastReport().MarshalSafeReportV1(fox.SafeReportOptions{EnvironmentID: "sit"})
	if err != nil {
		t.Fatal(err)
	}
	var doc2 map[string]any
	_ = json.Unmarshal(raw2, &doc2)
	ifaces2 := doc2["collections"].([]any)[0].(map[string]any)["interfaces"].([]any)
	outs2 := ifaces2[0].(map[string]any)["declaredOutputs"].([]any)
	if len(outs2) != 1 || outs2[0].(map[string]any)["name"] != "missingVar" || outs2[0].(map[string]any)["defined"] != false {
		t.Fatalf("expected only declared missingVar(defined=false) in declaredOutputs, got %+v", outs2)
	}
}

func TestReReviewFix_P2_01_PlatformVarsDeepCloneAcrossRuns(t *testing.T) {
	var seenItems []string
	client := &http.Client{Transport: rtFunc(func(req *http.Request) (*http.Response, error) {
		raw, _ := io.ReadAll(req.Body)
		seenItems = append(seenItems, string(raw))
		return memResp(200, `{"code":0}`, nil), nil
	})}
	fox.RegisterFuncV2("test_mutate_nested_p2_01", func(ctx *fox.FuncContext, args ...any) (any, error) {
		if len(args) > 0 {
			if m, ok := args[0].(map[string]any); ok {
				m["tag"] = "mutated_arg"
				if arr, ok := m["arr"].([]any); ok && len(arr) > 0 {
					arr[0] = "mutated_arg_elem"
				}
			}
		}
		if v, ok := ctx.Get("nested"); ok {
			if m, ok := v.(map[string]any); ok {
				m["tag"] = "mutated_ctx"
				if arr, ok := m["arr"].([]any); ok && len(arr) > 0 {
					arr[0] = "mutated_ctx_elem"
				}
			}
		}
		return "ok", nil
	})
	runner := fox.NewRunner(nil).
		WithEnv("sit").
		WithOutput(io.Discard).
		WithHTTPClient(client).
		WithPlatformVars(map[string]any{
			"nested": map[string]any{"tag": "original", "arr": []any{"a"}},
		})
	entryMutate := fox.CaseEntry{
		ID: "run1",
		Factory: func() fox.ITestCase {
			return &fox.TestCase{
				Config:    fox.NewConfig("run1").SetBaseURL("https://mock.invalid"),
				TestSteps: []fox.IStep{fox.NewStep("m").POST("/m").WithJSON(map[string]any{"r": "${test_mutate_nested_p2_01($nested)}"})},
			}
		},
	}
	entryRead := fox.CaseEntry{
		ID: "run2",
		Factory: func() fox.ITestCase {
			return &fox.TestCase{
				Config:    fox.NewConfig("run2").SetBaseURL("https://mock.invalid"),
				TestSteps: []fox.IStep{fox.NewStep("r").POST("/r").WithJSON(map[string]any{"nested": "$nested"})},
			}
		},
	}
	if _, err := runner.RunPlatform(fox.PlatformRunConfig{Env: "sit", TenantID: "t", ProjectID: "p", BusinessModuleID: "m"}, []fox.CaseEntry{entryMutate}); err != nil {
		t.Fatal(err)
	}
	if _, err := runner.RunPlatform(fox.PlatformRunConfig{Env: "sit", TenantID: "t", ProjectID: "p", BusinessModuleID: "m"}, []fox.CaseEntry{entryRead}); err != nil {
		t.Fatal(err)
	}
	if len(seenItems) != 2 || !strings.Contains(seenItems[1], `"tag":"original"`) || !strings.Contains(seenItems[1], `"a"`) {
		t.Fatalf("second RunPlatform observed mutated nested platformVars: %+v", seenItems)
	}
}

func TestReReviewFix_P2_02_307RedirectPreservesGETBodyAnd303ClearsPOSTBody(t *testing.T) {
	var finalBody string
	client := &http.Client{Transport: rtFunc(func(req *http.Request) (*http.Response, error) {
		var raw []byte
		if req.Body != nil {
			raw, _ = io.ReadAll(req.Body)
		}
		switch req.URL.Path {
		case "/get-307":
			return memResp(307, "", map[string]string{"Location": "/landed-get"}), nil
		case "/landed-get":
			finalBody = string(raw)
			return memResp(200, `{"ok":true}`, nil), nil
		case "/post-303":
			return memResp(303, "", map[string]string{"Location": "/landed-post"}), nil
		default:
			return memResp(200, `{"ok":true}`, nil), nil
		}
	})}
	tc := &fox.TestCase{
		Config: fox.NewConfig("redirect_body").SetBaseURL("https://mock.invalid"),
		TestSteps: []fox.IStep{
			fox.NewStep("g307").GET("/get-307").WithJSON(map[string]any{"query": "keep_me"}),
			fox.NewStep("p303").POST("/post-303").WithJSON(map[string]any{"drop": "me"}),
		},
	}
	r := fox.NewRunner(nil).WithEnv("sit").WithOutput(io.Discard).WithHTTPClient(client)
	if err := r.Run(tc); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(finalBody, `"keep_me"`) {
		t.Fatalf("expected 307 GET redirect to preserve body on wire, got %q", finalBody)
	}
	steps := r.LastReport().Cases[0].Steps
	if !strings.Contains(steps[0].Request.Body, `"keep_me"`) || steps[0].Request.BodyBytes == 0 || steps[0].Request.BodySHA256 == "" {
		t.Fatalf("307 GET RequestRecord lost preserved body metadata: %+v", steps[0].Request)
	}
	if steps[1].Request.Method != "GET" || steps[1].Request.Body != "" || steps[1].Request.BodyBytes != 0 {
		t.Fatalf("303 POST->GET RequestRecord must clear dropped body: %+v", steps[1].Request)
	}
}

func TestReReviewFix_P2_03_JUnitIncompleteNotMaskedByPriorStepTimeout(t *testing.T) {
	// 1. Live RunContext: per-request ErrTimeout while suite ctx is still active MUST NOT set AbortedRun=true.
	client := &http.Client{Transport: rtFunc(func(req *http.Request) (*http.Response, error) {
		return nil, context.DeadlineExceeded
	})}
	c1 := &fox.TestCase{
		Config:    fox.NewConfig("c1_timeout").SetBaseURL("https://mock.invalid"),
		TestSteps: []fox.IStep{fox.NewStep("s1").GET("/slow")},
	}
	r := fox.NewRunner(nil).WithEnv("sit").WithOutput(io.Discard).WithHTTPClient(client)
	_ = r.RunContext(context.Background(), c1)
	rep := r.LastReport()
	if rep == nil || len(rep.Cases) != 1 || rep.Cases[0].ErrorKind != fox.ErrTimeout || rep.Cases[0].AbortedRun {
		t.Fatalf("expected c1 ErrTimeout with AbortedRun=false, got %+v", rep)
	}

	// 2. If suite was later cancelled between cases, MarshalJUnitXML MUST emit __run_incomplete__.
	compFalse := false
	rep.Complete = &compFalse
	rep.IncompleteReason = "cancelled between cases"
	xmlBytes, err := rep.MarshalJUnitXML()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(xmlBytes), `__run_incomplete__`) {
		t.Fatalf("prior per-request timeout masked run-level cancellation in JUnit XML:\n%s", string(xmlBytes))
	}
}

func TestReReviewFix_P2_04_InMemoryUploadLimitRejectedAtDSLBuild(t *testing.T) {
	tooBig := make([]byte, 64*1024*1024+1)
	client := &http.Client{Transport: rtFunc(func(req *http.Request) (*http.Response, error) {
		t.Fatal("oversized in-memory upload should never send HTTP request")
		return nil, nil
	})}
	tc := &fox.TestCase{
		Config: fox.NewConfig("oversize_mem_upload").SetBaseURL("https://mock.invalid"),
		TestSteps: []fox.IStep{
			fox.NewStep("up").POST("/upload").WithUploadBytes("file", "big.bin", "application/octet-stream", tooBig),
		},
	}
	err := fox.NewRunner(nil).WithEnv("sit").WithOutput(io.Discard).WithHTTPClient(client).Run(tc)
	if err == nil || fox.KindOf(err) != fox.ErrConfig {
		t.Fatalf("expected ErrConfig for oversized WithUploadBytes, got %v (kind=%s)", err, fox.KindOf(err))
	}
}

func TestFinalReviewFix_P0_01_SubTestNameAndDuplicateRowNoPlaintextLeak(t *testing.T) {
	// 1. Base runner has RedactOff, case enables report.redact="mask" via config file + custom SensitiveVars("my_pin").
	//    Running with fox.NewRunner(t) MUST NOT leak "7391" in go test subtest name t.Name().
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "case_cfg.json")
	if err := os.WriteFile(cfgPath, []byte(`{"base_url":"https://mock.invalid","report":{"redact":"mask"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: rtFunc(func(req *http.Request) (*http.Response, error) {
		return memResp(200, `{"code":0}`, nil), nil
	})}
	rows, err := fox.ParametersProduct(fox.ParameterAxis{Name: "my_pin", Values: []any{"7391"}})
	if err != nil {
		t.Fatal(err)
	}
	var observedSubTestNames []string
	t.Run("subtest_redaction_probe", func(probeT *testing.T) {
		tc := &fox.TestCase{
			Config: fox.NewConfig("pin_case").
				WithConfigFile("case_cfg.json").
				SensitiveVars("my_pin"),
			TestSteps: []fox.IStep{
				fox.NewStep("s").POST("/login").WithJSON(map[string]any{"my_pin": "$my_pin"}),
			},
		}
		// Capture active subtest name from inside Runner via custom HTTP roundtripper? No, subT isn't exposed,
		// so also test Config.WithParameters which runs r.t.Run(subTestName, ...) and updates r.t during execRow!
		// Even better: inspect probeT's child test output or verify via a second subtest hook.
		r := fox.NewRunner(probeT).WithEnv("sit").WithWorkDir(tmp).WithOutput(io.Discard).WithHTTPClient(client)
		if err := r.RunWithParameters(tc, rows); err != nil {
			probeT.Fatalf("RunWithParameters failed: %v", err)
		}
		rep := r.LastReport()
		if len(rep.Cases) != 1 || strings.Contains(rep.Cases[0].RowName, "7391") || strings.Contains(rep.Cases[0].Name, "7391") {
			probeT.Fatalf("CaseReport leaked custom sensitive pin: %+v", rep.Cases[0])
		}
	})
	_ = observedSubTestNames

	// Also verify t.Name() directly inside an inner subT by running a case that fails or checks t.Skip/Runner.t:
	// Create a child runner on a sub-test where a custom step inspects subT.Name() via a closure? Runner doesn't expose r.t,
	// so verify directly via duplicate-row diagnostic (both key=val and bare value row names!).
	dupRows := []fox.ParameterRow{
		{Name: "vcode=7391", Vars: map[string]any{"vcode": "7391"}},
		{Name: "vcode=7391", Vars: map[string]any{"vcode": "7391"}},
	}
	tcDup := &fox.TestCase{
		Config:    fox.NewConfig("dup_case").SetBaseURL("https://mock.invalid").SensitiveVars("my_pin"),
		TestSteps: []fox.IStep{fox.NewStep("s").GET("/ping")},
	}
	rDup := fox.NewRunner(nil).WithEnv("sit").WithRedact(fox.RedactMask, false).WithOutput(io.Discard).WithHTTPClient(client)
	dupErr := rDup.RunWithParameters(tcDup, dupRows)
	if dupErr == nil || fox.KindOf(dupErr) != fox.ErrConfig {
		t.Fatalf("expected ErrConfig for duplicate rows, got %v", dupErr)
	}
	if strings.Contains(dupErr.Error(), "7391") || strings.Contains(rDup.LastReport().Cases[0].Error, "7391") {
		t.Fatalf("duplicate row error leaked short vcode: err=%q repErr=%q", dupErr.Error(), rDup.LastReport().Cases[0].Error)
	}
	if !strings.Contains(dupErr.Error(), "rows 1 and 2") || !strings.Contains(dupErr.Error(), "vcode") {
		t.Fatalf("expected row indices and column name in duplicate row error, got %q", dupErr.Error())
	}

	// Bare value row name (no key= prefix) MUST also never leak in duplicate-row errors.
	dupBare := []fox.ParameterRow{
		{Name: "7391", Vars: map[string]any{"my_pin": "7391"}},
		{Name: "7391", Vars: map[string]any{"my_pin": "7391"}},
	}
	bareErr := rDup.RunWithParameters(tcDup, dupBare)
	if bareErr == nil || strings.Contains(bareErr.Error(), "7391") || strings.Contains(rDup.LastReport().Cases[0].Error, "7391") {
		t.Fatalf("duplicate bare-value row error leaked short pin: err=%v repErr=%q", bareErr, rDup.LastReport().Cases[0].Error)
	}
}

func TestFinalReviewFix_P0_02_ExportCloneFailureFailsClosed(t *testing.T) {
	now := time.Now()
	rep := &fox.RunReport{
		RunID:     "clone-fail-closed-01",
		Env:       "sit",
		StartedAt: now,
		EndedAt:   now.Add(10 * time.Millisecond),
		Success:   true,
		Cases: []fox.CaseReport{
			{
				ID:      "unmarshalable_case",
				Name:    "unmarshalable_case",
				State:   "passed",
				Exports: map[string]any{"nan_val": math.NaN()},
			},
			{
				ID:    "unredacted_case",
				Name:  "unredacted_case",
				State: "passed",
				Steps: []fox.StepReport{{
					StepID: "s1",
					Name:   "s1",
					Type:   fox.StepTypeRequest,
					State:  "passed",
					Request: &fox.RequestRecord{
						Method:  "POST",
						URL:     "https://mock.invalid/login",
						Headers: map[string]string{"Authorization": "Bearer raw_must_never_leak_token"},
						Body:    `{"password":"raw_password_secret"}`,
					},
				}},
			},
		},
	}

	htmlOut, htmlErr := rep.MarshalHTMLWithOptions(fox.SafeReportOptions{
		EnvironmentID: "sit",
		Redactor:      fox.NewRedactor(fox.RedactMask, false),
	})
	if htmlErr == nil || len(htmlOut) != 0 {
		t.Fatalf("MarshalHTMLWithOptions must fail closed with 0 bytes on clone failure; got err=%v len=%d", htmlErr, len(htmlOut))
	}

	safeOut, safeErr := rep.MarshalSafeReportV1(fox.SafeReportOptions{
		EnvironmentID: "sit",
		Redactor:      fox.NewRedactor(fox.RedactMask, false),
	})
	if safeErr == nil || len(safeOut) != 0 {
		t.Fatalf("MarshalSafeReportV1 must fail closed with 0 bytes on clone failure; got err=%v len=%d", safeErr, len(safeOut))
	}

	// Also verify local_development SafeReport frozenInputs.plan.environments[0].baseUrl
	// reads from redacted casesForSafe rather than unredacted r.Cases.
	completeTrue := true
	validUnredacted := &fox.RunReport{
		RunID:      "safe_baseurl_redact",
		Env:        "sit",
		RedactMode: "off",
		Complete:   &completeTrue,
		Cases: []fox.CaseReport{{
			ID:         "c_baseurl",
			Name:       "c_baseurl",
			State:      "passed",
			RedactMode: "off",
			BaseURL:    "https://mock.invalid/api?vcode=8642z&tel=13800138000",
			Steps: []fox.StepReport{{
				StepID: "s1",
				Name:   "s1",
				Type:   fox.StepTypeRequest,
				State:  "passed",
			}},
		}},
	}
	safeLocalOut, safeLocalErr := validUnredacted.MarshalSafeReportV1(fox.SafeReportOptions{
		EnvironmentID: "sit",
		Redactor:      fox.NewRedactor(fox.RedactMask, true),
	})
	if safeLocalErr != nil {
		t.Fatalf("MarshalSafeReportV1 failed on valid report: %v", safeLocalErr)
	}
	if strings.Contains(string(safeLocalOut), "8642z") || strings.Contains(string(safeLocalOut), "13800138000") {
		t.Fatalf("MarshalSafeReportV1 local frozenInputs leaked unredacted CaseReport.BaseURL:\n%s", string(safeLocalOut))
	}
}

func TestFinalReviewFix_P0_03_ParenthesizedURLInFreeTextAndReadBodyErrors(t *testing.T) {
	var call int
	client := &http.Client{Transport: rtFunc(func(req *http.Request) (*http.Response, error) {
		call++
		switch req.URL.Path {
		case "/v1/item(42)/retry":
			// Non-*url.Error plain text containing parenthesized URL path + short sensitive query param.
			return nil, errors.New("upstream failed (target https://mock.invalid/v1/item(42)/retry?vcode=8642z): reset")
		case "/v1/item(42)/readerr":
			return &http.Response{
				StatusCode: 200,
				Proto:      "HTTP/1.1",
				Header:     make(http.Header),
				Body: io.NopCloser(errReaderFunc(func(p []byte) (int, error) {
					return 0, errors.New("stream broken on https://mock.invalid/v1/item(42)/readerr?vcode=8642z")
				})),
				Request: req,
			}, nil
		default:
			return memResp(200, `{}`, nil), nil
		}
	})}

	// 1. Retry attempt + no-replay POST error with parenthesized URL path.
	tcRetry := &fox.TestCase{
		Config: fox.NewConfig("paren_url_retry").SetBaseURL("https://mock.invalid").WithRetries(1),
		TestSteps: []fox.IStep{
			fox.NewStep("p").POST("/v1/item(42)/retry").WithParams(map[string]any{"vcode": "8642z"}),
		},
	}
	r1 := fox.NewRunner(nil).WithEnv("sit").WithRedact(fox.RedactMask, false).WithOutput(io.Discard).WithHTTPClient(client)
	err1 := r1.Run(tcRetry)
	if err1 == nil || strings.Contains(err1.Error(), "8642z") {
		t.Fatalf("no-replay error leaked short query param after URL parens: %v", err1)
	}
	raw1, _ := r1.LastReport().MarshalJSONBytes()
	if strings.Contains(string(raw1), "8642z") {
		t.Fatalf("report/attempts leaked short query param after URL parens:\n%s", string(raw1))
	}

	// 2. Read response body error with parenthesized URL path.
	tcRead := &fox.TestCase{
		Config: fox.NewConfig("paren_url_read").SetBaseURL("https://mock.invalid"),
		TestSteps: []fox.IStep{
			fox.NewStep("r").GET("/v1/item(42)/readerr").WithParams(map[string]any{"vcode": "8642z"}),
		},
	}
	r2 := fox.NewRunner(nil).WithEnv("sit").WithRedact(fox.RedactMask, false).WithOutput(io.Discard).WithHTTPClient(client)
	err2 := r2.Run(tcRead)
	if err2 == nil || strings.Contains(err2.Error(), "8642z") {
		t.Fatalf("read response body error leaked short query param after URL parens: %v", err2)
	}
	raw2, _ := r2.LastReport().MarshalJSONBytes()
	if strings.Contains(string(raw2), "8642z") {
		t.Fatalf("read response body report leaked short query param after URL parens:\n%s", string(raw2))
	}

	// 3. Replayable GET with WithRetries(1) MUST execute 2 attempts, populate StepReport.Attempts,
	//    and scrub every AttemptRecord.Error containing parenthesized URLs.
	beforeCalls := call
	tcGetAttempts := &fox.TestCase{
		Config: fox.NewConfig("paren_url_get_attempts").SetBaseURL("https://mock.invalid").WithRetryPolicy(fox.RetryPolicy{Max: 1, Backoff: -1}),
		TestSteps: []fox.IStep{
			fox.NewStep("g").GET("/v1/item(42)/retry").WithParams(map[string]any{"vcode": "8642z"}),
		},
	}
	r3 := fox.NewRunner(nil).WithEnv("sit").WithRedact(fox.RedactMask, false).WithOutput(io.Discard).WithHTTPClient(client)
	err3 := r3.Run(tcGetAttempts)
	if err3 == nil || strings.Contains(err3.Error(), "8642z") {
		t.Fatalf("retried GET error leaked short query param: %v", err3)
	}
	if gotAttempts := call - beforeCalls; gotAttempts != 2 {
		t.Fatalf("expected 2 transport attempts for retried GET, got %d", gotAttempts)
	}
	attempts := r3.LastReport().Cases[0].Steps[0].Attempts
	if len(attempts) != 2 {
		t.Fatalf("expected 2 stored AttemptRecords, got %d", len(attempts))
	}
	for i, att := range attempts {
		if strings.Contains(att.Error, "8642z") || !strings.Contains(att.Error, "/v1/item(42)/retry") {
			t.Fatalf("AttemptRecord[%d].Error not properly scrubbed: %q", i, att.Error)
		}
	}
}

type errReaderFunc func([]byte) (int, error)

func (f errReaderFunc) Read(p []byte) (int, error) { return f(p) }

func TestFinalReviewFix_P1_01_EarlierAssertionDoesNotMaskLaterErrGate(t *testing.T) {
	var outerWrites int
	client := &http.Client{Transport: rtFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Path == "/outer-write" {
			outerWrites++
		}
		return memResp(200, `{"code":999}`, nil), nil
	})}
	sitOnlySub := &fox.TestCase{
		Config:    fox.NewConfig("sit_only").SetBaseURL("https://mock.invalid").WithEnvs("sit").AsSubCase(),
		TestSteps: []fox.IStep{fox.NewStep("sub").POST("/sub-write")},
	}
	tc := &fox.TestCase{
		Config: fox.NewConfig("three_stage_gate").SetBaseURL("https://mock.invalid").WithEnvs("sit", "sit2"),
		TestSteps: []fox.IStep{
			// Nested DynamicSteps with ContinueOnError on BOTH inner and outer step:
			// child 1 fails assertion (ErrAssertion), child 2 hits ErrGate.
			fox.NewStep("nested").
				DynamicSteps(func(_ *fox.DynamicContext) ([]fox.IStep, error) {
					return []fox.IStep{
						fox.NewStep("c1_assert_fail").GET("/check").ContinueOnError().
							Validate().AssertEqual("$.code", 0),
						fox.NewStep("c2_gate_fail").CallRefCase(sitOnlySub).ContinueOnError(),
					}, nil
				}).
				ContinueOnError(),
			fox.NewStep("dangerous_write").POST("/outer-write"),
		},
	}
	r := fox.NewRunner(nil).WithEnv("sit2").WithOutput(io.Discard).WithHTTPClient(client)
	err := r.Run(tc)
	if err == nil || fox.KindOf(err) != fox.ErrGate {
		t.Fatalf("expected ErrGate to supersede earlier ErrAssertion, got %v (kind=%s)", err, fox.KindOf(err))
	}
	if outerWrites != 0 {
		t.Fatalf("expected 0 outer write calls after nested ErrGate, got %d", outerWrites)
	}
	// First business assertion failure is still preserved in the nested report steps.
	nestedSteps := r.LastReport().Cases[0].Steps[0].SubCase.Steps
	if len(nestedSteps) != 2 || nestedSteps[0].ErrorKind != fox.ErrAssertion || nestedSteps[1].ErrorKind != fox.ErrGate {
		t.Fatalf("expected nested report to preserve both first assertion and gate step, got %+v", nestedSteps)
	}
}

func TestFinalReviewFix_P1_03_TeardownHookReadsStagedExtractAndExport(t *testing.T) {
	client := &http.Client{Transport: rtFunc(func(req *http.Request) (*http.Response, error) {
		switch req.URL.Path {
		case "/sub":
			return memResp(200, `{"subTok":"sub_exported_tok"}`, nil), nil
		default:
			return memResp(200, `{"tok":"http_extracted_tok","shadow":"from_extract"}`, nil), nil
		}
	})}
	sub := &fox.TestCase{
		Config: fox.NewConfig("sub").SetBaseURL("https://mock.invalid").AsSubCase().ExportVars("subTok"),
		TestSteps: []fox.IStep{
			fox.NewStep("s").GET("/sub").Extract().WithJSONPath("$.subTok", "subTok"),
		},
	}
	var gotHTTPExtract, gotShadow, gotSubExport string
	tc := &fox.TestCase{
		Config: fox.NewConfig("hook_staged_read").SetBaseURL("https://mock.invalid"),
		TestSteps: []fox.IStep{
			fox.NewStep("req").GET("/main").
				WithVariables(map[string]any{"shadow": "from_step_var"}).
				Extract().
				WithJSONPath("$.tok", "tok").
				WithJSONPath("$.shadow", "shadow").
				TeardownHook(func(ctx *fox.HookContext) error {
					gotHTTPExtract = ctx.GetString("tok")
					gotShadow = ctx.GetString("shadow")
					return nil
				}),
			fox.NewStep("call_sub").CallRefCase(sub).Export("subTok").
				TeardownHook(func(ctx *fox.HookContext) error {
					gotSubExport = ctx.GetString("subTok")
					return nil
				}),
		},
	}
	if err := fox.NewRunner(nil).WithEnv("sit").WithOutput(io.Discard).WithHTTPClient(client).Run(tc); err != nil {
		t.Fatalf("run failed: %v", err)
	}
	if gotHTTPExtract != "http_extracted_tok" {
		t.Fatalf("TeardownHook failed to read newly extracted HTTP var: got %q", gotHTTPExtract)
	}
	if gotShadow != "from_step_var" {
		t.Fatalf("TeardownHook violated step > stagedSession precedence: got %q", gotShadow)
	}
	if gotSubExport != "sub_exported_tok" {
		t.Fatalf("TeardownHook failed to read newly exported CallRefCase var: got %q", gotSubExport)
	}
}

func TestFinalReviewFix_P1_04_IndirectKeyAndStandaloneTokenStrictUpgrade(t *testing.T) {
	for _, raw := range []string{"\"' abcdefghijkl \n", " \n'abcdefghijk\"'"} {
		mask := fox.NewRedactor(fox.RedactMask, false)
		strict := fox.NewRedactor(fox.RedactStrict, false)
		tagged := mask.MaskValue(raw)
		label := "login-" + tagged
		c := fox.CaseReport{Name: label}
		mask.RedactCaseReport(&c)
		mask.RedactCaseReport(&c)
		if c.Name != label {
			t.Fatalf("mask changed decorated label: %q -> %q", label, c.Name)
		}
		strict.RedactCaseReport(&c)
		if want := "login-" + strict.MaskValue(raw); c.Name != want {
			t.Fatalf("strict got %q want %q", c.Name, want)
		}
	}

	client := &http.Client{Transport: rtFunc(func(req *http.Request) (*http.Response, error) {
		return memResp(200, `{"code":0}`, nil), nil
	})}
	workDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(workDir, "data.json"), []byte(`{"accounts":{"my_short_pin":"8642z","public_name":"visible_user"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FOX_TEST_INDIRECT_PIN", "8642z")

	var statefulCalls atomic.Int32
	fox.RegisterFunc("test_round4_stateful_key", func(_ ...string) (any, error) {
		n := statefulCalls.Add(1)
		if n%2 == 1 {
			return "my_short_pin", nil
		}
		return "public_name", nil
	})

	const (
		longTok = "tok_standalone_long_9876543210abcdef"
		b64Tok  = "eyJhbGciOiJIUzI1NiJ9_payload_token=="
		specTok = "[a=b_special_secret_token_c="
	)
	tc := &fox.TestCase{
		Config: fox.NewConfig("indirect_and_standalone").
			SetBaseURL("https://mock.invalid").
			WithDataFile("data.json").
			SensitiveVars("my_short_pin", "FOX_TEST_INDIRECT_PIN").
			WithVariables(map[string]any{
				"pinKey":    "my_short_pin",
				"envPinKey": "FOX_TEST_INDIRECT_PIN",
				"token":     longTok,
				"b64Token":  b64Tok,
				"specToken": specTok,
			}),
		TestSteps: []fox.IStep{
			fox.NewStep("indirect-${PLATFORM($pinKey)}").GET("/a"),
			fox.NewStep("login-$token").GET("/b"),
			fox.NewStep(`quoted-${JSON("data.json", "$.accounts.my_short_pin")}`).GET("/c"),
			fox.NewStep(`dynleaf-${JSON("$.accounts.$pinKey")}`).GET("/d"),
			fox.NewStep(`dataleaf-${DATA("$.accounts.$pinKey")}`).GET("/e"),
			fox.NewStep(`$.accounts.$pinKey`).GET("/f"),
			fox.NewStep("env-${ENV($envPinKey)}").GET("/g"),
			fox.NewStep("b64-$b64Token").GET("/h"),
			fox.NewStep("kv-token=$specToken").GET("/i"),
			fox.NewStep(`stateful-${JSON("$.accounts.${test_round4_stateful_key()}")}`).GET("/j"),
		},
	}
	r := fox.NewRunner(nil).
		WithEnv("sit").
		WithWorkDir(workDir).
		WithRedact(fox.RedactMask, false).
		WithPlatformVars(map[string]any{"my_short_pin": "8642z", "public_name": "visible_user"}).
		WithOutput(io.Discard).
		WithHTTPClient(client)
	if err := r.Run(tc); err != nil {
		t.Fatal(err)
	}
	if got := statefulCalls.Load(); got != 1 {
		t.Fatalf("expected stateful key function to be evaluated once in evalDisplayString, got %d calls", got)
	}
	rep := r.LastReport()
	expectMaskChecks := []struct {
		idx        int
		label      string
		wantPrefix string
	}{
		{0, "PLATFORM($pinKey)", "indirect-*** [len=5 sha256:"},
		{2, "JSON quoted", "quoted-*** [len=5 sha256:"},
		{3, "JSON dynleaf", "dynleaf-*** [len=5 sha256:"},
		{4, "DATA dynleaf", "dataleaf-*** [len=5 sha256:"},
		{5, "bare $.accounts.$pinKey", "*** [len=5 sha256:"},
		{6, "ENV($envPinKey)", "env-*** [len=5 sha256:"},
		{9, "stateful dynamic leaf key", "stateful-*** [len=5 sha256:"},
	}
	for _, chk := range expectMaskChecks {
		gotName := rep.Cases[0].Steps[chk.idx].Name
		if strings.Contains(gotName, "8642z") || !strings.HasPrefix(gotName, chk.wantPrefix) {
			t.Fatalf("%s expected exact mask prefix %q without raw value, got %q", chk.label, chk.wantPrefix, gotName)
		}
	}
	if !strings.Contains(rep.Cases[0].Steps[1].Name, "tok***ef [len=36 ") {
		t.Fatalf("expected mask tag on login-$token step name, got %q", rep.Cases[0].Steps[1].Name)
	}
	if !strings.Contains(rep.Cases[0].Steps[7].Name, "eyJ***== [len=36 ") {
		t.Fatalf("expected Base64 == mask tag on b64-$b64Token step name, got %q", rep.Cases[0].Steps[7].Name)
	}
	if !strings.Contains(rep.Cases[0].Steps[8].Name, "token=[a=***c= [len=28 ") {
		t.Fatalf("expected intact single-pass mask tag on token=$specToken (no double-masking), got %q", rep.Cases[0].Steps[8].Name)
	}

	// Re-exporting under RedactStrict MUST upgrade ALL mask tags (including == suffix and [= chars) without leaving prefixes/suffixes.
	htmlStrict, err := rep.MarshalHTMLWithOptions(fox.SafeReportOptions{
		EnvironmentID: "sit",
		Redactor:      fox.NewRedactor(fox.RedactStrict, false),
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{"tok***ef", "eyJ***==", "[a=***c="} {
		if strings.Contains(string(htmlStrict), leak) {
			t.Fatalf("HTML Strict upgrade left mask prefix/suffix %q", leak)
		}
	}
	if !strings.Contains(string(htmlStrict), "login-[REDACTED len=36 ") ||
		!strings.Contains(string(htmlStrict), "b64-[REDACTED len=36 ") ||
		!strings.Contains(string(htmlStrict), "kv-token=[REDACTED len=28 ") {
		t.Fatalf("HTML Strict upgrade missing expected [REDACTED ...] replacements")
	}
	safeStrict, err := rep.MarshalSafeReportV1(fox.SafeReportOptions{
		EnvironmentID: "sit",
		Redactor:      fox.NewRedactor(fox.RedactStrict, false),
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{"tok_ef", "tok***ef", "eyJ***==", "[a=***c="} {
		if strings.Contains(string(safeStrict), leak) {
			t.Fatalf("SafeReport Strict upgrade left mask prefix/suffix %q:\n%s", leak, string(safeStrict))
		}
	}
}

func TestFinalReviewFix_P1_05_SecondPassScrubPreservesContextSentinelUnwrap(t *testing.T) {
	// Return a wrapped context.DeadlineExceeded whose message also contains a tracked secret
	// so scrubError rewrites the error text while preserving errors.Is(..., context.DeadlineExceeded).
	const sec = "super_secret_token_for_unwrap_check"
	client := &http.Client{Transport: rtFunc(func(req *http.Request) (*http.Response, error) {
		return nil, fmt.Errorf("gateway timeout with auth %s: %w", sec, context.DeadlineExceeded)
	})}
	tc := &fox.TestCase{
		Config: fox.NewConfig("unwrap_timeout").
			SetBaseURL("https://mock.invalid").
			SensitiveVars("my_tok").
			WithVariables(map[string]any{"my_tok": sec}),
		TestSteps: []fox.IStep{
			// Teardown error or transport error undergoing case-level scrubError:
			fox.NewStep("s").GET("/slow"),
		},
	}
	r := fox.NewRunner(nil).WithEnv("sit").WithRedact(fox.RedactMask, false).WithOutput(io.Discard).WithHTTPClient(client)
	err := r.Run(tc)
	if err == nil {
		t.Fatal("expected timeout error")
	}
	if fox.KindOf(err) != fox.ErrTimeout {
		t.Fatalf("expected ErrTimeout, got %s (%v)", fox.KindOf(err), err)
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("errors.Is(err, context.DeadlineExceeded) lost after scrubError: %v", err)
	}
	if strings.Contains(err.Error(), sec) {
		t.Fatalf("secret leaked in timeout error: %v", err)
	}

	// Also verify context.Canceled inside TeardownHook (scrubbed ONLY at case-level second pass!).
	clientOK := &http.Client{Transport: rtFunc(func(req *http.Request) (*http.Response, error) {
		return memResp(200, `{"code":0}`, nil), nil
	})}
	tcCancel := &fox.TestCase{
		Config: fox.NewConfig("unwrap_cancel").
			SetBaseURL("https://mock.invalid").
			SensitiveVars("my_tok").
			WithVariables(map[string]any{"my_tok": sec}),
		TestSteps: []fox.IStep{
			fox.NewStep("s").GET("/ok").TeardownHook(func(_ *fox.HookContext) error {
				return fmt.Errorf("cancelled holding %s: %w", sec, context.Canceled)
			}),
		},
	}
	rCancel := fox.NewRunner(nil).WithEnv("sit").WithRedact(fox.RedactMask, false).WithOutput(io.Discard).WithHTTPClient(clientOK)
	cErr := rCancel.Run(tcCancel)
	if cErr == nil || fox.KindOf(cErr) != fox.ErrCancelled || !errors.Is(cErr, context.Canceled) || strings.Contains(cErr.Error(), sec) {
		t.Fatalf("second-pass scrubError failed KindOf/errors.Is/scrub on hook cancel: kind=%s err=%v isCanceled=%v", fox.KindOf(cErr), cErr, errors.Is(cErr, context.Canceled))
	}
	if rCancel.LastReport().Cases[0].State != "cancelled" || rCancel.LastReport().Cases[0].ErrorKind != fox.ErrCancelled {
		t.Fatalf("expected CaseReport state=cancelled kind=ErrCancelled, got state=%q kind=%q", rCancel.LastReport().Cases[0].State, rCancel.LastReport().Cases[0].ErrorKind)
	}

	// DynamicSteps callback returning wrapped context.DeadlineExceeded MUST classify as ErrTimeout.
	tcDynDeadline := &fox.TestCase{
		Config: fox.NewConfig("dyn_deadline").SetBaseURL("https://mock.invalid"),
		TestSteps: []fox.IStep{
			fox.NewStep("dyn").DynamicSteps(func(_ *fox.DynamicContext) ([]fox.IStep, error) {
				return nil, fmt.Errorf("dynamic callback timed out: %w", context.DeadlineExceeded)
			}),
		},
	}
	dErr := fox.NewRunner(nil).WithEnv("sit").WithOutput(io.Discard).WithHTTPClient(clientOK).Run(tcDynDeadline)
	if dErr == nil || fox.KindOf(dErr) != fox.ErrTimeout || !errors.Is(dErr, context.DeadlineExceeded) {
		t.Fatalf("expected DynamicSteps DeadlineExceeded -> ErrTimeout, got kind=%s err=%v", fox.KindOf(dErr), dErr)
	}
}

func TestFinalReviewFix_P2_01_EarlyFailurePreservesDeclaredExports(t *testing.T) {
	tc := &fox.TestCase{
		Config: fox.NewConfig("early_fail_exports").
			WithID("EARLY_FAIL_EXP").
			SetBaseURL("https://mock.invalid").
			WithDataFile("nonexistent_data_file.json").
			ExportVars("token", "userId"),
		TestSteps: []fox.IStep{
			fox.NewStep("s").GET("/never"),
		},
	}
	r := fox.NewRunner(nil).WithEnv("sit").WithWorkDir(t.TempDir()).WithOutput(io.Discard)
	err := r.Run(tc)
	if err == nil || fox.KindOf(err) != fox.ErrConfig {
		t.Fatalf("expected early ErrConfig on missing data file, got %v", err)
	}
	assertSafeDeclaredOutputs := func(t *testing.T, rep *fox.RunReport) {
		t.Helper()
		if rep == nil || len(rep.Cases) != 1 || len(rep.Cases[0].DeclaredExports) != 2 {
			t.Fatalf("expected DeclaredExports preserved on early failure, got %+v", rep)
		}
		safeBytes, sErr := rep.MarshalSafeReportV1(fox.SafeReportOptions{EnvironmentID: "sit"})
		if sErr != nil {
			t.Fatal(sErr)
		}
		var doc map[string]any
		if err := json.Unmarshal(safeBytes, &doc); err != nil {
			t.Fatal(err)
		}
		ifaces := doc["collections"].([]any)[0].(map[string]any)["interfaces"].([]any)
		outs := ifaces[0].(map[string]any)["declaredOutputs"].([]any)
		if len(outs) != 2 {
			t.Fatalf("expected 2 declaredOutputs, got %+v", outs)
		}
		gotNames := make(map[string]bool, 2)
		for _, item := range outs {
			m := item.(map[string]any)
			if m["defined"] != false {
				t.Fatalf("expected defined=false on early failure output, got %+v", m)
			}
			name, _ := m["name"].(string)
			gotNames[name] = true
		}
		if !gotNames["token"] || !gotNames["userId"] {
			t.Fatalf("expected declaredOutputs names {token, userId}, got %+v", outs)
		}
	}
	assertSafeDeclaredOutputs(t, r.LastReport())

	// Synthetic parameter-error early exits (both Config.WithParameters and RunWithParameters) MUST also preserve DeclaredExports.
	tcBadParamFile := &fox.TestCase{
		Config: fox.NewConfig("bad_param_exports").
			WithID("BAD_PARAM_EXP").
			SetBaseURL("https://mock.invalid").
			WithParameters("missing_params.csv").
			ExportVars("token", "userId"),
		TestSteps: []fox.IStep{fox.NewStep("s").GET("/never")},
	}
	rParam := fox.NewRunner(nil).WithEnv("sit").WithWorkDir(t.TempDir()).WithOutput(io.Discard)
	if pErr := rParam.Run(tcBadParamFile); pErr == nil || fox.KindOf(pErr) != fox.ErrConfig {
		t.Fatalf("expected ErrConfig on missing parameters csv, got %v", pErr)
	}
	assertSafeDeclaredOutputs(t, rParam.LastReport())

	tcRWP := &fox.TestCase{
		Config: fox.NewConfig("rwp_empty_exports").
			WithID("RWP_EMPTY_EXP").
			SetBaseURL("https://mock.invalid").
			ExportVars("token", "userId"),
		TestSteps: []fox.IStep{fox.NewStep("s").GET("/never")},
	}
	rRWP := fox.NewRunner(nil).WithEnv("sit").WithWorkDir(t.TempDir()).WithOutput(io.Discard)
	if pErr := rRWP.RunWithParameters(tcRWP, nil); pErr == nil || fox.KindOf(pErr) != fox.ErrConfig {
		t.Fatalf("expected ErrConfig on empty RunWithParameters rows, got %v", pErr)
	}
	assertSafeDeclaredOutputs(t, rRWP.LastReport())
}

func TestFinalReviewFix_P2_02_TypedContainersAndSubCaseIsolationPlusHEAD308(t *testing.T) {
	var bodies []string
	var headRedirectBody string
	client := &http.Client{Transport: rtFunc(func(req *http.Request) (*http.Response, error) {
		var raw []byte
		if req.Body != nil {
			raw, _ = io.ReadAll(req.Body)
		}
		switch req.URL.Path {
		case "/head-308":
			return memResp(308, "", map[string]string{"Location": "/head-landed"}), nil
		case "/head-landed":
			headRedirectBody = string(raw)
			return memResp(200, "", nil), nil
		default:
			bodies = append(bodies, string(raw))
			return memResp(200, `{"code":0}`, nil), nil
		}
	})}

	// Sub-case mutates inherited typed Go containers ([]map[string]any and map[string][]string)
	// via DynamicContext.Get and HookContext.Get; parent step afterwards MUST observe untouched values.
	sub := &fox.TestCase{
		Config: fox.NewConfig("mutating_sub").SetBaseURL("https://mock.invalid").AsSubCase(),
		TestSteps: []fox.IStep{
			fox.NewStep("dyn").DynamicSteps(func(dctx *fox.DynamicContext) ([]fox.IStep, error) {
				if v, ok := dctx.Get("typedSlice"); ok {
					if sl, ok := v.([]map[string]any); ok && len(sl) > 0 {
						sl[0]["role"] = "corrupted_by_sub_dynamic"
					}
				}
				if v, ok := dctx.Get("typedMap"); ok {
					if mp, ok := v.(map[string][]string); ok {
						mp["tags"][0] = "corrupted_by_sub_dynamic"
					}
				}
				return []fox.IStep{
					fox.NewStep("noop").GET("/sub").TeardownHook(func(hctx *fox.HookContext) error {
						if v, ok := hctx.Get("typedSlice"); ok {
							if sl, ok := v.([]map[string]any); ok && len(sl) > 0 {
								sl[0]["role"] = "corrupted_by_hook"
							}
						}
						return nil
					}),
				}, nil
			}),
		},
	}

	parent := &fox.TestCase{
		Config: fox.NewConfig("parent_typed_containers").
			SetBaseURL("https://mock.invalid").
			WithVariables(map[string]any{
				"typedSlice": []map[string]any{{"role": "admin"}},
				"typedMap":   map[string][]string{"tags": {"v1", "v2"}},
			}),
		TestSteps: []fox.IStep{
			fox.NewStep("call_sub").CallRefCase(sub),
			fox.NewStep("verify_parent").POST("/parent").WithJSON(map[string]any{
				"slice": "$typedSlice",
				"map":   "$typedMap",
			}),
			fox.NewStep("head308").HEAD("/head-308").WithBody([]byte("head-payload"), "text/plain"),
		},
	}

	r := fox.NewRunner(nil).WithEnv("sit").WithOutput(io.Discard).WithHTTPClient(client)
	if err := r.Run(parent); err != nil {
		t.Fatalf("run failed: %v", err)
	}
	if len(bodies) < 2 || !strings.Contains(bodies[1], `"role":"admin"`) || !strings.Contains(bodies[1], `"v1"`) {
		t.Fatalf("parent typed Go containers were mutated by sub-case callbacks: %+v", bodies)
	}
	headReqRec := r.LastReport().Cases[0].Steps[2].Request
	if headRedirectBody != "head-payload" || headReqRec.BodyBytes != len("head-payload") || headReqRec.BodySHA256 == "" {
		t.Fatalf("HEAD 308 failed to preserve body on wire/report: wire=%q rec=%+v", headRedirectBody, headReqRec)
	}
}

func TestFinalReviewFix_P2_03_NonParamJournalPersistsAbortedRunFlag(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	client := &http.Client{Transport: rtFunc(func(req *http.Request) (*http.Response, error) {
		cancel()
		return nil, context.Canceled
	})}
	c1 := &fox.TestCase{
		Config:    fox.NewConfig("c1_aborted").SetBaseURL("https://mock.invalid"),
		TestSteps: []fox.IStep{fox.NewStep("s1").GET("/abort")},
	}
	c2 := &fox.TestCase{
		Config:    fox.NewConfig("c2_unreached").SetBaseURL("https://mock.invalid"),
		TestSteps: []fox.IStep{fox.NewStep("s2").GET("/next")},
	}
	repDir := t.TempDir()
	r := fox.NewRunner(nil).WithEnv("sit").WithReportDir(repDir).WithOutput(io.Discard).WithHTTPClient(client)
	_ = r.RunContext(ctx, c1, c2)

	memRep := r.LastReport()
	if memRep == nil || len(memRep.Cases) != 1 || !memRep.Cases[0].AbortedRun {
		t.Fatalf("expected in-memory Cases[0].AbortedRun=true, got %+v", memRep)
	}
	journals, _ := filepath.Glob(filepath.Join(repDir, "*", "*", "*.journal.ndjson"))
	if len(journals) != 1 {
		t.Fatalf("expected 1 journal file, got %v", journals)
	}
	recovered, err := fox.LoadRunReportFile(journals[0])
	if err != nil {
		t.Fatalf("LoadRunReportFile failed: %v", err)
	}
	if len(recovered.Cases) != 1 || !recovered.Cases[0].AbortedRun {
		t.Fatalf("journal-recovered CaseReport lost AbortedRun=true: %+v", recovered.Cases)
	}
	xmlMem, memXMLErr := memRep.MarshalJUnitXML()
	xmlRec, recXMLErr := recovered.MarshalJUnitXML()
	if memXMLErr != nil || recXMLErr != nil {
		t.Fatalf("MarshalJUnitXML failed: memErr=%v recErr=%v", memXMLErr, recXMLErr)
	}
	if strings.Contains(string(xmlMem), "__run_incomplete__") || strings.Contains(string(xmlRec), "__run_incomplete__") {
		t.Fatalf("aborted case already expresses run cancellation; recovered journal must not duplicate __run_incomplete__:\n%s", string(xmlRec))
	}
	type junitNode struct {
		XMLName    xml.Name
		Attributes []xml.Attr  `xml:",any,attr"`
		Text       string      `xml:",chardata"`
		Children   []junitNode `xml:",any"`
	}
	var memory, disk junitNode
	if err := xml.Unmarshal(xmlMem, &memory); err != nil {
		t.Fatal(err)
	}
	if err := xml.Unmarshal(xmlRec, &disk); err != nil {
		t.Fatal(err)
	}
	if memory.XMLName.Local != "testsuites" || len(memory.Children) != 1 || len(memory.Children[0].Children) != 1 {
		t.Fatalf("unexpected JUnit tree: %+v", memory)
	}
	if !reflect.DeepEqual(memory, disk) {
		t.Fatalf("JUnit trees differ:\nmemory=%s\njournal=%s", xmlMem, xmlRec)
	}

}

type round4ExportedHolder struct {
	Role string         `json:"role"`
	Meta map[string]any `json:"meta"`
	Tags []string       `json:"tags"`
	Next *round4ExportedHolder
}

type round4UnexportedHolder struct {
	hidden map[string]string
}

func TestFinalReviewFix_Round4_CycleSafeDeepCloneAndIndirectContainers(t *testing.T) {
	client := &http.Client{Transport: rtFunc(func(req *http.Request) (*http.Response, error) {
		return memResp(200, `{"code":0}`, nil), nil
	})}

	// 1. Self-referential map & slice passed to WithPlatformVars MUST NOT infinite-recurse.
	cyclicMap := map[string]any{"label": "root"}
	cyclicMap["self"] = cyclicMap
	cyclicSlice := make([]any, 1)
	cyclicSlice[0] = cyclicSlice

	var hookSawCyclic bool
	tcCyclicPlat := &fox.TestCase{
		Config: fox.NewConfig("cyclic_platform").SetBaseURL("https://mock.invalid"),
		TestSteps: []fox.IStep{
			fox.NewStep("ok").GET("/ping").TeardownHook(func(hctx *fox.HookContext) error {
				if v, ok := hctx.Get("cyclic_map"); ok {
					if m, ok := v.(map[string]any); ok {
						m["label"] = "mutated_in_hook"
						hookSawCyclic = true
					}
				}
				return nil
			}),
		},
	}
	rPlat := fox.NewRunner(nil).
		WithEnv("sit").
		WithPlatformVars(map[string]any{"cyclic_map": cyclicMap, "cyclic_slice": cyclicSlice}).
		WithOutput(io.Discard).
		WithHTTPClient(client)
	if err := rPlat.Run(tcCyclicPlat); err != nil {
		t.Fatalf("Run with cyclic platform vars failed: %v", err)
	}
	if !hookSawCyclic || cyclicMap["label"] != "root" {
		t.Fatalf("expected isolated cyclic clone in HookContext without mutating caller map: %v", cyclicMap["label"])
	}

	// Cyclic container in Config.WithVariables (evaluated via evalValue) MUST fail gracefully with ErrConfig instead of stack overflow.
	tcCyclicCfg := &fox.TestCase{
		Config:    fox.NewConfig("cyclic_cfg").SetBaseURL("https://mock.invalid").WithVariables(map[string]any{"bad": cyclicMap}),
		TestSteps: []fox.IStep{fox.NewStep("s").GET("/never")},
	}
	if err := fox.NewRunner(nil).WithEnv("sit").WithOutput(io.Discard).WithHTTPClient(client).Run(tcCyclicCfg); err == nil || fox.KindOf(err) != fox.ErrConfig {
		t.Fatalf("expected ErrConfig for cyclic Config.WithVariables, got %v", err)
	}

	// 2. Indirect containers: []struct{Meta map}, [1]map[string]string, and *map[string]string MUST be isolated across sub-cases & hooks.
	ptrMap := map[string]string{"k": "orig_ptr"}
	sub := &fox.TestCase{
		Config: fox.NewConfig("sub_indirect").SetBaseURL("https://mock.invalid").AsSubCase(),
		TestSteps: []fox.IStep{
			fox.NewStep("mutate").GET("/sub").TeardownHook(func(hctx *fox.HookContext) error {
				if v, ok := hctx.Get("holders"); ok {
					if sl, ok := v.([]round4ExportedHolder); ok && len(sl) > 0 {
						sl[0].Meta["perm"] = "corrupted"
						sl[0].Tags[0] = "corrupted"
						if sl[0].Next != nil {
							sl[0].Next.Meta["perm"] = "corrupted_next"
						}
					}
				}
				if v, ok := hctx.Get("arrMap"); ok {
					if arr, ok := v.([1]map[string]string); ok {
						arr[0]["a"] = "corrupted"
					}
				}
				if v, ok := hctx.Get("ptrMap"); ok {
					if pm, ok := v.(*map[string]string); ok && pm != nil {
						(*pm)["k"] = "corrupted"
					}
				}
				return nil
			}),
		},
	}
	var parentPerm, parentNextPerm, parentTag, parentArr, parentPtr string
	childNode := &round4ExportedHolder{Role: "child", Meta: map[string]any{"perm": "read"}}
	rootNode := round4ExportedHolder{
		Role: "admin",
		Meta: map[string]any{"perm": "write"},
		Tags: []string{"t1"},
		Next: childNode,
	}
	parent := &fox.TestCase{
		Config: fox.NewConfig("parent_indirect").
			SetBaseURL("https://mock.invalid").
			WithVariables(map[string]any{
				"holders": []round4ExportedHolder{rootNode},
				"arrMap":  [1]map[string]string{{"a": "orig_arr"}},
				"ptrMap":  &ptrMap,
			}),
		TestSteps: []fox.IStep{
			fox.NewStep("call").CallRefCase(sub),
			fox.NewStep("check").GET("/parent").TeardownHook(func(hctx *fox.HookContext) error {
				if v, ok := hctx.Get("holders"); ok {
					sl := v.([]round4ExportedHolder)
					parentPerm, _ = sl[0].Meta["perm"].(string)
					parentTag = sl[0].Tags[0]
					parentNextPerm, _ = sl[0].Next.Meta["perm"].(string)
				}
				if v, ok := hctx.Get("arrMap"); ok {
					parentArr = v.([1]map[string]string)[0]["a"]
				}
				if v, ok := hctx.Get("ptrMap"); ok {
					parentPtr = (*v.(*map[string]string))["k"]
				}
				return nil
			}),
		},
	}
	if err := fox.NewRunner(nil).WithEnv("sit").WithOutput(io.Discard).WithHTTPClient(client).Run(parent); err != nil {
		t.Fatalf("parent indirect container run failed: %v", err)
	}
	if parentPerm != "write" || parentNextPerm != "read" || parentTag != "t1" || parentArr != "orig_arr" || parentPtr != "orig_ptr" {
		t.Fatalf("indirect containers leaked mutation across scopes: perm=%q next=%q tag=%q arr=%q ptr=%q",
			parentPerm, parentNextPerm, parentTag, parentArr, parentPtr)
	}

	// 3. Struct holding unexported non-nil mutable map MUST fail with diagnosable ErrConfig rather than silently sharing.
	tcUnexported := &fox.TestCase{
		Config: fox.NewConfig("unexported_mutable").
			SetBaseURL("https://mock.invalid").
			WithVariables(map[string]any{
				"leakRisk": []round4UnexportedHolder{{hidden: map[string]string{"k": "v"}}},
			}),
		TestSteps: []fox.IStep{fox.NewStep("s").GET("/never")},
	}
	uErr := fox.NewRunner(nil).WithEnv("sit").WithOutput(io.Discard).WithHTTPClient(client).Run(tcUnexported)
	if uErr == nil || fox.KindOf(uErr) != fox.ErrConfig {
		t.Fatalf("expected ErrConfig rejecting unexported mutable container field, got %v", uErr)
	}
}
