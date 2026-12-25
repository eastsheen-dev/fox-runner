package fox_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/eastsheen-dev/fox-runner/fox"
	"github.com/eastsheen-dev/fox-runner/fox/internal/contracttest"
)

func TestBatch2_WP1_RedactionWordBoundaryAndSecretScrubbing(t *testing.T) {
	// 1. Word-boundary sensitive key matcher MUST NOT false-match business domain fields
	//    like "signal", "assign", "designName", or "author", while matching
	//    "X-Auth-Token", "vcode", "auth_token", "apiKey", "Set-Cookie", "sign".
	red := fox.NewRedactor(fox.RedactMask, true, "customPin")
	for _, safeKey := range []string{"signal", "assign", "designName", "author", "updated_at", "display_name"} {
		if red.IsSensitiveKey(safeKey) {
			t.Fatalf("Redactor false-matched non-sensitive domain key %q", safeKey)
		}
	}
	for _, sensKey := range []string{"X-Auth-Token", "vcode", "Authorization", "Set-Cookie", "Cookie", "auth_token", "apiKey", "sign", "customPin"} {
		if !red.IsSensitiveKey(sensKey) {
			t.Fatalf("Redactor missed sensitive key %q", sensKey)
		}
	}

	// 2. Short 6-digit vcode ("111111") MUST be masked at key match site ONLY and
	//    NEVER substring-scrubbed out of numeric timestamps/IDs like "1700111111999",
	//    while >=12-char tokens ARE scrubbed across free text / logs / errors,
	//    and PII masks standalone 11-digit CN mobile numbers without corrupting 13-digit timestamps.
	const secretTok = "mocktoken0123456789abcdef0123456"
	client := &http.Client{Transport: rtFunc(func(req *http.Request) (*http.Response, error) {
		return memResp(200, `{"code":0,"signal":"strong-111111","assign":"ok","designName":false,"author":"alice","ts":1700111111999,"data":{"token":"`+secretTok+`","phone":"13812345678"}}`, map[string]string{
			"Set-Cookie": "sid=superSecretSessionValue99; Path=/; HttpOnly",
		}), nil
	})}

	tc := &fox.TestCase{
		Config: fox.NewConfig("redact_case").
			SetBaseURL("https://mock.invalid").
			WithHeaders(map[string]string{"X-Auth-Token": secretTok}).
			SensitiveVars("customNote"),
		TestSteps: []fox.IStep{
			fox.NewStep("login").POST("/shop/app/login_by_tel").
				WithParams(map[string]any{"api_key": "myApiKeySecret12345"}).
				WithJSON(map[string]any{
					"tel":        "13812345678",
					"vcode":      "111111",
					"signal":     "shop-signal-ok",
					"customNote": "myCustomPin987654",
				}).
				Extract().WithJSONPath("$.data.token", "authToken").
				Validate().AssertEqual("status_code", 200),
		},
	}

	repDir := t.TempDir()
	var logBuf bytes.Buffer
	r := fox.NewRunner(nil).
		WithEnv("sit").
		WithRedact(fox.RedactMask, true).
		WithReportDir(repDir).
		WithOutput(&logBuf).
		WithHTTPClient(client)
	if err := r.Run(tc); err != nil {
		t.Fatalf("redacted run failed: %v", err)
	}

	rep := r.LastReport()
	for _, ext := range []string{".fox-report.json", ".safe-report.json", ".html", ".junit.xml", ".journal.ndjson"} {
		raw, err := os.ReadFile(rep.ArtifactPath(repDir, ext))
		if err != nil {
			t.Fatalf("read %s: %v", ext, err)
		}
		text := string(raw)
		for _, leaked := range []string{secretTok, "superSecretSessionValue99", "myApiKeySecret12345", "myCustomPin987654", "13812345678"} {
			if strings.Contains(text, leaked) {
				t.Fatalf("artifact %s leaked sensitive value %q:\n%s", ext, leaked, text)
			}
		}
	}
	if strings.Contains(logBuf.String(), secretTok) {
		t.Fatalf("realtime log leaked secret token: %s", logBuf.String())
	}
	foxRaw, _ := os.ReadFile(rep.ArtifactPath(repDir, ".fox-report.json"))
	foxText := string(foxRaw)
	// Domain fields and 13-digit timestamp containing "111111" must remain intact!
	if !strings.Contains(foxText, `shop-signal-ok`) || !strings.Contains(foxText, `strong-111111`) || !strings.Contains(foxText, `1700111111999`) || !strings.Contains(foxText, `138****5678`) {
		t.Fatalf("domain field or timestamp corrupted by redaction:\n%s", foxText)
	}
	htmlRaw, _ := os.ReadFile(rep.ArtifactPath(repDir, ".html"))
	if !strings.Contains(string(htmlRaw), "已脱敏 (mask)") || !strings.Contains(string(htmlRaw), "# WARNING: report is redacted") {
		t.Fatalf("expected redaction badge & cURL warning in HTML report")
	}

	// 3. Per-case config.json report.redact must NOT leak into subsequent cases in RunSuite.
	caseDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(caseDir, "config", "sit"), 0o755)
	_ = os.WriteFile(filepath.Join(caseDir, "config", "sit", "config.json"), []byte(`{"base_url":"https://mock.invalid","report":{"redact":"strict"}}`), 0o600)
	suite := fox.NewSuite()
	_ = suite.Register(fox.CaseEntry{
		ID:      "01_strict_cfg",
		WorkDir: caseDir,
		Factory: func() fox.ITestCase {
			return &fox.TestCase{
				Config: fox.NewConfig("01_strict_cfg").WithConfigFile("config/{env}/config.json"),
				TestSteps: []fox.IStep{
					fox.NewStep("s1").POST("/a").WithHeader("X-Auth-Token", secretTok),
				},
			}
		},
	})
	_ = suite.Register(fox.CaseEntry{
		ID: "02_default_off",
		Factory: func() fox.ITestCase {
			return &fox.TestCase{
				Config: fox.NewConfig("02_default_off").SetBaseURL("https://mock.invalid"),
				TestSteps: []fox.IStep{
					fox.NewStep("s2").POST("/b").WithHeader("X-Auth-Token", secretTok),
				},
			}
		},
	})
	rSuite := fox.NewRunner(nil).WithEnv("sit").WithOutput(io.Discard).WithHTTPClient(client)
	if err := rSuite.RunSuite(suite.List()); err != nil {
		t.Fatalf("RunSuite failed: %v", err)
	}
	sRep := rSuite.LastReport()
	if !strings.Contains(sRep.Cases[0].Steps[0].Request.Headers["X-Auth-Token"], "[REDACTED") {
		t.Fatalf("case 1 should be strict-redacted: %+v", sRep.Cases[0].Steps[0].Request.Headers)
	}
	if sRep.Cases[1].Steps[0].Request.Headers["X-Auth-Token"] != secretTok {
		t.Fatalf("case 2 should remain unredacted (off): %+v", sRep.Cases[1].Steps[0].Request.Headers)
	}
}

func TestBatch2_WP3_WP9_WP11_RedirectsLimitsCancellationCallbackAndBoundary(t *testing.T) {
	// 1. Redirect control (FollowRedirects(false) vs default follow with Redirects recorded) + binary & oversized response truncation + slim HTML.
	bigJSON := `{"pad":"` + strings.Repeat("A", 120*1024) + `"}`
	binPNG := []byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a, 0xff, 0xfe, 0x00}
	client := &http.Client{Transport: rtFunc(func(req *http.Request) (*http.Response, error) {
		switch req.URL.Path {
		case "/old":
			return memResp(302, "", map[string]string{"Location": "https://mock.invalid/new"}), nil
		case "/new":
			return memResp(200, `{"landed":true}`, nil), nil
		case "/big":
			return memResp(200, bigJSON, nil), nil
		case "/bin":
			r := memResp(200, "", map[string]string{"Content-Type": "image/png"})
			r.Body = io.NopCloser(bytes.NewReader(binPNG))
			return r, nil
		default:
			return memResp(200, `{}`, nil), nil
		}
	})}

	tc := &fox.TestCase{
		Config: fox.NewConfig("redir_limits").SetBaseURL("https://mock.invalid"),
		TestSteps: []fox.IStep{
			fox.NewStep("no-follow").GET("/old").FollowRedirects(false).
				Validate().
				AssertEqual("status_code", 302).
				AssertEqual("headers.Location", "https://mock.invalid/new"),
			fox.NewStep("follow").GET("/old").
				Validate().
				AssertEqual("status_code", 200).
				AssertEqual("$.landed", true),
			fox.NewStep("big").GET("/big").Validate().AssertEqual("status_code", 200),
			fox.NewStep("bin").GET("/bin").Validate().AssertEqual("status_code", 200),
		},
	}
	repDir := t.TempDir()
	r := fox.NewRunner(nil).
		WithEnv("sit").
		WithReportLimits(fox.ReportLimits{MaxResponseKB: 64, BodyKB: 16, HTMLBodyKB: 8}).
		WithReportDir(repDir).
		WithOutput(io.Discard).
		WithHTTPClient(client)
	if err := r.Run(tc); err != nil {
		t.Fatalf("redirect/limits run failed: %v", err)
	}
	rep := r.LastReport()
	steps := rep.Cases[0].Steps
	if len(steps[0].Redirects) != 0 || len(steps[1].Redirects) != 1 || steps[1].Redirects[0].StatusCode != 302 {
		t.Fatalf("unexpected Redirects recording: step0=%+v step1=%+v", steps[0].Redirects, steps[1].Redirects)
	}
	if !steps[2].Response.Truncated || !steps[2].Response.DisplayTruncated || steps[2].Response.SHA256 == "" {
		t.Fatalf("expected truncated response metadata on /big: %+v", steps[2].Response)
	}
	if steps[3].Response.Encoding != "binary_summary" || !strings.Contains(steps[3].Response.Body, "[binary body:") {
		t.Fatalf("expected binary response summary on /bin: %+v", steps[3].Response)
	}
	htmlBytes, err := os.ReadFile(rep.ArtifactPath(repDir, ".html"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(htmlBytes), `"fullJson":`) || strings.Contains(string(htmlBytes), `"responseBodyPreview":`) {
		t.Fatal("HTML report must not embed duplicate Go-side fullJson or responseBodyPreview")
	}

	// 2. Journal crash-recovery LoadRunReportFile (even when footer is missing).
	journalPath := rep.ArtifactPath(repDir, ".journal.ndjson")
	loadedFromJournal, err := fox.LoadRunReportFile(journalPath)
	if err != nil || !loadedFromJournal.IsComplete() || len(loadedFromJournal.Cases) != 1 {
		t.Fatalf("LoadRunReportFile(journal) failed: rep=%+v err=%v", loadedFromJournal, err)
	}
	// Simulate SIGKILL unclosed journal by stripping footer line.
	jRaw, _ := os.ReadFile(journalPath)
	jLines := strings.Split(strings.TrimSpace(string(jRaw)), "\n")
	unclosedPath := filepath.Join(repDir, "crashed.journal.ndjson")
	_ = os.WriteFile(unclosedPath, []byte(strings.Join(jLines[:len(jLines)-1], "\n")+"\n"), 0o600)
	crashedRep, err := fox.LoadRunReportFile(unclosedPath)
	if err != nil || crashedRep.IsComplete() || crashedRep.IncompleteReason != "journal_unclosed" {
		t.Fatalf("expected unclosed journal to mark Complete=false, got: %+v err=%v", crashedRep, err)
	}

	// 3. Context cancellation mid-run + callback retry (502 -> 200) with Idempotency-Key & token file.
	var cbAttempts atomic.Int32
	var seenIdemKey, seenAuth string
	tokFile := filepath.Join(t.TempDir(), "cb.token")
	_ = os.WriteFile(tokFile, []byte("secret-from-file\n"), 0o600)

	cancelCtx, cancelNow := context.WithCancel(context.Background())
	mixClient := &http.Client{Transport: rtFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host == "cb.internal.invalid" {
			n := cbAttempts.Add(1)
			seenIdemKey = req.Header.Get("Idempotency-Key")
			seenAuth = req.Header.Get("Authorization")
			if n == 1 {
				return memResp(502, "bad gateway", nil), nil
			}
			return memResp(200, `{"ok":true}`, nil), nil
		}
		cancelNow()
		return nil, context.Canceled
	})}

	cSuite := fox.NewSuite()
	_ = cSuite.Register(fox.CaseEntry{
		ID: "cancel_me",
		Factory: func() fox.ITestCase {
			return &fox.TestCase{
				Config:    fox.NewConfig("cancel_me").SetBaseURL("https://mock.invalid"),
				TestSteps: []fox.IStep{fox.NewStep("slow").GET("/slow")},
			}
		},
	})
	var warnBuf bytes.Buffer
	cRep, cErr := fox.NewRunner(nil).WithOutput(&warnBuf).WithHTTPClient(mixClient).RunPlatformContext(cancelCtx, fox.PlatformRunConfig{
		RunID:                "run-cancel-cb",
		Env:                  "sit",
		CallbackURL:          "http://cb.internal.invalid/hook",
		CallbackToken:        "ignored-cli-token",
		CallbackTokenFile:    tokFile,
		CallbackRetryBackoff: time.Millisecond,
	}, cSuite.List())
	if cErr == nil || fox.KindOf(cErr) != fox.ErrCancelled {
		t.Fatalf("expected ErrCancelled, got: %v", cErr)
	}
	if cRep == nil || cRep.IsComplete() || cbAttempts.Load() != 2 || seenIdemKey != "run-cancel-cb" || seenAuth != "Bearer secret-from-file" {
		t.Fatalf("callback retry/token-file/idempotency failed: attempts=%d idem=%q auth=%q complete=%v", cbAttempts.Load(), seenIdemKey, seenAuth, cRep.IsComplete())
	}
	if !strings.Contains(warnBuf.String(), "plaintext HTTP") {
		t.Fatalf("expected plaintext HTTP callback warning, got: %s", warnBuf.String())
	}

	// 4. Platform file boundary (with symlinked workspace root on macOS /var -> /private/var!).
	realWS := filepath.Join(t.TempDir(), "real-ws")
	outsideDir := t.TempDir()
	symWS := filepath.Join(t.TempDir(), "current-link")
	_ = os.MkdirAll(filepath.Join(realWS, "data"), 0o755)
	_ = os.WriteFile(filepath.Join(realWS, "data", "inside.json"), []byte(`{"ok":true}`), 0o600)
	outsideSecret := filepath.Join(outsideDir, "outside.json")
	_ = os.WriteFile(outsideSecret, []byte(`{"secret":true}`), 0o600)
	_ = os.Symlink(realWS, symWS)
	_ = os.Symlink(outsideSecret, filepath.Join(realWS, "data", "escape_link.json"))

	bSuite := fox.NewSuite()
	_ = bSuite.Register(fox.CaseEntry{
		ID: "inside_ok",
		Factory: func() fox.ITestCase {
			return &fox.TestCase{
				Config:    fox.NewConfig("inside_ok").SetBaseURL("https://mock.invalid"),
				TestSteps: []fox.IStep{fox.NewStep("in").POST("/ok").WithJSONFile("data/inside.json")},
			}
		},
	})
	// Inside symlinked workspace root MUST succeed (dual-end EvalSymlinks!).
	_, bErr := fox.NewRunner(nil).WithOutput(io.Discard).WithHTTPClient(client).RunPlatform(fox.PlatformRunConfig{
		Env:              "sit",
		TenantID:         "t1",
		ProjectID:        "p1",
		BusinessModuleID: "m1",
		WorkDir:          symWS,
	}, bSuite.List())
	if bErr != nil {
		t.Fatalf("expected file inside symlinked workspace root to pass boundary check: %v", bErr)
	}

	// Symlink escaping outside workspace root MUST be blocked in platform mode!
	escSuite := fox.NewSuite()
	_ = escSuite.Register(fox.CaseEntry{
		ID: "escape_blocked",
		Factory: func() fox.ITestCase {
			return &fox.TestCase{
				Config:    fox.NewConfig("escape_blocked").SetBaseURL("https://mock.invalid"),
				TestSteps: []fox.IStep{fox.NewStep("esc").POST("/ok").WithJSONFile("data/escape_link.json")},
			}
		},
	})
	_, escErr := fox.NewRunner(nil).WithOutput(io.Discard).WithHTTPClient(client).RunPlatform(fox.PlatformRunConfig{
		Env:              "sit",
		TenantID:         "t1",
		ProjectID:        "p1",
		BusinessModuleID: "m1",
		WorkDir:          symWS,
	}, escSuite.List())
	if escErr == nil || !strings.Contains(escErr.Error(), "outside workspace boundary") {
		t.Fatalf("expected symlink escape outside workspace boundary to be blocked, got: %v", escErr)
	}
}

func TestContractSnapshotDrift(t *testing.T) {
	verified, err := contracttest.VerifySHA256Sums("testdata/contracts")
	if err != nil {
		t.Fatalf("frozen contract snapshot SHA256SUMS verification failed: %v", err)
	}
	for _, required := range []string{"common.v1.schema.json", "request-hash-projection.v1.schema.json", "safe-report.v1.schema.json"} {
		if verified[required] == "" {
			t.Fatalf("missing required contract schema %q in SHA256SUMS", required)
		}
	}
}

func TestSafeReportConformsToHostSchema(t *testing.T) {
	schemas, err := contracttest.LoadSchemaDir("testdata/contracts")
	if err != nil {
		t.Fatalf("LoadSchemaDir failed: %v", err)
	}

	client := &http.Client{Transport: rtFunc(func(req *http.Request) (*http.Response, error) {
		switch req.URL.Path {
		case "/redir":
			return memResp(302, "", map[string]string{"Location": "https://mock.invalid/ok"}), nil
		case "/ok":
			return memResp(200, `{"code":0,"data":{"token":"tok_secret_value_123456","publicId":"pub-1"}}`, map[string]string{
				"X-Request-Id": "req-trace-001",
			}), nil
		case "/fail":
			return memResp(500, `{"code":500,"msg":"err"}`, nil), nil
		case "/neterr":
			return nil, errors.New("connection reset")
		default:
			return memResp(200, `{}`, nil), nil
		}
	})}

	sub := &fox.TestCase{
		Config: fox.NewConfig("sub_auth").WithID("Sub_Auth").AsSubCase().ExportVars("userToken"),
		TestSteps: []fox.IStep{
			fox.NewStep("login").GET("/redir").
				Extract().WithJSONPath("$.data.token", "userToken").
				Validate().AssertEqual("status_code", 200),
		},
	}

	// Class 1: local_development all-passed with sub-case, redirects, sensitive & public outputs.
	tcPass := &fox.TestCase{
		Config: fox.NewConfig("pass_flow").WithID("SHOP_pass_flow").SetBaseURL("https://mock.invalid").ExportVars("userToken", "pubId"),
		TestSteps: []fox.IStep{
			fox.NewStep("auth").CallRefCase(sub),
			fox.NewStep("biz").POST("/ok").WithJSON(map[string]any{"tok": "$userToken"}).
				Extract().WithJSONPath("$.data.publicId", "pubId").
				Validate().AssertEqual("$.code", 0),
		},
	}
	r1 := fox.NewRunner(nil).WithEnv("sit").WithOutput(io.Discard).WithHTTPClient(client)
	if err := r1.Run(tcPass); err != nil {
		t.Fatalf("Class 1 run failed: %v", err)
	}
	raw1, err := r1.LastReport().MarshalSafeReportV1(fox.SafeReportOptions{EnvironmentID: "sit"})
	if err != nil {
		t.Fatalf("Class 1 MarshalSafeReportV1: %v", err)
	}
	if err := schemas.ValidateBytes("safe-report.v1.schema.json", raw1); err != nil {
		t.Fatalf("Class 1 (local passed + subcase + redirect) failed host schema validation: %v\n%s", err, string(raw1))
	}

	// Class 2: local_development assertion failure + extraction failure + transport failure.
	tcFail := &fox.TestCase{
		Config: fox.NewConfig("fail_flow").WithID("SHOP_fail_flow").SetBaseURL("https://mock.invalid"),
		TestSteps: []fox.IStep{
			fox.NewStep("bad-resp").GET("/fail").
				Extract().WithJSONPath("$.missing.field", "missingVar").
				Validate().AssertEqual("status_code", 200),
		},
	}
	tcTrans := &fox.TestCase{
		Config:    fox.NewConfig("trans_fail").WithID("SHOP_trans_fail").SetBaseURL("https://mock.invalid"),
		TestSteps: []fox.IStep{fox.NewStep("net").GET("/neterr")},
	}
	r2 := fox.NewRunner(nil).WithEnv("sit").WithOutput(io.Discard).WithHTTPClient(client)
	_ = r2.Run(tcFail, tcTrans)
	raw2, err := r2.LastReport().MarshalSafeReportV1(fox.SafeReportOptions{EnvironmentID: "sit"})
	if err != nil {
		t.Fatalf("Class 2 MarshalSafeReportV1: %v", err)
	}
	if err := schemas.ValidateBytes("safe-report.v1.schema.json", raw2); err != nil {
		t.Fatalf("Class 2 (assertion + extraction + transport failure) failed host schema validation: %v\n%s", err, string(raw2))
	}

	// Class 3: skipped case + truncated response body.
	tcSkip := &fox.TestCase{
		Config:    fox.NewConfig("pro_only").WithID("SHOP_pro_only").WithEnvs("pro").SetBaseURL("https://mock.invalid"),
		TestSteps: []fox.IStep{fox.NewStep("s").GET("/ok")},
	}
	r3 := fox.NewRunner(nil).WithEnv("sit").WithReportLimits(fox.ReportLimits{MaxResponseKB: 1, BodyKB: 1}).WithOutput(io.Discard).WithHTTPClient(client)
	if err := r3.Run(tcSkip, tcPass); err != nil {
		t.Fatalf("Class 3 run failed: %v", err)
	}
	raw3, err := r3.LastReport().MarshalSafeReportV1(fox.SafeReportOptions{EnvironmentID: "sit"})
	if err != nil {
		t.Fatalf("Class 3 MarshalSafeReportV1: %v", err)
	}
	if err := schemas.ValidateBytes("safe-report.v1.schema.json", raw3); err != nil {
		t.Fatalf("Class 3 (skipped + passed) failed host schema validation: %v\n%s", err, string(raw3))
	}

	// Class 4: cancelled / incomplete report.
	ctxCancel, cancel := context.WithCancel(context.Background())
	cancel()
	r4 := fox.NewRunner(nil).WithEnv("sit").WithOutput(io.Discard).WithHTTPClient(client)
	_ = r4.RunContext(ctxCancel, tcPass)
	raw4, err := r4.LastReport().MarshalSafeReportV1(fox.SafeReportOptions{EnvironmentID: "sit"})
	if err != nil {
		t.Fatalf("Class 4 MarshalSafeReportV1: %v", err)
	}
	if err := schemas.ValidateBytes("safe-report.v1.schema.json", raw4); err != nil {
		t.Fatalf("Class 4 (cancelled/incomplete) failed host schema validation: %v\n%s", err, string(raw4))
	}

	// Class 5: platform_approved mode (both with explicit --request-hash and with omitted --request-hash, verifying sensitive declaredOutputs omission!).
	explicitHash := strings.Repeat("a", 64)
	for _, hashOpt := range []string{"", explicitHash} {
		raw5, err := r1.LastReport().MarshalSafeReportV1(fox.SafeReportOptions{
			CollectionID:     "coll-prod-1",
			EnvironmentID:    "sit",
			RowID:            "row-1",
			TenantID:         "tenant-01",
			ProjectID:        "proj-shop",
			BusinessModuleID: "mod-app",
			RequestHash:      hashOpt,
		})
		if err != nil {
			t.Fatalf("Class 5 MarshalSafeReportV1 (hash=%q): %v", hashOpt, err)
		}
		if err := schemas.ValidateBytes("safe-report.v1.schema.json", raw5); err != nil {
			t.Fatalf("Class 5 (platform_approved hash=%q) failed host schema validation: %v\n%s", hashOpt, err, string(raw5))
		}
		if strings.Contains(string(raw5), "tok_secret_value_123456") {
			t.Fatalf("platform_approved safe-report leaked sensitive declaredOutput value!\n%s", string(raw5))
		}
	}
}
