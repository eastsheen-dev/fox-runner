package fox

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/eastsheen-dev/fox-runner/fox/internal/contracttest"
	"github.com/tidwall/gjson"
)

func reviewRunner(t *testing.T, dir string, send fnRT) *Runner {
	t.Helper()
	t.Setenv("FOX_AI_JUDGE", "")
	if send == nil {
		send = func(req *http.Request) (*http.Response, error) {
			t.Errorf("unexpected submission to %s", req.URL.Host)
			return nil, fmt.Errorf("unexpected HTTP request")
		}
	}
	return NewRunner(nil).WithEnv("sit").WithWorkDir(dir).WithReportDir("").
		WithRedact(RedactOff, false).WithOutput(io.Discard).
		WithHTTPClient(&http.Client{Transport: send})
}

func reviewResponse(req *http.Request, status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Request: req, Proto: "HTTP/1.1",
		Header: http.Header{"Content-Type": {"application/json"}},
		Body:   io.NopCloser(strings.NewReader(body))}
}

func reviewFile(t *testing.T, dir, name, data string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	return p
}

func reviewCase(cfg *Config, steps ...IStep) *TestCase {
	return &TestCase{Config: cfg, TestSteps: steps}
}

func reviewAIConfig(key string) *Config {
	return NewConfig("review").SetBaseURL("https://business.test").WithAIEnabled(true).
		WithAIProvider("p", AIProviderConfig{BaseURL: "https://judge.test", Model: "unit", APIKey: key, Headers: map[string]string{"X-Access": key}})
}

func reviewSafe(t *testing.T, report *RunReport) []byte {
	t.Helper()
	raw, err := report.MarshalSafeReportV1(SafeReportOptions{EnvironmentID: "sit"})
	if err != nil {
		t.Fatal(err)
	}
	schemas, err := contracttest.LoadSchemaDir("testdata/contracts")
	if err != nil {
		t.Fatal(err)
	}
	if err := schemas.ValidateBytes("safe-report.v1.schema.json", raw); err != nil {
		t.Fatal(err)
	}
	return raw
}

// P0-01, P0-02, P1-24. The default transport is inspected without dialing.
func TestV020AIOriginAndTransport(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("DEEPSEEK_API_KEY", "ambient-key")
	t.Setenv("FOX_LLM_API_KEY", "ambient-fallback")
	t.Setenv("FOX_USE_PROXY", "0")
	r := reviewRunner(t, dir, nil)
	for _, target := range []string{"https://other.test/x", "https://user@judge.test/x", "http://judge.test/x", "https://judge.test:444/x"} {
		step := NewStep("judge").WithVariables(map[string]any{"dest": target}).UseAI("p").POST("$dest")
		if err := r.Run(reviewCase(reviewAIConfig("parent-key"), step)); KindOf(err) != ErrConfig {
			t.Errorf("target %q should fail before sending, got %v", target, err)
		}
	}
	child := reviewCase(NewConfig("child").AsSubCase().Isolated().WithAIProvider("p", AIProviderConfig{BaseURL: "https://other.test"}), NewStep("judge").UseAI("p").POST(""))
	if err := r.Run(reviewCase(reviewAIConfig("parent-key"), NewStep("call").CallRefCase(child))); KindOf(err) != ErrConfig || !strings.Contains(err.Error(), "api_key") {
		t.Fatalf("inherited credentials: %v", err)
	}
	p := mergeAIProviderConfig(reviewAIConfig("parent-key").AIProviders.Providers["p"], AIProviderConfig{BaseURL: "https://other.test", APIKey: "replacement"})
	if p.APIKey != "replacement" || len(p.Headers) != 0 {
		t.Fatal("cross-origin config inherited headers")
	}
	for _, host := range []string{"https://judge.test", "https://api.deepseek.com:444", "http://api.deepseek.com"} {
		cfg := NewConfig("custom").WithAIEnabled(true).WithAIProvider("deepseek", AIProviderConfig{BaseURL: host})
		if err := r.Run(reviewCase(cfg, NewStep("judge").UseAI("default").POST(""))); KindOf(err) != ErrConfig {
			t.Fatalf("implicit key for %q: %v", host, err)
		}
	}
	client, closeClient, err := NewRunner(nil).buildStepHTTPClient(nil, time.Second, false, "http://biz-proxy.test", true, nil, true, false, true, NewRedactor(RedactOff, false), "https", "judge.test", false, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer closeClient()
	tr := client.Transport.(*http.Transport)
	if tr.TLSClientConfig.InsecureSkipVerify || tr.Proxy != nil {
		t.Fatal("AI transport inherited business TLS/proxy")
	}
}

func TestV020Redirects(t *testing.T) {
	for _, status := range []int{302, 307, 308} {
		for _, follow := range []bool{false, true} {
			t.Run(fmt.Sprintf("ai-%d-follow-%t", status, follow), func(t *testing.T) {
				calls := 0
				r := reviewRunner(t, t.TempDir(), func(req *http.Request) (*http.Response, error) {
					calls++
					if req.URL.Host != "judge.test" || req.Header.Get("Cookie") != "" {
						t.Error("unexpected host or session cookie")
					}
					resp := reviewResponse(req, status, "{}")
					resp.Header.Set("Location", "https://elsewhere.test/receive")
					return resp, nil
				})
				r.httpClient.CheckRedirect = func(*http.Request, []*http.Request) error { t.Error("untrusted redirect reached callback"); return nil }
				step := NewStep("judge").UseAI("p").POST("").WithJSON(map[string]any{"input": "protected"}).PreserveRedirectHeaders(true)
				if follow {
					step.FollowRedirects(true)
				}
				err := r.Run(reviewCase(reviewAIConfig("key-123").WithFollowRedirects(true), step))
				if err == nil || calls != 1 {
					t.Fatalf("calls=%d err=%v", calls, err)
				}
			})
		}
	}
	for _, follow := range []bool{false, true} {
		t.Run(fmt.Sprintf("ai-same-origin-follow-%t", follow), func(t *testing.T) {
			calls := 0
			r := reviewRunner(t, t.TempDir(), func(req *http.Request) (*http.Response, error) {
				calls++
				if req.Header.Get("Authorization") != "Bearer key-123" {
					t.Error("missing same-origin credentials")
				}
				if calls == 1 {
					resp := reviewResponse(req, 307, "{}")
					resp.Header.Set("Location", "/same")
					return resp, nil
				}
				return reviewResponse(req, 200, "{}"), nil
			})
			step := NewStep("judge").UseAI("p").POST("")
			want := 1
			if follow {
				step.FollowRedirects(true)
				want = 2
			}
			if err := r.Run(reviewCase(reviewAIConfig("key-123").WithFollowRedirects(true), step)); err != nil || calls != want {
				t.Fatalf("calls=%d err=%v", calls, err)
			}
		})
	}
	for _, preserve := range []bool{false, true} {
		t.Run(fmt.Sprintf("business-preserve-%t", preserve), func(t *testing.T) {
			calls := 0
			red := NewRedactor(RedactOff, false, "X-Custom")
			red.TrackCredential("abc-123")
			r := reviewRunner(t, t.TempDir(), func(req *http.Request) (*http.Response, error) {
				calls++
				if calls == 1 {
					resp := reviewResponse(req, 302, "{}")
					resp.Header.Set("Location", "https://other.test/done")
					return resp, nil
				}
				if req.Referer() != "" {
					t.Errorf("redirect headers: %v", req.Header)
				}
				for _, k := range []string{"Api-Key", "Ocp-Apim-Subscription-Key", "X-Custom", "X-Access", "X-Plain"} {
					if (req.Header.Get(k) != "") != preserve {
						t.Errorf("wrong redirect policy for %s", k)
					}
				}
				return reviewResponse(req, 200, "{}"), nil
			}).WithRedactor(red)
			step := NewStep("go").GET("/start?q=private").PreserveRedirectHeaders(preserve).WithHeaders(map[string]string{
				"Api-Key": "one", "Ocp-Apim-Subscription-Key": "two", "X-Custom": "three", "X-Access": "prefix abc-123", "X-Plain": "ok"})
			if err := r.Run(reviewCase(NewConfig("biz").SetBaseURL("https://biz.test"), step)); err != nil || calls != 2 {
				t.Fatalf("calls=%d err=%v", calls, err)
			}
		})
	}
}

// P0-03, P0-04. The child exports a nested object and the next step fails
// with an echoed credential. Both must be safe in the parent and every renderer.
func TestV020CredentialMatrix(t *testing.T) {
	for _, key := range []string{"sk-X7qZ", "123456789012345678"} {
		for _, mode := range []RedactMode{RedactOff, RedactMask, RedactStrict} {
			t.Run(fmt.Sprintf("%s-%d", mode, len(key)), func(t *testing.T) {
				var logs bytes.Buffer
				calls := 0
				r := reviewRunner(t, t.TempDir(), func(req *http.Request) (*http.Response, error) {
					calls++
					if req.Header.Get("Authorization") != "Bearer "+key || req.Header.Get("X-Access") != key {
						t.Fatal("wire credential was changed")
					}
					if calls == 3 {
						return reviewResponse(req, 403, fmt.Sprintf(`{"error":{"message":"denied %s"}}`, key)), nil
					}
					resp := reviewResponse(req, 200, fmt.Sprintf(`{"score":80,"reason":"echo %[1]s","key_points_hit":["%[1]s"],"data":{"items":[{"info":"%[1]s"}]}}`, key))
					resp.Header.Set("X-Info", "echo "+key)
					return resp, nil
				}).WithRedact(mode, false).WithOutput(&logs)
				child := reviewCase(reviewAIConfig(key).AsSubCase().ExportVars("details", "explanation"),
					NewStep("judge").UseAI("p").POST("").WithParams(map[string]any{"q": key}).
						Loop(LoopPolicy{MaxAttempts: 2, Interval: -1, BreakWhen: func(*HTTPResponse) (bool, string, error) { return calls == 2, "echo " + key, nil }}).
						Extract().WithJSONPath("$.data", "details").WithAIReason("explanation"))
				parent := reviewCase(NewConfig("parent").ExportVars("details", "explanation"), NewStep("call").CallRefCase(child),
					NewStep("error").CallRefCase(reviewCase(reviewAIConfig(key).AsSubCase(), NewStep("denied").UseAI("p").POST("").WithAIJSON(AIJudge{Question: "q", Actual: "a"}).Extract().WithAIScore("score").Validate().AssertAIScore(50))))
				err := r.Run(parent)
				if err == nil || !strings.Contains(err.Error(), "403") || calls != 3 {
					t.Fatalf("calls=%d err=%v", calls, err)
				}
				for inner := err; inner != nil; inner = errors.Unwrap(inner) {
					if strings.Contains(inner.Error(), key) {
						t.Errorf("credential in %T error chain", inner)
					}
				}
				rep := r.LastReport()
				st := rep.Cases[0].Steps[0].SubCase.Steps[0]
				if st.AIScorecard == nil || st.AIScorecard.TotalScore != 80 || len(st.LoopExchanges) != 1 || len(rep.Cases[0].Exports) != 2 {
					t.Fatal("missing evidence")
				}
				auth := st.Request.Headers["Authorization"]
				if mode == RedactOff {
					if key == "sk-X7qZ" && auth != "Bearer sk-****" {
						t.Errorf("auth=%q", auth)
					}
				} else {
					digest := sha256.Sum256([]byte(key))
					if !strings.Contains(auth, fmt.Sprintf("len=%d ", len(key))) || !strings.Contains(auth, fmt.Sprintf("%x", digest[:4])) {
						t.Errorf("auth tag %q", auth)
					}
				}
				artifacts := map[string][]byte{"error": []byte(err.Error()), "log": logs.Bytes(), "safe": reviewSafe(t, rep)}
				for label, render := range map[string]func() ([]byte, error){"json": rep.MarshalJSONBytes, "html": rep.MarshalHTML, "junit": rep.MarshalJUnitXML} {
					raw, e := render()
					if e != nil {
						t.Fatal(e)
					}
					artifacts[label] = raw
				}
				for label, raw := range artifacts {
					if bytes.Contains(raw, []byte(key)) {
						t.Errorf("credential in %s", label)
					}
				}
			})
		}
	}
}

// P1-01. Changing the presence of files outside the boundary must never
// change the result of relative discovery or the direct-path rejection.
func TestV020BoundedDiscovery(t *testing.T) {
	root := t.TempDir()
	ws := filepath.Join(root, "workspace")
	reviewFile(t, root, "testdata/marker", "")
	spec := `config: {name: bounded, ai_providers: {enabled: false}}
teststeps:
  - name: judge
    use_ai: deepseek
    request: {method: POST, ai_json: {question: q, actual: a, criteria: sample.md}}
`
	src := reviewFile(t, ws, "judge.yml", spec)
	outside := filepath.Join(root, "child.yaml")
	var previous string
	for _, exists := range []bool{false, true} {
		if exists {
			reviewFile(t, root, "child.yaml", spec)
			reviewFile(t, root, "sample.md", "outside")
			reviewFile(t, root, "config/sit/config.json", "{}")
		}
		tc, err := LoadTestCaseFileWithBoundary(src, ws)
		if err != nil {
			t.Fatal(err)
		}
		cfg := tc.GetConfig()
		if len(cfg.ConfigFiles) > 0 || len(cfg.declarativeSupportFiles) != 1 || cfg.declarativeSupportFiles[0] != filepath.Join(ws, "sample.md") {
			t.Fatalf("external ancestor affected lookup: %+v", cfg)
		}
		if _, err := LoadCaseEntriesFromPathWithBoundary(outside, ws); KindOf(err) != ErrConfig {
			t.Errorf("external entry: %v", err)
		}
		if _, err := LoadTestCaseFileWithBoundary(outside, ws); KindOf(err) != ErrConfig {
			t.Errorf("external case: %v", err)
		}
		_, err = LoadTestCaseBytesWithBoundary([]byte("config: {name: b}\nteststeps:\n  - testcase: child.yaml\n"), "yaml", src, ws)
		if err == nil || strings.Contains(err.Error(), outside) || (previous != "" && previous != err.Error()) {
			t.Fatalf("external subcase discovery changed: %v", err)
		}
		previous = err.Error()
		if _, err := LoadTestCaseBytesWithBoundary([]byte(strings.Replace(spec, "sample.md", "../sample.md", 1)), "yaml", src, ws); KindOf(err) != ErrConfig {
			t.Errorf("external criteria: %v", err)
		}
	}
	if err := os.Symlink(filepath.Join(root, "missing.md"), filepath.Join(ws, "dangling.md")); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadTestCaseBytesWithBoundary([]byte(strings.Replace(spec, "sample.md", "dangling.md", 1)), "yaml", src, ws); KindOf(err) != ErrConfig {
		t.Fatalf("dangling external symlink: %v", err)
	}
	if err := os.Symlink(root, filepath.Join(ws, "alias")); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadTestCaseFileWithBoundary(filepath.Join(ws, "alias", "child.yaml"), ws); KindOf(err) != ErrConfig {
		t.Fatalf("external symlink: %v", err)
	}
}

// P1-02 to P1-05. Static parameter rows preflight before the business POST.
// Dynamic WhenFunc runs only when the real step is reached.
func TestV020AIEnablementPreflightAndTimeout(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("DEEPSEEK_API_KEY", "")
	t.Setenv("FOX_LLM_API_KEY", "")
	r := reviewRunner(t, dir, nil)
	for _, raw := range []string{`{"p":{},"providers":{"P":{}}}`, `{"p":{},"p":{}}`, `{"providers":{"p":{}," P ":{}}}`} {
		var parsed AIProvidersConfig
		if err := json.Unmarshal([]byte(raw), &parsed); err == nil {
			t.Errorf("accepted duplicate provider: %s", raw)
		}
	}
	no := false
	var logs bytes.Buffer
	cfg := NewConfig("disabled").WithAIEnabled(true).WithAIProvider("deepseek", AIProviderConfig{Enabled: &no}).ExportVars("score", "decision")
	disabled := reviewCase(cfg,
		NewStep("default").UseAI("default").WithVariables(map[string]any{"answer": "$reply"}).
			WithParameters(CSVDataSet("does-not-exist.csv")).POST("").Extract().WithAIScore("score"),
		NewStep("local").UseAI("other").WithVariables(map[string]any{"ai_judge": false, "input": "$missing"}).POST("").Extract().WithAIDecision("decision"))
	if err := r.WithOutput(&logs).Run(disabled); err != nil {
		t.Fatal(err)
	}
	cr := r.LastReport().Cases[0]
	if len(cr.Steps) != 0 || cr.Exports["score"] != "" || cr.Exports["decision"] != "" || strings.Contains(logs.String(), "[SKIP]") {
		t.Fatalf("disabled step leaked: %+v %s", cr, logs.String())
	}
	local := NewStep("local override").UseAI("p").WithVariables(map[string]any{"ai_judge": "$toggle", "toggle": false, "unavailable": "$reply"}).POST("")
	if err := r.Run(reviewCase(reviewAIConfig("key-123").WithVariables(map[string]any{"aiJudge": true}), local)); err != nil || len(r.LastReport().Cases[0].Steps) != 0 {
		t.Fatalf("step toggle ignored: %v", err)
	}
	pre := reviewCase(NewConfig("preflight").SetBaseURL("https://biz.test").WithAIEnabled(true),
		NewStep("create").POST("/business"),
		NewStep("judge").UseAI("missing").WithVariables(map[string]any{"n": "shadow"}).WithParameters(RangeDataSet("n", 1, 2)).
			When(VarEquals("n", "1")).POST(""))
	if err := r.Run(pre); KindOf(err) != ErrConfig || !strings.Contains(err.Error(), "missing") {
		t.Fatalf("expected provider error: %v", err)
	}
	reviewFile(t, dir, "config.json", `{"timeout_ms":1500}`)
	calls, predicates := 0, 0
	r = reviewRunner(t, dir, func(req *http.Request) (*http.Response, error) {
		calls++
		deadline, ok := req.Context().Deadline()
		if d := time.Until(deadline); !ok || d <= 0 || d > 1500*time.Millisecond || d < time.Second {
			t.Errorf("unexpected timeout: %s", d)
		}
		return reviewResponse(req, 200, `{"score":100}`), nil
	})
	tc := reviewCase(reviewAIConfig("abc-123").WithAIEnabled(false).WithConfigFile("config.json"),
		NewStep("once").When(WhenFunc(func(*DynamicContext) (bool, error) { predicates++; return true, nil })).GET("/once"),
		NewStep("enabled").UseAI("p").WithVariables(map[string]any{"aiJudge": true}).POST(""))
	if err := r.Run(tc); err != nil || calls != 2 || predicates != 1 {
		t.Fatalf("calls=%d predicates=%d err=%v", calls, predicates, err)
	}
}

// P1-06 to P1-09 and P2-04.
func TestV020NativeScorecard(t *testing.T) {
	for _, raw := range []string{
		"```json\n{\"score\":96}\n```\n{\"veto_triggered\":[\"V\"]}",
		"```json\n{\"score\":96} true\n```",
		`{"metrics":{"M2":45,"m2":0}}`, `{"metrics":{"M2":45,"M2":0}}`, `{"metrics":{"M2":45,"other":1}}`,
		`{"score":90,"metrics":null}`, `{"score":90,"metrics":{}}`, `{"score":90,"metrics":[]}`, `{"metrics":{"M1":null}}`,
		`{"score":96} {"veto_triggered":["V"]}`, `{"score":96} true`,
	} {
		for range 10 {
			if _, err := parseAndScoreAIJudgeResponse(&HTTPResponse{StatusCode: 200, Body: []byte(raw)}); err == nil {
				t.Fatalf("accepted %s", raw)
			}
		}
	}
	for range 100 {
		ev, err := parseAndScoreAIJudgeResponse(&HTTPResponse{StatusCode: 200, Body: []byte(`{"metrics":{"M1":25,"m2":30,"M3":15,"M4":15},"contradiction":true}`)})
		if err != nil || ev.TotalScore != 85 || ev.decisionForThreshold(85, true) != AIDecisionPass {
			t.Fatalf("native score mismatch: %+v %v", ev, err)
		}
	}
	body := `{"padding":"` + strings.Repeat("x", 2048) + `","score":77,"reason":"accepted"}`
	r := reviewRunner(t, t.TempDir(), func(req *http.Request) (*http.Response, error) {
		return reviewResponse(req, 200, body), nil
	}).WithReportLimits(ReportLimits{BodyKB: 1})
	step := NewStep("judge").UseAI("p").POST("").WithAIJSON(AIJudge{Question: "q", Actual: "a"}).
		Extract().WithAIDecision("decision").WithVar("min", "75").WithVar("also", "$decision").
		Validate().AssertAIScore("$min")
	tc := reviewCase(reviewAIConfig("key-123").ExportVars("decision", "also"), step)
	if err := r.Run(tc); err != nil {
		t.Fatal(err)
	}
	rep := r.LastReport()
	c := rep.Cases[0]
	st := c.Steps[0]
	sc := st.AIScorecard
	if sc == nil || sc.PassThreshold != 75 || sc.TotalScore != 77 || sc.Decision != "pass" || c.Exports["decision"] != "pass" || c.Exports["also"] != "pass" || !st.Response.DisplayTruncated {
		t.Fatalf("decision drift: %+v %+v", sc, c.Exports)
	}
	if html, err := rep.MarshalHTML(); err != nil || !bytes.Contains(html, []byte("fox_scorecard")) || !bytes.Contains(html, []byte("accepted")) {
		t.Errorf("missing scorecard after truncation: %v", err)
	}
}

// P1-10. Exercise budget expiry in the transport, response reader and both
// synchronous predicates, as well as cancellation and individual timeouts.
type reviewSlowBody struct{ io.Reader }

func (b reviewSlowBody) Read(p []byte) (int, error) {
	time.Sleep(25 * time.Millisecond)
	return b.Reader.Read(p)
}

func TestV020LoopTimeoutClassification(t *testing.T) {
	for _, stage := range []string{"request", "total", "body", "break", "fail", "cancel"} {
		t.Run(stage, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			one, budget := time.Second, 10*time.Millisecond
			if stage == "request" {
				one, budget = 10*time.Millisecond, time.Second
			}
			if stage == "cancel" {
				budget = time.Second
			}
			r := reviewRunner(t, t.TempDir(), func(req *http.Request) (*http.Response, error) {
				if stage == "cancel" {
					cancel()
				}
				if stage == "request" || stage == "total" {
					<-req.Context().Done()
					return nil, req.Context().Err()
				}
				resp := reviewResponse(req, 200, "{}")
				if stage == "body" {
					resp.Body = io.NopCloser(reviewSlowBody{strings.NewReader("{}")})
				}
				return resp, nil
			})
			cond := func(phase string) LoopCondition {
				return func(*HTTPResponse) (bool, string, error) {
					if stage == phase {
						time.Sleep(25 * time.Millisecond)
					}
					return phase == "break" || stage == phase, "matched", nil
				}
			}
			step := NewStep("poll").GET("/state").WithTimeout(one).Loop(LoopPolicy{MaxAttempts: 1, TotalTimeout: budget, FailWhen: cond("fail"), BreakWhen: cond("break")})
			err := r.RunContext(ctx, reviewCase(NewConfig("loop").SetBaseURL("https://biz.test"), step))
			want := ErrTimeout
			if stage == "cancel" {
				want = ErrCancelled
			}
			if KindOf(err) != want || strings.Contains(err.Error(), "loop total timeout") != (stage != "request" && stage != "cancel") {
				t.Fatalf("wrong timeout: %v", err)
			}
		})
	}
}

// P1-11. Include a historical redirect in the second variant.
func TestV020LoopEvidence(t *testing.T) {
	for _, redirect := range []bool{false, true} {
		t.Run(fmt.Sprintf("redirect-%t", redirect), func(t *testing.T) {
			var wires []string
			r := reviewRunner(t, t.TempDir(), func(req *http.Request) (*http.Response, error) {
				wires = append(wires, req.Header.Get("Cookie"))
				resp := reviewResponse(req, 200, fmt.Sprintf(`{"done":%t}`, len(wires) >= 4))
				switch len(wires) {
				case 1:
					resp.Header.Set("Set-Cookie", "sid=login; Path=/")
				case 2:
					resp.Header.Set("Set-Cookie", "sid=; Max-Age=0; Path=/")
					if redirect {
						resp.StatusCode = 302
						resp.Header.Set("Location", "/landed")
					}
				}
				return resp, nil
			})
			tc := reviewCase(NewConfig("async").SetBaseURL("https://biz.test"), NewStep("submit").POST("/submit"),
				NewStep("poll").GET("/poll").Loop(LoopPolicy{MaxAttempts: 3, Interval: 2 * time.Millisecond, BreakWhen: JSONEquals("$.done", true)}))
			if err := r.Run(tc); err != nil {
				t.Fatal(err)
			}
			rep := r.LastReport()
			st := rep.Cases[0].Steps[1]
			if strings.Join(wires, ",") != ",sid=login,," || st.Request.Headers["Cookie"] != "" || st.LoopIterations != len(st.LoopExchanges)+1 {
				t.Fatalf("wires=%q step=%+v", wires, st)
			}
			if !redirect && (len(st.LoopExchanges) != 2 || st.LoopExchanges[0].Request.Headers["Cookie"] != "sid=login" || st.LoopExchanges[1].Request.Headers["Cookie"] != "") {
				t.Fatal("stale historical cookie")
			}
			if redirect && (len(st.LoopExchanges) != 1 || len(st.LoopExchanges[0].Redirects) != 1) {
				t.Fatal("missing historical redirect")
			}
			raw := reviewSafe(t, rep)
			iface := gjson.GetBytes(raw, "collections.0.interfaces.0")
			requests := iface.Get("requests").Array()
			if len(requests) != 4 || iface.Get("observedSubmissionCount").Int() != 4 {
				t.Fatalf("observed %d requests", len(requests))
			}
			want := []int64{rep.Cases[0].Steps[0].Request.SubmittedAtMs}
			for i, lx := range st.LoopExchanges {
				if lx.Iteration != i+1 || lx.Response == nil {
					t.Fatalf("bad iteration: %+v", lx)
				}
				for range lx.Redirects {
					want = append(want, lx.Request.SubmittedAtMs)
				}
				want = append(want, lx.Request.SubmittedAtMs)
			}
			want = append(want, st.Request.SubmittedAtMs)
			ids := map[string]bool{}
			for i, req := range requests {
				id := req.Get("reqid").String()
				if ids[id] || id == "" || want[i] <= 0 || req.Get("submittedAtMs").Int() != want[i] {
					t.Fatalf("submission %d: %s", i, req.Raw)
				}
				ids[id] = true
			}
		})
	}
}

func TestV020SkippedKPIAndSensitiveWhen(t *testing.T) {
	t.Setenv("SHORT_PIN", "613937")
	r := reviewRunner(t, t.TempDir(), nil).WithRedact(RedactStrict, false)
	tc := reviewCase(NewConfig("skipped").SetBaseURL("https://biz.test"), NewStep("skip").When(VarEquals("absent", "${ENV(SHORT_PIN)}")).GET("/skip"))
	if err := r.Run(tc); err != nil {
		t.Fatal(err)
	}
	rep := r.LastReport()
	st := rep.Cases[0].Steps[0]
	if st.State != "skipped" || st.Request != nil || strings.Contains(st.SkipReason, "613937") {
		t.Fatalf("bad skip: %+v", st)
	}
	kpi := buildHTMLReportView(rep, SafeReportOptions{}).KPI
	if kpi.TotalRequests != 0 || kpi.FailedRequests != 0 || kpi.AvgDurationMs != 0 {
		t.Fatalf("skipped KPI: %+v", kpi)
	}
	rep.Cases[0].Steps = append(rep.Cases[0].Steps, StepReport{Type: StepTypeRequest, State: "passed", DurationMs: 50, Request: &RequestRecord{}, Response: &ResponseRecord{DurationMs: 8}})
	kpi = buildHTMLReportView(rep, SafeReportOptions{}).KPI
	if kpi.TotalRequests != 1 || kpi.FailedRequests != 0 || kpi.AvgDurationMs != 8 {
		t.Fatalf("business KPI: %+v", kpi)
	}
}

// P1-13, P1-17, P1-23.
func TestV020DeclarativeValidation(t *testing.T) {
	const over = "9223372036855"
	load := func(config, request, step string) error {
		src := fmt.Sprintf("config: {name: test%s}\nteststeps:\n  - name: req\n    request: {method: POST, url: /x%s}\n    %s\n", config, request, step)
		_, err := LoadTestCaseBytes([]byte(src), "yaml", "")
		return err
	}
	for _, ms := range []string{"0", "-1", over} {
		if err := load(", timeout_ms: "+ms, "", ""); KindOf(err) != ErrConfig {
			t.Errorf("config %s: %v", ms, err)
		}
		if err := load("", ", timeout_ms: "+ms, ""); KindOf(err) != ErrConfig {
			t.Errorf("request %s: %v", ms, err)
		}
	}
	const lp = "loop: {max_attempts: 1, break_path: status_code, break_equals: 200, "
	for _, field := range []string{"interval_ms", "total_timeout_ms", "max_interval_ms", "initial_delay_ms"} {
		if err := load("", "", lp+field+": "+over+"}"); KindOf(err) != ErrConfig {
			t.Errorf("overflow %s: %v", field, err)
		}
	}
	for _, spec := range []string{
		lp + "initial_delay_ms: 5, initial_delay_var: wait}", lp + "break_in: []}", lp + "fail_equals: 500, fail_in: []}",
		`extract: {x: $.id, " x? ": $.name}`, `extract: {x: "var:$x"}`,
		`validate: [{ai_score: [75, 42]}]`, `validate: [{ai_score: [101, invalid]}]`,
		`validate: [{ai_score: -1}]`, `validate: [{ai_score: 80.1}]`, `validate: [{ai_score: "oops"}]`,
	} {
		if err := load("", "", spec); KindOf(err) != ErrConfig {
			t.Errorf("expected ErrConfig for %s, got %v", spec, err)
		}
	}
	for _, valid := range []string{lp + "interval_ms: 0}", `validate: [{ai_score: [0, null]}]`, `validate: [{ai_score: 100}]`, `validate: [{ai_score: "$min"}]`, `sink: {path: output.csv, line: hello}`} {
		if err := load(", timeout_ms: 9223372036854", ", timeout_ms: 1", valid); err != nil {
			t.Errorf("valid %q: %v", valid, err)
		}
	}
}

// P1-15. Defaults may still be exported while no success record is written.
func TestV020OmittedWrappers(t *testing.T) {
	dir := t.TempDir()
	r := reviewRunner(t, dir, nil)
	sk := NewLineFileSink("passed.txt").Format("unexpected").When(SinkOnPass)
	child := reviewCase(NewConfig("child").AsSubCase().WithAIEnabled(false).ExportVars("score"), NewStep("judge").UseAI("p").POST("").Extract().WithAIScore("score"))
	tc := reviewCase(NewConfig("quiet").ExportVars("score"),
		NewStep("rows").CallRefCase(child).WithParameters(RangeDataSet("i", 1, 2)).SinkTo(sk),
		NewStep("dynamic").DynamicSteps(func(*DynamicContext) ([]IStep, error) {
			return []IStep{NewStep("omit").When(VarEquals("missing", "x")).OmitWhenSkipped().GET("/no")}, nil
		}).SinkTo(sk))
	if err := r.Run(tc); err != nil {
		t.Fatal(err)
	}
	rep := r.LastReport()
	if len(rep.Cases[0].Steps) != 0 || rep.Cases[0].Exports["score"] != "" {
		t.Fatalf("nonempty wrapper or missing default: %+v", rep.Cases[0])
	}
	if _, err := os.Stat(filepath.Join(dir, "passed.txt")); !os.IsNotExist(err) {
		t.Errorf("unexpected sink: %v", err)
	}
	reviewSafe(t, rep)
}

func TestV020OptionalExtraction(t *testing.T) {
	for _, test := range []struct {
		name, body string
		step       IStep
	}{
		{"invalid-json", "not json", NewStep("json").GET("/").Extract().WithOptionalJSONPath("$.x", "out")},
		{"invalid-path", "{}", NewStep("path").GET("/").Extract().WithOptionalJSONPath("$.x[", "out")},
		{"missing-expression", "{}", NewStep("expr").GET("/").Extract().WithVar("out", "v-$missing").Optional()},
		{"missing-variable", "{}", NewStep("var").GET("/").Extract().WithVar("out", "$missing").Optional()},
		{"invalid-score", `{"metrics":{"M2":32,"m2":0}}`, NewStep("score").UseAI("p").POST("").Extract().WithAIScore("out").Optional()},
	} {
		t.Run(test.name, func(t *testing.T) {
			r := reviewRunner(t, t.TempDir(), func(req *http.Request) (*http.Response, error) { return reviewResponse(req, 200, test.body), nil })
			if err := r.Run(reviewCase(reviewAIConfig("key-123"), test.step)); KindOf(err) != ErrExtract {
				t.Fatalf("got %v", err)
			}
		})
	}
	r := reviewRunner(t, t.TempDir(), func(req *http.Request) (*http.Response, error) {
		return reviewResponse(req, 200, `{"x":false,"y":null}`), nil
	})
	tc := reviewCase(NewConfig("missing").SetBaseURL("https://biz.test").ExportVars("x", "y", "z"), NewStep("values").GET("/").Extract().
		WithOptionalJSONPath("$.x", "x", "default").WithOptionalJSONPath("$.y", "y", "default").WithOptionalJSONPath("$.z", "z", "default"))
	if err := r.Run(tc); err != nil {
		t.Fatal(err)
	}
	if out := r.LastReport().Cases[0].Exports; out["x"] != false || out["y"] != "default" || out["z"] != "default" {
		t.Fatal(out)
	}
}

// P0-06, P1-18, P1-19.
func TestV020DataSources(t *testing.T) {
	dir := t.TempDir()
	reviewFile(t, dir, "config.json", `{"ids":"b,c","limit":1}`)
	reviewFile(t, dir, "rows.csv", "id,desc\na,skip\nb,$note\nc,other\n")
	for _, level := range []string{"step", "case"} {
		t.Run(level, func(t *testing.T) {
			var logs bytes.Buffer
			calls := 0
			r := reviewRunner(t, dir, func(req *http.Request) (*http.Response, error) {
				calls++
				if req.URL.Path != "/b" || req.URL.Query().Get("q") != "$note" {
					t.Errorf("wrong row %s", req.URL)
				}
				return reviewResponse(req, 200, "{}"), nil
			}).WithOutput(&logs)
			cfg := NewConfig("csv").SetBaseURL("https://biz.test").WithConfigFile("config.json").
				WithVariables(map[string]any{"ids": "$.ids", "limit": "$.limit", "note": "do-not-expand"})
			rows := CSVDataSet("rows.csv").FilterIDs("$ids").Limit("$limit")
			step := NewStep("fixed").GET("/$id").WithParams(map[string]any{"q": "$desc"})
			if level == "case" {
				cfg.WithParameters(rows)
			} else {
				step.WithParameters(rows).SinkTo(NewLineFileSink("names.txt").Format("$_step_name"))
			}
			if err := r.Run(reviewCase(cfg, step)); err != nil || calls != 1 {
				t.Fatalf("%v calls=%d", err, calls)
			}
			rep := r.LastReport()
			if level == "step" {
				if name := rep.Cases[0].Steps[0].SubCase.Steps[0].Name; name != "$note" {
					t.Errorf("literal name=%q", name)
				}
				if names, err := os.ReadFile(filepath.Join(dir, "names.txt")); err != nil || string(names) != "$note\n" {
					t.Errorf("names=%q err=%v", names, err)
				}
			}
			html, err := rep.MarshalHTML()
			if err != nil || strings.Contains(logs.String(), "do-not-expand") || bytes.Contains(html, []byte("do-not-expand")) {
				t.Errorf("literal evaluated: %v", err)
			}
		})
	}
	r := reviewRunner(t, dir, nil)
	for _, empty := range []any{"", nil, "$empty"} {
		cfg := NewConfig("range").SetBaseURL("https://biz.test").WithVariables(map[string]any{"empty": ""})
		if err := r.Run(reviewCase(cfg, NewStep("no").WithParameters(RangeDataSet("i", empty, 2)).GET("/$i"))); KindOf(err) != ErrConfig {
			t.Errorf("empty range: %v", err)
		}
	}
	for _, ints := range []bool{false, true} {
		source := RangeDataSet("id", 1, 1)
		var want any = "1"
		if ints {
			source.AsInt()
			want = int64(1)
		}
		rows, _, err := source.resolveRows(newVarScope("", nil), "", "", "")
		if err != nil || len(rows) != 1 || rows[0].Vars["id"] != want {
			t.Errorf("rows=%v err=%v", rows, err)
		}
	}
}

// P1-20. Each branch reads the login baseline, mutates or deletes it locally,
// then reads the resulting cookie in a second request in that row.
func TestV020RowSessionAndCookies(t *testing.T) {
	var seen []string
	r := reviewRunner(t, t.TempDir(), func(req *http.Request) (*http.Response, error) {
		seen = append(seen, req.URL.Path+"="+req.Header.Get("Cookie"))
		resp := reviewResponse(req, 200, "{}")
		switch req.URL.Path {
		case "/login":
			resp.Header.Add("Set-Cookie", "sid=login; Path=/")
		case "/start/1":
			resp.Header.Add("Set-Cookie", "sid=first; Path=/")
			resp.Header.Add("Set-Cookie", "local=y; Path=/")
		case "/start/2":
			resp.Header.Add("Set-Cookie", "sid=; Path=/; Max-Age=0")
		}
		return resp, nil
	})
	rows := NewStep("row").WithParameters(RangeDataSet("row", 1, 2)).DynamicSteps(func(dc *DynamicContext) ([]IStep, error) {
		i := dc.GetString("row")
		first := NewStep("start").GET("/start/" + i)
		if i == "1" {
			first.Extract().WithVar("value", "new")
		}
		return []IStep{first, NewStep("check").GET("/check/" + i)}, nil
	})
	tc := reviewCase(NewConfig("cookies").SetBaseURL("https://biz.test").ExportVars("value"),
		NewStep("login").POST("/login").Extract().WithVar("value", "baseline"), rows, NewStep("last").GET("/last"))
	if err := r.Run(tc); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(seen, ","); got != "/login=,/start/1=sid=login,/check/1=sid=first; local=y,/start/2=sid=login,/check/2=,/last=sid=login" {
		t.Fatalf("row contamination: %s", got)
	}
	if value := r.LastReport().Cases[0].Exports["value"]; value != "new" {
		t.Fatalf("later baseline overwrote prior update: %v", value)
	}
}

func TestV020FailedOutputsAndSinkConflict(t *testing.T) {
	dir := t.TempDir()
	r := reviewRunner(t, dir, func(req *http.Request) (*http.Response, error) {
		if req.URL.Path == "/1" {
			return reviewResponse(req, 200, `{"score":"current"}`), nil
		}
		return reviewResponse(req, 200, "{}"), nil
	})
	always := func(path string) *LineFileSink {
		return NewLineFileSink(path).Format("$score|$_step_status").When(SinkAlways)
	}
	sub := reviewCase(NewConfig("child").AsSubCase().ExportVars("score"),
		NewStep("fail").GET("/$row").Extract().WithJSONPath("$.score", "score").Validate().AssertEqual("status_code", 201).SinkTo(always("inside.txt")))
	tc := reviewCase(NewConfig("parent").SetBaseURL("https://biz.test").WithVariables(map[string]any{"score": "old"}).ExportVars("score"),
		NewStep("row").CallRefCase(sub).WithParameters(RangeDataSet("row", 1, 2)).ContinueOnError().SinkTo(always("outer.txt")))
	if err := r.Run(tc); err == nil {
		t.Fatal("expected failed rows")
	}
	if got := r.LastReport().Cases[0].Exports["score"]; got != "old" {
		t.Fatalf("failed extracts committed: %v", got)
	}
	for _, file := range []string{"inside.txt", "outer.txt"} {
		body, err := os.ReadFile(filepath.Join(dir, file))
		if err != nil || string(body) != "current|failed\n|failed\n" {
			t.Errorf("%s %q %v", file, body, err)
		}
	}
	conflict := NewStep("write").GET("/").SinkTo(NewCSVFileSink("mixed").Fields("one"), NewJSONLFileSink("mixed").Fields("k", "v"))
	if err := r.Run(reviewCase(NewConfig("sink").SetBaseURL("https://biz.test"), conflict)); KindOf(err) != ErrConfig || !strings.Contains(err.Error(), "conflicting FileSink") {
		t.Errorf("expected path conflict: %v", err)
	}
}

func TestV020RetryRefreshesCookieSnapshot(t *testing.T) {
	var sent []string
	r := reviewRunner(t, t.TempDir(), func(req *http.Request) (*http.Response, error) {
		sent = append(sent, req.Header.Get("Cookie"))
		resp := reviewResponse(req, 200, "{}")
		switch len(sent) {
		case 1:
			resp.Header.Set("Set-Cookie", "sid=before; Path=/")
		case 2:
			resp.StatusCode = 302
			resp.Header.Set("Location", "/later")
			resp.Header.Set("Set-Cookie", "sid=gone; Max-Age=0; Path=/")
		case 3:
			return nil, errors.New("temporary failure")
		}
		return resp, nil
	})
	cfg := NewConfig("retry").SetBaseURL("https://biz.test").WithRetryPolicy(RetryPolicy{Max: 1, Backoff: time.Millisecond})
	if err := r.Run(reviewCase(cfg, NewStep("login").GET("/login"), NewStep("retry").GET("/start"))); err != nil {
		t.Fatal(err)
	}
	st := r.LastReport().Cases[0].Steps[1]
	if len(st.Attempts) != 2 || st.Request.Headers["Cookie"] != "" || strings.Join(sent, ",") != ",sid=before,," {
		t.Fatalf("retry snapshot: %v %+v", sent, st.Request)
	}
}

func TestV020FileSinkHandleLimit(t *testing.T) {
	manager := newSinkManager()
	for i := range 257 {
		name := fmt.Sprintf("row-%d", i)
		_, err := manager.getOrCreateHandle("write", name, NewLineFileSink(name).Format("$value"))
		if (i < 256 && err != nil) || (i == 256 && KindOf(err) != ErrConfig) {
			t.Fatalf("path %d: %v", i, err)
		}
	}
}

func TestEvalValueTypedSlicesAndWireBody(t *testing.T) {
	scope := newVarScope("sit", nil)
	scope.session["imgId"] = "IMG_REAL_01"
	scope.session["fileId"] = "FILE_REAL_02"
	scope.session["tag"] = "smoke"

	gotStrs, err := scope.evalValue([]string{"$imgId", "prefix-$fileId", "literal"})
	if err != nil {
		t.Fatalf("eval []string: %v", err)
	}
	wantStrs := []string{"IMG_REAL_01", "prefix-FILE_REAL_02", "literal"}
	if s, ok := gotStrs.([]string); !ok || len(s) != len(wantStrs) || s[0] != wantStrs[0] || s[1] != wantStrs[1] || s[2] != wantStrs[2] {
		t.Fatalf("unexpected []string result: %#v", gotStrs)
	}

	var nilStrs []string
	if got, err := scope.evalValue(nilStrs); err != nil {
		t.Fatalf("eval nil []string: %v", err)
	} else if s, ok := got.([]string); !ok || s != nil {
		t.Fatalf("expected nil []string, got %#v", got)
	}

	gotMapAny, err := scope.evalValue([]map[string]any{
		nil,
		{"id": "$imgId", "tags": []string{"$tag"}},
	})
	if err != nil {
		t.Fatalf("eval []map[string]any: %v", err)
	}
	ma, ok := gotMapAny.([]map[string]any)
	if !ok || len(ma) != 2 || ma[0] != nil || ma[1]["id"] != "IMG_REAL_01" {
		t.Fatalf("unexpected []map[string]any result: %#v", gotMapAny)
	}
	if ts, ok := ma[1]["tags"].([]string); !ok || len(ts) != 1 || ts[0] != "smoke" {
		t.Fatalf("unexpected nested []string result: %#v", ma[1]["tags"])
	}

	gotMapStr, err := scope.evalValue([]map[string]string{
		nil,
		{"file_id": "$fileId"},
	})
	if err != nil {
		t.Fatalf("eval []map[string]string: %v", err)
	}
	ms, ok := gotMapStr.([]map[string]string)
	if !ok || len(ms) != 2 || ms[0] != nil || ms[1]["file_id"] != "FILE_REAL_02" {
		t.Fatalf("unexpected []map[string]string result: %#v", gotMapStr)
	}

	var capturedBody string
	r := reviewRunner(t, t.TempDir(), func(req *http.Request) (*http.Response, error) {
		raw, _ := io.ReadAll(req.Body)
		capturedBody = string(raw)
		return reviewResponse(req, 200, `{"code":0,"data":{"ok":true}}`), nil
	})

	cfg := NewConfig("typed slice payload").
		SetBaseURL("https://biz.test").
		WithVariables(map[string]any{
			"imgId":  "IMG_WIRE_123",
			"fileId": "FILE_WIRE_456",
		})
	tc := reviewCase(cfg,
		NewStep("submit").
			POST("/submit").
			WithJSON(map[string]any{
				"image_id_list": []string{"$imgId"},
				"file_id_list":  []string{"$fileId"},
				"items":         []map[string]any{{"id": "$imgId"}},
				"meta":          []map[string]string{{"k": "$fileId"}},
			}).
			Validate().
			AssertEqual("status_code", 200, "ok"),
	)
	if err := r.Run(tc); err != nil {
		t.Fatalf("runner failed: %v", err)
	}
	for _, want := range []string{`"IMG_WIRE_123"`, `"FILE_WIRE_456"`} {
		if !strings.Contains(capturedBody, want) {
			t.Fatalf("wire body missing resolved value %s: %s", want, capturedBody)
		}
	}
	for _, forbidden := range []string{`"$imgId"`, `"$fileId"`} {
		if strings.Contains(capturedBody, forbidden) {
			t.Fatalf("wire body still contains unresolved placeholder %s: %s", forbidden, capturedBody)
		}
	}
}

func TestHTMLReportSubCaseTitles(t *testing.T) {
	rep := &RunReport{
		RunID:   "subcase-titles",
		Success: true,
		Cases: []CaseReport{
			{
				Name:  "主流程",
				State: "passed",
				Steps: []StepReport{
					{
						StepID: "s1",
						Name:   "login_by_tel-前置登录",
						Type:   StepTypeTestCase,
						State:  "passed",
						SubCase: &CaseReport{
							Name:  "手机号登录",
							State: "passed",
							Steps: []StepReport{
								{StepID: "inner1", Name: "login_by_tel-手机号登录", Type: StepTypeRequest, State: "passed"},
							},
						},
					},
					{
						StepID: "s2",
						Name:   "",
						Type:   StepTypeTestCase,
						State:  "passed",
						SubCase: &CaseReport{
							Name:  "空调用名子用例",
							State: "passed",
							Steps: []StepReport{
								{StepID: "inner2", Name: "内部单步名", Type: StepTypeRequest, State: "passed"},
							},
						},
					},
					{
						StepID: "s3",
						Name:   "批量子用例",
						Type:   StepTypeTestCase,
						State:  "passed",
						SubCase: &CaseReport{
							Name:  "多步子用例",
							State: "passed",
							Steps: []StepReport{
								{StepID: "m1", Name: "步骤A", Type: StepTypeRequest, State: "passed"},
								{StepID: "m2", Name: "步骤B", Type: StepTypeRequest, State: "passed"},
							},
						},
					},
				},
			},
		},
	}

	view := buildHTMLReportView(rep, SafeReportOptions{})
	if len(view.Steps) != 4 {
		t.Fatalf("expected 4 flattened HTML steps, got %d", len(view.Steps))
	}
	wantTitles := []string{
		"login_by_tel-前置登录",
		"内部单步名",
		"批量子用例 / 步骤A",
		"批量子用例 / 步骤B",
	}
	for i, want := range wantTitles {
		if view.Steps[i].Title != want {
			t.Errorf("step[%d].Title = %q, want %q", i, view.Steps[i].Title, want)
		}
	}
}
