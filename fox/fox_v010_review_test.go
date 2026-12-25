package fox

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type v010RoundTripFunc func(*http.Request) (*http.Response, error)

func (f v010RoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestV010_P0_CrossOriginRedirectStripsCustomAuthHeaders verifies that custom
// authentication and sensitive headers (such as Token, X-Access-Token, X-Api-Key,
// and case-declared SensitiveVars) are stripped on cross-origin redirects (including
// scheme downgrades and multi-hop bounce redirects), while preserved on same-origin
// redirects or when WithPreserveRedirectHeaders(true) is explicitly enabled.
func TestV010_P0_CrossOriginRedirectStripsCustomAuthHeaders(t *testing.T) {
	var thirdPartyAuth atomic.Value
	var thirdPartyToken atomic.Value
	var thirdPartyXAccess atomic.Value
	var thirdPartyCustomSens atomic.Value
	var thirdPartyNormal atomic.Value
	var sameOriginToken atomic.Value

	originURL := "https://api.origin.example.invalid"
	thirdPartyURL := "https://cdn.thirdparty.example.invalid"

	transport := v010RoundTripFunc(func(r *http.Request) (*http.Response, error) {
		host := r.URL.Scheme + "://" + r.URL.Host
		switch {
		case host == originURL && r.URL.Path == "/cross":
			return &http.Response{
				StatusCode: http.StatusFound,
				Header:     http.Header{"Location": []string{thirdPartyURL + "/resource"}},
				Body:       http.NoBody,
				Request:    r,
			}, nil
		case host == originURL && r.URL.Path == "/downgrade":
			return &http.Response{
				StatusCode: http.StatusFound,
				Header:     http.Header{"Location": []string{"http://api.origin.example.invalid/insecure"}},
				Body:       http.NoBody,
				Request:    r,
			}, nil
		case host == "http://api.origin.example.invalid" && r.URL.Path == "/insecure":
			thirdPartyToken.Store(r.Header.Get("Token"))
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`{"landed":"downgraded"}`)),
				Request:    r,
			}, nil
		case host == originURL && r.URL.Path == "/same":
			return &http.Response{
				StatusCode: http.StatusFound,
				Header:     http.Header{"Location": []string{originURL + "/same-landed"}},
				Body:       http.NoBody,
				Request:    r,
			}, nil
		case host == originURL && r.URL.Path == "/same-landed":
			sameOriginToken.Store(r.Header.Get("Token"))
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`{"landed":"same-origin"}`)),
				Request:    r,
			}, nil
		case host == thirdPartyURL && r.URL.Path == "/resource":
			thirdPartyAuth.Store(r.Header.Get("Authorization"))
			thirdPartyToken.Store(r.Header.Get("Token"))
			thirdPartyXAccess.Store(r.Header.Get("X-Access-Token"))
			thirdPartyCustomSens.Store(r.Header.Get("X-Corp-Ticket"))
			thirdPartyNormal.Store(r.Header.Get("X-Trace-Id"))
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`{"landed":"third-party"}`)),
				Request:    r,
			}, nil
		default:
			return &http.Response{StatusCode: http.StatusNotFound, Body: http.NoBody, Request: r}, nil
		}
	})
	mockClient := &http.Client{Transport: transport}

	// 1. Default behavior (even when --redact is off): cross-origin strips custom auth headers.
	tcCross := &TestCase{
		Config: NewConfig("cross-origin redirect auth strip").
			SetBaseURL(originURL).
			SensitiveVars("X-Corp-Ticket").
			WithHeaders(map[string]string{
				"Authorization":  "Bearer secret-bearer-token-12345",
				"Token":          "custom-token-secret-12345",
				"X-Access-Token": "x-access-secret-12345",
				"X-Corp-Ticket":  "corp-ticket-secret-12345",
				"X-Trace-Id":     "trace-keep-me",
			}),
		TestSteps: []IStep{
			NewStep("redirect to third party").
				GET("/cross").
				Validate().
				AssertEqual("status_code", 200).
				AssertEqual("body.landed", "third-party"),
		},
	}

	if err := NewRunner(nil).AllowWithoutEnv().WithHTTPClient(mockClient).Run(tcCross); err != nil {
		t.Fatalf("cross-origin case run failed: %v", err)
	}
	if got, _ := thirdPartyAuth.Load().(string); got != "" {
		t.Errorf("Authorization leaked to cross-origin server: %q", got)
	}
	if got, _ := thirdPartyToken.Load().(string); got != "" {
		t.Errorf("Token header leaked to cross-origin server: %q", got)
	}
	if got, _ := thirdPartyXAccess.Load().(string); got != "" {
		t.Errorf("X-Access-Token header leaked to cross-origin server: %q", got)
	}
	if got, _ := thirdPartyCustomSens.Load().(string); got != "" {
		t.Errorf("custom sensitive header X-Corp-Ticket leaked to cross-origin server: %q", got)
	}
	if got, _ := thirdPartyNormal.Load().(string); got != "trace-keep-me" {
		t.Errorf("non-sensitive header X-Trace-Id should be preserved, got %q", got)
	}

	// 2. Same-origin redirect keeps custom auth headers.
	tcSame := &TestCase{
		Config: NewConfig("same-origin redirect keeps auth").
			SetBaseURL(originURL).
			WithHeaders(map[string]string{
				"Token": "same-origin-token-12345",
			}),
		TestSteps: []IStep{
			NewStep("redirect within same origin").
				GET("/same").
				Validate().
				AssertEqual("status_code", 200),
		},
	}
	if err := NewRunner(nil).AllowWithoutEnv().WithHTTPClient(mockClient).Run(tcSame); err != nil {
		t.Fatalf("same-origin case run failed: %v", err)
	}
	if got, _ := sameOriginToken.Load().(string); got != "same-origin-token-12345" {
		t.Errorf("same-origin redirect lost Token header: got %q", got)
	}

	// 3. HTTPS -> HTTP scheme downgrade on same hostname must strip custom auth headers.
	thirdPartyToken.Store("")
	tcDowngrade := &TestCase{
		Config: NewConfig("scheme downgrade strips auth").
			SetBaseURL(originURL).
			WithHeaders(map[string]string{
				"Token": "downgrade-secret-token-12345",
			}),
		TestSteps: []IStep{
			NewStep("redirect https to http").
				GET("/downgrade").
				Validate().
				AssertEqual("status_code", 200),
		},
	}
	if err := NewRunner(nil).AllowWithoutEnv().WithHTTPClient(mockClient).Run(tcDowngrade); err != nil {
		t.Fatalf("downgrade case run failed: %v", err)
	}
	if got, _ := thirdPartyToken.Load().(string); got != "" {
		t.Errorf("Token header leaked across HTTPS->HTTP downgrade: %q", got)
	}

	// 4. Explicit WithPreserveRedirectHeaders(true) escape hatch preserves both custom and Authorization headers.
	thirdPartyAuth.Store("")
	thirdPartyToken.Store("")
	tcPreserve := &TestCase{
		Config: NewConfig("explicit preserve redirect headers").
			SetBaseURL(originURL).
			WithPreserveRedirectHeaders(true).
			WithHeaders(map[string]string{
				"Authorization": "Bearer explicitly-preserved-bearer",
				"Token":         "explicitly-preserved-token",
			}),
		TestSteps: []IStep{
			NewStep("redirect with preserve opt-in").
				GET("/cross").
				Validate().
				AssertEqual("status_code", 200),
		},
	}
	if err := NewRunner(nil).AllowWithoutEnv().WithHTTPClient(mockClient).Run(tcPreserve); err != nil {
		t.Fatalf("preserve case run failed: %v", err)
	}
	if got, _ := thirdPartyToken.Load().(string); got != "explicitly-preserved-token" {
		t.Errorf("WithPreserveRedirectHeaders(true) did not preserve Token header: got %q", got)
	}
	if got, _ := thirdPartyAuth.Load().(string); got != "Bearer explicitly-preserved-bearer" {
		t.Errorf("WithPreserveRedirectHeaders(true) did not preserve Authorization header: got %q", got)
	}
}

// TestV010_P0_RedactionUnderscoreTokensAndJWT verifies that tokens containing
// underscores (e.g. sk_live_..., ghp_..., Base64URL JWTs) are completely redacted
// rather than truncated after the first underscore, across mask and strict modes.
func TestV010_P0_RedactionUnderscoreTokensAndJWT(t *testing.T) {
	stripeKey := "sk_live_9876543210abcdefSECRET"
	jwtTok := "eyJhbGciOiJIUzI1NiJ9.eyJ1c2VyX2lkIjoxMjM0NX0.sig_part_with_underscores_99"

	for _, mode := range []RedactMode{RedactMask, RedactStrict} {
		red := NewRedactor(mode, false)

		// Untracked key=value in error/step/row labels
		msg := "upstream rejected api_key=" + stripeKey + " and token=" + jwtTok + " status=401"
		got := red.redactKeyValLabels(msg)
		if strings.Contains(got, "_live_") || strings.Contains(got, "9876543210abcdef") {
			t.Errorf("mode=%s leaked stripe key tail in %q", mode, got)
		}
		if strings.Contains(got, "eyJ1c2VyX2lk") || strings.Contains(got, "sig_part_with_underscores") {
			t.Errorf("mode=%s leaked JWT payload/signature in %q", mode, got)
		}
		if !strings.Contains(got, "status=401") {
			t.Errorf("mode=%s corrupted non-sensitive status=401 in %q", mode, got)
		}

		// Tracked secret must also not be broken by pre-running key=val split
		redTracked := NewRedactor(mode, false)
		redTracked.TrackSecret(stripeKey)
		gotTracked := redTracked.redactKeyValLabels("failed: api_key=" + stripeKey)
		if strings.Contains(gotTracked, "_live_") || strings.Contains(gotTracked, "9876543210") {
			t.Errorf("mode=%s tracked stripe key leaked tail in %q", mode, gotTracked)
		}

		// Composite Cartesian parameter row names: k1=v1_k2=v2
		composite := "token=" + stripeKey + "_env=sit"
		gotComposite := red.redactKeyValLabels(composite)
		if strings.Contains(gotComposite, "_live_") || strings.Contains(gotComposite, "9876543210") {
			t.Errorf("mode=%s composite row leaked stripe key in %q", mode, gotComposite)
		}
		if !strings.Contains(gotComposite, "_env=sit") {
			t.Errorf("mode=%s composite row lost _env=sit suffix in %q", mode, gotComposite)
		}
	}
}

// TestV010_P0_RedactURLUserinfoFragmentSemicolonAndPath verifies full URL redaction
// across userinfo credentials, #fragment tokens, semicolon-separated query/matrix
// parameters, and tracked secrets in URL paths when query params also change.
func TestV010_P0_RedactURLUserinfoFragmentSemicolonAndPath(t *testing.T) {
	red := NewRedactor(RedactStrict, false)
	pathSecret := "sec_path_token_9876543210"
	red.TrackSecret(pathSecret)

	cases := []struct {
		name      string
		rawURL    string
		forbidden []string
	}{
		{
			name:      "userinfo credentials without query",
			rawURL:    "https://admin:SuperSecret123@example.com/v1/profile",
			forbidden: []string{"SuperSecret123"},
		},
		{
			name:      "userinfo short password with query",
			rawURL:    "https://admin:123456@example.com/v1/profile?token=my_query_tok_123",
			forbidden: []string{"123456", "my_query_tok_123"},
		},
		{
			name:      "oauth fragment access_token",
			rawURL:    "https://app.example.com/callback#access_token=frag_secret_abc_123&token_type=bearer",
			forbidden: []string{"frag_secret_abc_123"},
		},
		{
			name:      "semicolon separated query params",
			rawURL:    "https://api.example.com/search?q=golang;token=semi_secret_xyz_789;page=1",
			forbidden: []string{"semi_secret_xyz_789"},
		},
		{
			name:      "userinfo single token without password (Stripe style)",
			rawURL:    "https://sk_live_stripe_basic_999:@api.stripe.com/v1/charges",
			forbidden: []string{"sk_live_stripe_basic_999"},
		},
		{
			name:      "matrix path parameter sessionid and tracked path secret with sensitive query",
			rawURL:    "https://api.example.com/v1/" + pathSecret + "/items;sessionid=mat_sess_999?api_key=q_secret_111",
			forbidden: []string{pathSecret, "mat_sess_999", "q_secret_111"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := red.RedactURL(tc.rawURL)
			for _, bad := range tc.forbidden {
				if strings.Contains(got, bad) {
					t.Errorf("RedactURL(%q) = %q; still contains sensitive %q", tc.rawURL, got, bad)
				}
			}
			if strings.Contains(got, "%255B") || strings.Contains(got, "%253D") {
				t.Errorf("RedactURL(%q) double-percent-encoded redaction tag: %q", tc.rawURL, got)
			}
			if twice := red.RedactURL(got); twice != got {
				t.Errorf("RedactURL is not idempotent:\n 1st: %s\n 2nd: %s", got, twice)
			}
			// Mask -> Strict upgrade must preserve original length & sha256 without double-masking.
			maskRed := NewRedactor(RedactMask, false)
			maskRed.TrackSecret(pathSecret)
			maskedOnce := maskRed.RedactURL(tc.rawURL)
			if maskedTwice := maskRed.RedactURL(maskedOnce); maskedTwice != maskedOnce {
				t.Errorf("RedactURL(mask) is not idempotent:\n 1st: %s\n 2nd: %s", maskedOnce, maskedTwice)
			}
			if upgraded := red.RedactURL(maskedOnce); upgraded != got {
				t.Errorf("RedactURL mask->strict upgrade mismatch:\n upgraded: %s\n   direct: %s", upgraded, got)
			}
		})
	}
}

// TestV010_P1_WithParamsPreservesOriginalQueryOrderAndPercent20 verifies that
// appending or overriding query parameters with WithParams never reorders
// untouched query parameters or rewrites %20 into +.
func TestV010_P1_WithParamsPreservesOriginalQueryOrderAndPercent20(t *testing.T) {
	var seenRawQuery string
	client := &http.Client{Transport: v010RoundTripFunc(func(r *http.Request) (*http.Response, error) {
		seenRawQuery = r.URL.RawQuery
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader(`{"ok":true}`)),
			Request:    r,
		}, nil
	})}

	tc := &TestCase{
		Config: NewConfig("preserve signed query order").
			SetBaseURL("https://sig.example.invalid"),
		TestSteps: []IStep{
			NewStep("signed request").
				GET("/v1/pay?z_last=1&msg=hello%20world&a_first=2&override=old").
				WithParams(map[string]any{
					"override": "new",
					"extra":    "added",
				}).
				Validate().
				AssertEqual("status_code", 200),
		},
	}
	if err := NewRunner(nil).AllowWithoutEnv().WithHTTPClient(client).Run(tc); err != nil {
		t.Fatalf("run failed: %v", err)
	}
	want := "z_last=1&msg=hello%20world&a_first=2&override=new&extra=added"
	if seenRawQuery != want {
		t.Fatalf("WithParams altered query order/encoding:\n got: %s\nwant: %s", seenRawQuery, want)
	}
}

// TestV010_P1_SubCaseDefaultVariablesNotShadowedByParentSession verifies that
// default variables configured on a sub-case via Config.WithVariables are not
// silently overwritten by same-named variables in the parent case unless
// explicitly passed via CallRefCase.WithVariables.
func TestV010_P1_SubCaseDefaultVariablesNotShadowedByParentSession(t *testing.T) {
	var seenQueries []string
	client := &http.Client{Transport: v010RoundTripFunc(func(r *http.Request) (*http.Response, error) {
		seenQueries = append(seenQueries, r.URL.Path+"?"+r.URL.RawQuery)
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader(`{"page":99,"token":"parent-tok"}`)),
			Request:    r,
		}, nil
	})}

	subCase := &TestCase{
		Config: NewConfig("query-orders-sub").
			AsSubCase().
			WithVariables(map[string]any{
				"page": 1,
			}),
		TestSteps: []IStep{
			NewStep("sub-get").
				GET("/orders").
				WithParams(map[string]any{
					"page": "$page",
					"tok":  "$token",
				}),
		},
	}

	parent := &TestCase{
		Config: NewConfig("parent-flow").
			SetBaseURL("https://api.example.invalid").
			WithVariables(map[string]any{"page": 50}),
		TestSteps: []IStep{
			NewStep("parent-extract-page-and-token").
				GET("/init").
				Extract().
				WithJSONPath("$.page", "page").
				WithJSONPath("$.token", "token"),
			// 1. Implicit call: must use subCase's own default page=1, while still reading parent's $token!
			NewStep("call-sub-default").
				CallRefCase(subCase),
			// 2. Explicit override: CallRefCase.WithVariables must win with page=2!
			NewStep("call-sub-explicit").
				CallRefCase(subCase).
				WithVariables(map[string]any{"page": 2}),
		},
	}

	if err := NewRunner(nil).AllowWithoutEnv().WithHTTPClient(client).Run(parent); err != nil {
		t.Fatalf("parent run failed: %v", err)
	}
	if len(seenQueries) != 3 {
		t.Fatalf("expected 3 requests, got %v", seenQueries)
	}
	if seenQueries[1] != "/orders?page=1&tok=parent-tok" {
		t.Errorf("sub-case default variable was shadowed by parent: got %q, want %q", seenQueries[1], "/orders?page=1&tok=parent-tok")
	}
	if seenQueries[2] != "/orders?page=2&tok=parent-tok" {
		t.Errorf("explicit CallRefCase variable did not override sub-case default: got %q, want %q", seenQueries[2], "/orders?page=2&tok=parent-tok")
	}
}

// TestV010_P1_ConfigStructLiteralParametersAndTimeout verifies that constructing
// &Config{Parameters: ..., Timeout: ...} directly via struct literals works
// identically to NewConfig().WithParameters(...).WithTimeout(...).
func TestV010_P1_ConfigStructLiteralParametersAndTimeout(t *testing.T) {
	var hitIDs []string
	var seenDeadlines []time.Duration
	client := &http.Client{Transport: v010RoundTripFunc(func(r *http.Request) (*http.Response, error) {
		hitIDs = append(hitIDs, r.URL.Query().Get("id"))
		if dl, ok := r.Context().Deadline(); ok {
			seenDeadlines = append(seenDeadlines, time.Until(dl))
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader(`{"ok":true}`)),
			Request:    r,
		}, nil
	})}

	tmp := t.TempDir()
	cfgFile := filepath.Join(tmp, "cfg.json")
	if err := os.WriteFile(cfgFile, []byte(`{"timeout_ms": 25000}`), 0o600); err != nil {
		t.Fatal(err)
	}

	tc := &TestCase{
		Config: &Config{
			Name:        "struct-literal-config",
			BaseURL:     "https://api.example.invalid",
			ConfigFiles: []string{cfgFile},
			Timeout:     1500 * time.Millisecond,
			Parameters: []map[string]any{
				{"id": "r1"},
				{"id": "r2"},
				{"id": "r3"},
			},
		},
		TestSteps: []IStep{
			NewStep("fetch").GET("/item").WithParams(map[string]any{"id": "$id"}),
		},
	}

	if err := NewRunner(nil).AllowWithoutEnv().WithHTTPClient(client).Run(tc); err != nil {
		t.Fatalf("struct literal config run failed: %v", err)
	}
	if strings.Join(hitIDs, ",") != "r1,r2,r3" {
		t.Fatalf("struct literal Config.Parameters did not execute rows: got %v", hitIDs)
	}
	if len(seenDeadlines) == 0 || seenDeadlines[0] > 3*time.Second {
		t.Fatalf("struct literal Config.Timeout (1.5s) was overwritten by config file timeout_ms (25s): got %v", seenDeadlines)
	}
}

// TestV010_P1_ConcurrentRunnerNoDataRace verifies that sharing a configured
// *Runner across concurrent goroutines triggers zero data races under -race.
func TestV010_P1_ConcurrentRunnerNoDataRace(t *testing.T) {
	client := &http.Client{Transport: v010RoundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader(`{"ok":true}`)),
			Request:    r,
		}, nil
	})}

	var sharedLog bytes.Buffer
	runner := NewRunner(nil).
		AllowWithoutEnv().
		WithOutput(&sharedLog).
		WithRedact(RedactMask, false).
		WithHTTPClient(client)

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tc := &TestCase{
				Config: NewConfig("concurrent-case").SetBaseURL("https://api.example.invalid"),
				TestSteps: []IStep{
					NewStep("ping").GET("/ping").Validate().AssertEqual("status_code", 200),
				},
			}
			if err := runner.Run(tc); err != nil {
				t.Errorf("concurrent Run failed: %v", err)
			}
			_ = runner.LastReport()
			_ = runner.LastHTMLReportPath()
		}()
	}
	wg.Wait()
}

type mockTimeoutSecretErr struct {
	msg string
}

func (e mockTimeoutSecretErr) Error() string   { return e.msg }
func (e mockTimeoutSecretErr) Timeout() bool   { return true }
func (e mockTimeoutSecretErr) Temporary() bool { return true }

// TestV010_ReviewerB_SafeReportMultipartBoundaryAndRedactionHardening covers
// safe-report/v1 host validator semantics, multipart summary redaction, post-run
// secret harvesting, timeout preservation under transport error scrubbing,
// workspace boundary checks, cyclic ID sub-case guard, and journal RedactPII recovery.
func TestV010_ReviewerB_SafeReportMultipartBoundaryAndRedactionHardening(t *testing.T) {
	// 1. Multipart summary redaction + safe-report/v1 empty body ("", "") & unextracted declaredType ("string").
	client := &http.Client{Transport: v010RoundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/timeout" {
			return nil, &url.Error{
				Op:  "Get",
				URL: r.URL.String(),
				Err: mockTimeoutSecretErr{msg: "i/o timeout with api_key=sk_live_timeout_secret_987654"},
			}
		}
		return &http.Response{
			StatusCode: http.StatusNoContent,
			Header:     http.Header{"Set-Cookie": []string{"nameless_cookie_secret_12345; Path=/; HttpOnly"}},
			Body:       http.NoBody,
			Request:    r,
		}, nil
	})}

	tcMultipart := &TestCase{
		Config: NewConfig("multipart-and-empty-resp").
			WithID("MP_SAFE").
			SetBaseURL("https://api.example.invalid").
			ExportVars("neverExtracted"),
		TestSteps: []IStep{
			NewStep("upload-with-secret-form").
				POST("/upload").
				WithUploadBytes("file", "a.txt", "text/plain", []byte("hello")).
				WithForm(map[string]any{
					"password": "short123",
					"token":    "sk_live_mp_secret_1234567890",
				}).
				Validate().
				AssertEqual("status_code", 500), // intentionally fail so neverExtracted remains undefined
		},
	}

	runner := NewRunner(nil).AllowWithoutEnv().WithOutput(io.Discard).WithRedact(RedactStrict, true).WithHTTPClient(client)
	_ = runner.Run(tcMultipart)
	rep := runner.LastReport()
	if rep == nil || len(rep.Cases) != 1 {
		t.Fatalf("expected 1 case report, got %+v", rep)
	}
	reqBody := rep.Cases[0].Steps[0].Request.Body
	if strings.Contains(reqBody, "short123") || strings.Contains(reqBody, "sk_live_mp_secret") {
		t.Errorf("multipart summary Request.Body leaked secret: %s", reqBody)
	}
	setCookie := rep.Cases[0].Steps[0].Response.Headers.Get("Set-Cookie")
	if strings.Contains(setCookie, "nameless_cookie_secret_12345") {
		t.Errorf("nameless Set-Cookie leaked secret: %s", setCookie)
	}

	safeRaw, err := rep.MarshalSafeReportV1(SafeReportOptions{
		TenantID:         "t1",
		ProjectID:        "p1",
		BusinessModuleID: "m1",
		EnvironmentID:    "sit",
	})
	if err != nil {
		t.Fatalf("MarshalSafeReportV1 failed: %v", err)
	}
	if strings.Contains(string(safeRaw), `"declaredType":"unknown"`) || strings.Contains(string(safeRaw), `"declaredType": "unknown"`) {
		t.Errorf("safe-report/v1 emitted invalid declaredType 'unknown': %s", string(safeRaw))
	}
	var safeDoc map[string]any
	if err := json.Unmarshal(safeRaw, &safeDoc); err != nil {
		t.Fatal(err)
	}
	colls := safeDoc["collections"].([]any)
	iface := colls[0].(map[string]any)["interfaces"].([]any)[0].(map[string]any)
	req0 := iface["requests"].([]any)[0].(map[string]any)
	respBodyObj := req0["response"].(map[string]any)["body"].(map[string]any)
	if respBodyObj["state"] == "empty" && (respBodyObj["content"] != "" || respBodyObj["preview"] != "") {
		t.Errorf("safe-report/v1 empty body must have empty string content/preview for host validator, got %+v", respBodyObj)
	}

	// 2. Transport timeout error under --redact strict must remain ErrTimeout (not ErrTransport).
	tcTimeout := &TestCase{
		Config: NewConfig("timeout-classify").SetBaseURL("https://api.example.invalid"),
		TestSteps: []IStep{
			NewStep("get-timeout").GET("/timeout"),
		},
	}
	errTimeout := NewRunner(nil).AllowWithoutEnv().WithOutput(io.Discard).WithRedact(RedactStrict, false).WithHTTPClient(client).Run(tcTimeout)
	if KindOf(errTimeout) != ErrTimeout {
		t.Errorf("expected ErrTimeout under strict redaction, got kind=%s err=%v", KindOf(errTimeout), errTimeout)
	}
	if strings.Contains(errTimeout.Error(), "sk_live_timeout_secret") {
		t.Errorf("timeout error leaked secret: %v", errTimeout)
	}

	// 3. Post-run RedactCaseReport harvests secrets before scrubbing c.Error.
	unredactedCase := CaseReport{
		Name:  "post-hoc",
		State: "failed",
		Error: "rejected bearer tok_posthoc_secret_987654321",
		Steps: []StepReport{{
			Name:  "s1",
			State: "failed",
			Request: &RequestRecord{
				Method:  "GET",
				URL:     "https://api.example.invalid/me",
				Headers: map[string]string{"Authorization": "Bearer tok_posthoc_secret_987654321"},
			},
		}},
	}
	NewRedactor(RedactStrict, false).RedactCaseReport(&unredactedCase)
	if strings.Contains(unredactedCase.Error, "tok_posthoc_secret_987654321") {
		t.Errorf("post-hoc RedactCaseReport failed to scrub harvested header token from c.Error: %q", unredactedCase.Error)
	}

	// 4. Form-urlencoded with raw '%' and XML sensitive tag redaction.
	redStrict := NewRedactor(RedactStrict, false)
	redForm := redStrict.RedactBody("discount=50%&password=MyFormSecret123", "application/x-www-form-urlencoded")
	if strings.Contains(redForm, "MyFormSecret123") {
		t.Errorf("form body with raw '%%' leaked password: %q", redForm)
	}
	redXML := redStrict.RedactBody("<auth><user>alice</user><password>XmlPass123</password></auth>", "application/xml")
	if strings.Contains(redXML, "XmlPass123") || !strings.Contains(redXML, "<user>alice</user>") {
		t.Errorf("XML body redaction failed: %q", redXML)
	}

	// 5. Workspace boundary enforcement on LoadCaseEntriesFromPathWithBoundary & cyclic ID sub-cases.
	wsAllowed := t.TempDir()
	wsOutside := t.TempDir()
	outsideYAML := filepath.Join(wsOutside, "evil.yaml")
	if err := os.WriteFile(outsideYAML, []byte("config:\n  name: evil\nteststeps:\n  - name: s\n    request:\n      method: GET\n      url: https://example.invalid\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCaseEntriesFromPathWithBoundary(outsideYAML, wsAllowed); err == nil {
		t.Errorf("expected workspace boundary error when loading outside file %q with allowedRoot=%q", outsideYAML, wsAllowed)
	}
	if _, err := LoadTestCaseFileWithBoundary(outsideYAML, wsAllowed); err == nil {
		t.Errorf("expected workspace boundary error in LoadTestCaseFileWithBoundary")
	}

	// Two-pass directory load where flow.yaml alphabetically precedes zzz_sub.yaml.
	twoPassDir := filepath.Join(wsAllowed, "twopass")
	if err := os.MkdirAll(twoPassDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(twoPassDir, "aaa_flow.yaml"), []byte("config:\n  id: AAA_FLOW\n  name: flow\nteststeps:\n  - name: call\n    testcase: ZZZ_SUB\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(twoPassDir, "zzz_sub.yaml"), []byte("config:\n  id: ZZZ_SUB\n  name: sub\n  sub_case: true\nteststeps:\n  - name: ping\n    request:\n      method: GET\n      url: https://example.invalid/ping\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	loadedEntries, err := LoadCaseEntriesFromPathWithBoundary(twoPassDir, wsAllowed)
	if err != nil || len(loadedEntries) != 1 {
		t.Fatalf("two-pass LoadCaseEntriesFromPathWithBoundary failed: entries=%d err=%v", len(loadedEntries), err)
	}

	// Cyclic ID sub-case reference must return ErrConfig instead of stack overflow.
	ReplaceSubCaseE("CYC_A", func() (ITestCase, error) {
		return LoadTestCaseBytes([]byte("config:\n  id: CYC_A\n  name: a\n  sub_case: true\nteststeps:\n  - name: b\n    testcase: CYC_B\n"), "yaml", "a.yaml")
	})
	ReplaceSubCaseE("CYC_B", func() (ITestCase, error) {
		return LoadTestCaseBytes([]byte("config:\n  id: CYC_B\n  name: b\n  sub_case: true\nteststeps:\n  - name: a\n    testcase: CYC_A\n"), "yaml", "b.yaml")
	})
	if _, err := LoadTestCaseBytes([]byte("config:\n  name: root\nteststeps:\n  - name: start\n    testcase: CYC_A\n"), "yaml", "root.yaml"); err == nil {
		t.Errorf("expected cyclic sub-case ID error, got nil")
	}

	// 6. Journal crash recovery preserves RedactPII and handles mid-file corrupt lines.
	jDir := t.TempDir()
	rJ := NewRunner(nil).AllowWithoutEnv().WithOutput(io.Discard).WithReportDir(jDir).WithRedact(RedactMask, true).WithHTTPClient(client)
	_ = rJ.RunContext(context.Background(), &TestCase{
		Config:    NewConfig("journal-pii").SetBaseURL("https://api.example.invalid"),
		TestSteps: []IStep{NewStep("ok").GET("/ok")},
	})
	jPath := rJ.LastReport().ArtifactPath(jDir, ".journal.ndjson")
	recovered, err := LoadRunReportFile(jPath)
	if err != nil {
		t.Fatalf("LoadRunReportFile(%q): %v", jPath, err)
	}
	if !recovered.RedactPII || recovered.RedactMode != "mask" {
		t.Errorf("journal recovery lost RedactPII/RedactMode: pii=%v mode=%q", recovered.RedactPII, recovered.RedactMode)
	}
	_ = errors.New("")
}
