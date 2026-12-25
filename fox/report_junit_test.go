package fox_test

import (
	"encoding/xml"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/eastsheen-dev/fox-runner/fox"
)

type parsedJUnitSuites struct {
	XMLName  xml.Name           `xml:"testsuites"`
	Name     string             `xml:"name,attr"`
	Tests    int                `xml:"tests,attr"`
	Failures int                `xml:"failures,attr"`
	Errors   int                `xml:"errors,attr"`
	Skipped  int                `xml:"skipped,attr"`
	Time     string             `xml:"time,attr"`
	Suites   []parsedJUnitSuite `xml:"testsuite"`
}

type parsedJUnitSuite struct {
	Name      string            `xml:"name,attr"`
	Tests     int               `xml:"tests,attr"`
	Failures  int               `xml:"failures,attr"`
	Errors    int               `xml:"errors,attr"`
	Skipped   int               `xml:"skipped,attr"`
	Time      string            `xml:"time,attr"`
	Timestamp string            `xml:"timestamp,attr"`
	Cases     []parsedJUnitCase `xml:"testcase"`
}

type parsedJUnitProp struct {
	Name  string `xml:"name,attr"`
	Value string `xml:"value,attr"`
}

type parsedJUnitCase struct {
	Name       string            `xml:"name,attr"`
	ClassName  string            `xml:"classname,attr"`
	Time       string            `xml:"time,attr"`
	Properties []parsedJUnitProp `xml:"properties>property"`
	Skipped    *struct {
		Message string `xml:"message,attr"`
	} `xml:"skipped"`
	Failure *struct {
		Message string `xml:"message,attr"`
		Type    string `xml:"type,attr"`
		Body    string `xml:",chardata"`
	} `xml:"failure"`
	Error *struct {
		Message string `xml:"message,attr"`
		Type    string `xml:"type,attr"`
		Body    string `xml:",chardata"`
	} `xml:"error"`
	SystemOut string `xml:"system-out"`
	SystemErr string `xml:"system-err"`
}

func propMap(props []parsedJUnitProp) map[string]string {
	m := make(map[string]string, len(props))
	for _, p := range props {
		m[p.Name] = p.Value
	}
	return m
}

func TestJUnitXMLRichDetailsSubCaseErrorsAndControlChars(t *testing.T) {
	calls := 0
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		calls++
		switch req.URL.Path {
		case "/v1/auth/token":
			return jsonHTTPResponse(200, `{"code":0,"data":{"token":"tok_super_secret_99887766"}}`), nil
		case "/v1/user/loginByTel":
			// Valid JSON with \u0007 (decodes to raw 0x07 BEL control byte) + raw \x07 in trailing body preview.
			return jsonHTTPResponse(200, `{"code":4001,"msg":"验证码已失效\u0007`+strings.Repeat("详情", 80)+`"}`), nil
		default:
			return jsonHTTPResponse(200, `{"code":0}`), nil
		}
	})}

	subAuth := &fox.TestCase{
		Config: fox.NewConfig("获取鉴权令牌").WithID("sub_auth").ExportVars("authToken"),
		TestSteps: []fox.IStep{
			fox.NewStep("请求令牌").
				POST("/v1/auth/token").
				Extract().
				WithJmesPath("$.data.token", "authToken").
				Validate().
				AssertEqual("status_code", 200, "鉴权 HTTP 200"),
		},
	}

	passCase := &fox.TestCase{
		Config: fox.NewConfig("健康探活正向").
			WithID("SHOP_health_ping").
			WithTags("shop", "smoke", "readonly").
			SetBaseURL("https://api-sit.example.invalid"),
		TestSteps: []fox.IStep{
			fox.NewStep("调用子鉴权").CallRefCase(subAuth),
			fox.NewStep("探活检查").
				GET("/v1/ping").
				WithHeader("Authorization", "Bearer $authToken").
				Validate().
				AssertEqual("status_code", 200, "探活 200"),
		},
	}

	failCase := &fox.TestCase{
		Config: fox.NewConfig("手机号验证码正向登录").
			WithID("SHOP_app_login_by_tel").
			WithTags("shop", "app", "login").
			SetBaseURL("https://api-sit.example.invalid"),
		TestSteps: []fox.IStep{
			fox.NewStep("提交手机号与验证码登录").
				POST("/v1/user/loginByTel").
				WithJSON(map[string]any{"tel": "13800138000", "smsCode": "123456"}).
				Extract().
				WithJmesPath("$.msg", "errMsg").
				Validate().
				AssertEqual("status_code", 200, "HTTP 状态码 200").
				AssertEqual("$.code", 0, "业务码应为0"),
		},
	}

	skipCase := &fox.TestCase{
		Config: fox.NewConfig("仅UAT环境用例").
			WithID("SHOP_uat_only").
			WithEnvs("uat").
			SetBaseURL("https://api-uat.example.invalid"),
		TestSteps: []fox.IStep{
			fox.NewStep("uat请求").GET("/v1/uat"),
		},
	}

	suite := fox.NewSuite()
	if err := suite.Register(fox.CaseEntry{
		ID: "01_pass", Name: "健康探活正向", Tags: []string{"shop", "smoke"}, Envs: []string{"sit"},
		Factory: func() fox.ITestCase { return passCase },
	}); err != nil {
		t.Fatal(err)
	}
	if err := suite.Register(fox.CaseEntry{
		ID: "02_fail", Name: "手机号验证码正向登录", Tags: []string{"shop", "login"}, Envs: []string{"sit"},
		Factory: func() fox.ITestCase { return failCase },
	}); err != nil {
		t.Fatal(err)
	}
	if err := suite.Register(fox.CaseEntry{
		ID: "03_skip", Name: "仅UAT环境用例", Tags: []string{"shop"}, Envs: []string{"uat"},
		Factory: func() fox.ITestCase { return skipCase },
	}); err != nil {
		t.Fatal(err)
	}
	if err := suite.Register(fox.CaseEntry{
		ID: "04_panic", Name: "工厂异常用例", Tags: []string{"shop"}, Envs: []string{"sit"},
		Factory: func() fox.ITestCase { panic("boom in factory") },
	}); err != nil {
		t.Fatal(err)
	}

	r := fox.NewRunner(nil).
		WithEnv("sit").
		WithRunID("ut-junit-rich-001").
		WithRedact(fox.RedactMask, true).
		WithJUnitReportOptions(fox.JUnitReportOptions{
			SuiteName: "Shop-Smoke-Suite",
			ClassName: "testcase.shop.app.login",
		}).
		WithHTTPClient(client).
		WithOutput(io.Discard)

	_ = r.RunSuite(suite.List())
	rep := r.LastReport()
	if rep == nil || len(rep.Cases) != 4 {
		t.Fatalf("expected 4 cases in RunReport, got %+v", rep)
	}

	xmlRaw, err := rep.MarshalJUnitXMLWithOptions(fox.JUnitReportOptions{
		SuiteName: "Shop-Smoke-Suite",
		ClassName: "testcase.shop.app.login",
	})
	if err != nil {
		t.Fatalf("MarshalJUnitXMLWithOptions failed: %v", err)
	}
	if strings.Contains(string(xmlRaw), "tok_super_secret_99887766") || strings.Contains(string(xmlRaw), "13800138000") {
		t.Fatalf("JUnit XML leaked sensitive token or PII phone:\n%s", string(xmlRaw))
	}

	var doc parsedJUnitSuites
	if err := xml.Unmarshal(xmlRaw, &doc); err != nil {
		t.Fatalf("generated JUnit XML failed strict XML unmarshal: %v\n%s", err, string(xmlRaw))
	}
	if doc.Tests != 4 || doc.Failures != 1 || doc.Errors != 1 || doc.Skipped != 1 {
		t.Fatalf("unexpected top-level counts: %+v", doc)
	}
	if len(doc.Suites) != 1 || doc.Suites[0].Name != "Shop-Smoke-Suite" {
		t.Fatalf("unexpected suite header: %+v", doc.Suites)
	}

	cases := doc.Suites[0].Cases
	// Case 1: Passed with CallRefCase sub-steps
	cPass := cases[0]
	if cPass.ClassName != "testcase.shop.app.login" || cPass.Failure != nil || cPass.Error != nil {
		t.Fatalf("unexpected passed case: %+v", cPass)
	}
	pPass := propMap(cPass.Properties)
	if pPass["case.id"] != "SHOP_health_ping" || pPass["requests.total"] != "2" || pPass["steps.total"] != "3" || pPass["assertions.passed"] != "2" {
		t.Fatalf("unexpected passed case properties: %+v", pPass)
	}
	if !strings.Contains(cPass.SystemOut, "调用子鉴权") || !strings.Contains(cPass.SystemOut, "POST https://api-sit.example.invalid/v1/auth/token -> HTTP 200") || !strings.Contains(cPass.SystemOut, "[PASS] assert status_code equal 200") {
		t.Fatalf("expected nested step timeline in <system-out>, got:\n%s", cPass.SystemOut)
	}

	// Case 2: Business assertion failure -> <failure> with <=120-rune single-line message & detailed body
	cFail := cases[1]
	if cFail.Failure == nil {
		t.Fatalf("expected <failure> on assertion failure case, got %+v", cFail)
	}
	if strings.ContainsAny(cFail.Failure.Message, "\r\n") || utf8.RuneCountInString(cFail.Failure.Message) > 120 {
		t.Fatalf("failure message violated single-line <=120-rune contract (len=%d): %q", utf8.RuneCountInString(cFail.Failure.Message), cFail.Failure.Message)
	}
	if !strings.HasPrefix(cFail.Failure.Message, "[提交手机号与验证码登录]") || !strings.Contains(cFail.Failure.Message, "$.code") || !strings.Contains(cFail.Failure.Message, "4001") {
		t.Fatalf("failure message missing key upfront context: %q", cFail.Failure.Message)
	}
	if !strings.Contains(cFail.Failure.Body, "Request: POST https://api-sit.example.invalid/v1/user/loginByTel") ||
		!strings.Contains(cFail.Failure.Body, "Response: HTTP 200") ||
		!strings.Contains(cFail.Failure.Body, "Failed Assertion: field=$.code kind=equal expected=0 actual=4001") ||
		!strings.Contains(cFail.Failure.Body, "Response Body Preview:") {
		t.Fatalf("failure body missing Jenkins diagnostic details:\n%s", cFail.Failure.Body)
	}

	// Case 3: Skipped
	cSkip := cases[2]
	if cSkip.Skipped == nil || !strings.Contains(cSkip.Skipped.Message, "uat") {
		t.Fatalf("expected <skipped> on env-filtered case, got %+v", cSkip)
	}

	// Case 4: Internal panic -> <error type="internal">
	cErr := cases[3]
	if cErr.Error == nil || cErr.Error.Type != "internal" || !strings.Contains(cErr.Error.Body, "boom in factory") {
		t.Fatalf("expected <error type='internal'> on factory panic, got %+v", cErr)
	}
}

func TestJUnitStandaloneDefensiveRedactionAndSystemErr(t *testing.T) {
	started := time.Now()
	rep := &fox.RunReport{
		RunID:      "standalone-redact-01",
		Env:        "sit",
		StartedAt:  started,
		EndedAt:    started.Add(50 * time.Millisecond),
		DurationMs: 50,
		Success:    false,
		Cases: []fox.CaseReport{
			{
				ID:         "raw_case",
				Name:       "未脱敏内存报告",
				State:      "failed",
				DurationMs: 50,
				Error:      "token=my_raw_secret_token_123456 failed",
				ErrorKind:  fox.ErrTransport,
				Steps: []fox.StepReport{
					{
						StepID:     "s1",
						Name:       "重试请求",
						State:      "failed",
						DurationMs: 50,
						Warnings:   []string{"response body exceeded display preview"},
						Attempts: []fox.AttemptRecord{
							{Attempt: 1, DurationMs: 20, Error: "EOF"},
							{Attempt: 2, DurationMs: 30, Error: "connection reset"},
						},
						Request: &fox.RequestRecord{
							Method:  "GET",
							URL:     "https://api.example.invalid/check?access_token=my_raw_secret_token_123456",
							Headers: map[string]string{"Authorization": "Bearer my_raw_secret_token_123456"},
						},
						Extractions: []fox.ExtractionRecord{
							{Name: "accessToken", Expr: "$.token", Value: "my_raw_secret_token_123456"},
						},
						Error:     "transport failed",
						ErrorKind: fox.ErrTransport,
					},
				},
			},
		},
	}

	red := fox.NewRedactor(fox.RedactMask, false)
	red.TrackSecret("my_raw_secret_token_123456")
	xmlBytes, err := rep.MarshalJUnitXMLWithOptions(fox.JUnitReportOptions{Redactor: red})
	if err != nil {
		t.Fatalf("MarshalJUnitXMLWithOptions: %v", err)
	}
	if strings.Contains(string(xmlBytes), "my_raw_secret_token_123456") {
		t.Fatalf("standalone JUnit render leaked secret:\n%s", string(xmlBytes))
	}
	// Caller's in-memory report must NOT be mutated by MarshalJUnitXMLWithOptions.
	if !strings.Contains(rep.Cases[0].Error, "my_raw_secret_token_123456") {
		t.Fatalf("MarshalJUnitXMLWithOptions mutated caller's in-memory RunReport")
	}

	var doc parsedJUnitSuites
	if err := xml.Unmarshal(xmlBytes, &doc); err != nil {
		t.Fatal(err)
	}
	sysErr := doc.Suites[0].Cases[0].SystemErr
	if !strings.Contains(sysErr, "[WARN][重试请求]") || !strings.Contains(sysErr, "[RETRY][重试请求] attempt #1") {
		t.Fatalf("expected warnings and retry diagnostics in <system-err>, got:\n%s", sysErr)
	}

	// Verify TrackCredential (<12-char key on already-masked case), IncompleteReason scrubbing on 0-case report,
	// and pure-control-char SuiteName/ClassName fallback.
	compFalse := false
	zeroCaseRep := &fox.RunReport{
		RunID:            "incomplete-cred-01",
		Env:              "sit",
		RedactMode:       "mask",
		StartedAt:        started,
		EndedAt:          started,
		Complete:         &compFalse,
		IncompleteReason: "aborted with key sk-9X7qZ",
	}
	credRed := fox.NewRedactor(fox.RedactMask, false)
	credRed.TrackCredential("sk-9X7qZ")
	zeroXML, err := zeroCaseRep.MarshalJUnitXMLWithOptions(fox.JUnitReportOptions{
		SuiteName: "\x00\x07",
		ClassName: "\x00\x1b",
		Redactor:  credRed,
	})
	if err != nil {
		t.Fatalf("MarshalJUnitXMLWithOptions zeroCaseRep: %v", err)
	}
	if strings.Contains(string(zeroXML), "sk-9X7qZ") {
		t.Fatalf("IncompleteReason leaked tracked short credential:\n%s", string(zeroXML))
	}
	var zeroDoc parsedJUnitSuites
	if err := xml.Unmarshal(zeroXML, &zeroDoc); err != nil {
		t.Fatal(err)
	}
	if zeroDoc.Suites[0].Name != "fox-sit" || zeroDoc.Suites[0].Cases[0].ClassName != "fox.sit" {
		t.Fatalf("pure control-char SuiteName/ClassName failed to fall back: suite=%q class=%q",
			zeroDoc.Suites[0].Name, zeroDoc.Suites[0].Cases[0].ClassName)
	}
}

func TestReportFormatsFilterAndDeterministicJUnitOut(t *testing.T) {
	if _, err := fox.ParseReportFormats("bogus"); err == nil {
		t.Fatalf("expected error for unknown report format")
	}
	if _, err := fox.ParseReportFormats("none,junit"); err == nil {
		t.Fatalf("expected error when combining 'none' with other report formats")
	}
	fmts, err := fox.ParseReportFormats("junit,html,junit")
	if err != nil || len(fmts) != 2 || fmts[0] != fox.ReportFormatJUnit || fmts[1] != fox.ReportFormatHTML {
		t.Fatalf("unexpected parsed formats: %+v err=%v", fmts, err)
	}

	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return jsonHTTPResponse(200, `{"ok":true}`), nil
	})}
	tc := &fox.TestCase{
		Config:    fox.NewConfig("format-check").WithID("fmt_case").SetBaseURL("https://mock.invalid"),
		TestSteps: []fox.IStep{fox.NewStep("ok").GET("/ping").Validate().AssertEqual("status_code", 200)},
	}

	// 1. ReportDir with WithReportFormats(ReportFormatJUnit) emits only .junit.xml (+ journal), omitting html/json/safe.
	dir1 := t.TempDir()
	r1 := fox.NewRunner(nil).
		WithEnv("sit").
		WithHTTPClient(client).
		WithOutput(io.Discard).
		WithReportDir(dir1).
		WithReportFormats(fox.ReportFormatJUnit)
	if err := r1.Run(tc); err != nil {
		t.Fatalf("r1.Run failed: %v", err)
	}
	rep1 := r1.LastReport()
	if _, err := os.Stat(rep1.ArtifactPath(dir1, ".junit.xml")); err != nil {
		t.Fatalf("expected .junit.xml to exist: %v", err)
	}
	for _, omittedExt := range []string{".html", ".fox-report.json", ".safe-report.json"} {
		if _, err := os.Stat(rep1.ArtifactPath(dir1, omittedExt)); !os.IsNotExist(err) {
			t.Fatalf("expected %s to NOT be written when format=junit, got err=%v", omittedExt, err)
		}
	}
	if r1.LastHTMLReportPath() != "" || r1.LastJUnitReportPath() != rep1.ArtifactPath(dir1, ".junit.xml") {
		t.Fatalf("unexpected Last*ReportPath: html=%q junit=%q", r1.LastHTMLReportPath(), r1.LastJUnitReportPath())
	}

	// 2. Empty ReportDir + explicit WithJUnitReportOut writes only fixed JUnit XML file without timestamp subdirs.
	dir2 := t.TempDir()
	fixedJUnit := filepath.Join(dir2, "ci", "junit.xml")
	r2 := fox.NewRunner(nil).
		WithEnv("sit").
		WithHTTPClient(client).
		WithOutput(io.Discard).
		WithReportDir("").
		WithJUnitReportOut(fixedJUnit)
	if err := r2.Run(tc); err != nil {
		t.Fatalf("r2.Run failed: %v", err)
	}
	if _, err := os.Stat(fixedJUnit); err != nil {
		t.Fatalf("expected fixed JUnit file at %s: %v", fixedJUnit, err)
	}
	if r2.LastJUnitReportPath() != fixedJUnit {
		t.Fatalf("expected LastJUnitReportPath=%q, got %q", fixedJUnit, r2.LastJUnitReportPath())
	}
}
