package fox_test

import (
	"encoding/json"
	"encoding/xml"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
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

func TestJUnitHTTPDetailModesFailureAllNoneAndMultipart(t *testing.T) {
	if _, err := fox.ParseJUnitHTTPDetailMode("invalid-mode"); fox.KindOf(err) != fox.ErrConfig {
		t.Fatalf("expected ErrConfig for invalid JUnitHTTPDetailMode, got %v", err)
	}
	for raw, want := range map[string]fox.JUnitHTTPDetailMode{
		"":            fox.JUnitHTTPDetailFailure,
		"failure":     fox.JUnitHTTPDetailFailure,
		"on-failure":  fox.JUnitHTTPDetailFailure,
		"ALL":         fox.JUnitHTTPDetailAll,
		"none":        fox.JUnitHTTPDetailNone,
		"  summary  ": fox.JUnitHTTPDetailNone,
	} {
		got, err := fox.ParseJUnitHTTPDetailMode(raw)
		if err != nil || got != want {
			t.Fatalf("ParseJUnitHTTPDetailMode(%q) = (%q, %v), want %q", raw, got, err, want)
		}
	}

	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		switch req.URL.Path {
		case "/v1/device/query":
			resp := jsonHTTPResponse(200, `{"code":0,"data":{"deviceId":"DEV_9001","status":"online"}}`)
			resp.Header.Set("X-Trace-Id", "trace-query-001")
			return resp, nil
		case "/v1/device/bind":
			resp := jsonHTTPResponse(400, `{"code":4002,"msg":"invalid bind request"}`)
			resp.Header.Set("X-Trace-Id", "trace-bind-400")
			return resp, nil
		case "/v1/device/upload":
			return jsonHTTPResponse(500, `{"code":5001,"msg":"upload failed"}`), nil
		default:
			return jsonHTTPResponse(200, `{"code":0}`), nil
		}
	})}

	passAndFailJSON := &fox.TestCase{
		Config: fox.NewConfig("设备查询与绑定失败").WithID("CGM_device_bind").SetBaseURL("https://cgm-sit.example.invalid"),
		TestSteps: []fox.IStep{
			fox.NewStep("查询设备").
				POST("/v1/device/query").
				WithHeader("X-Client-Ver", "2.1.0").
				WithJSON(map[string]any{"querySn": "SN_PASS_100"}).
				Validate().
				AssertEqual("status_code", 200),
			fox.NewStep("绑定设备失败").
				POST("/v1/device/bind").
				WithHeader("X-Request-Scene", "app-bind").
				WithHeader("Authorization", "Bearer tok_bind_secret_123456").
				WithJSON(map[string]any{"deviceId": "DEV_9001", "tel": "13800138000", "op": "bind\x07"}).
				Validate().
				AssertEqual("status_code", 200),
		},
	}

	failMultipart := &fox.TestCase{
		Config: fox.NewConfig("图片上传失败").WithID("CGM_upload_fail").SetBaseURL("https://cgm-sit.example.invalid"),
		TestSteps: []fox.IStep{
			fox.NewStep("上传设备图").
				POST("/v1/device/upload").
				WithForm(map[string]any{"scene": "calibration"}).
				WithUploadBytes("image", "sensor.png", "image/png", []byte{0x89, 'P', 'N', 'G', 0x00, 0x07}).
				Validate().
				AssertEqual("status_code", 200),
		},
	}

	suite := fox.NewSuite()
	_ = suite.Register(fox.CaseEntry{ID: "c_json", Factory: func() fox.ITestCase { return passAndFailJSON }})
	_ = suite.Register(fox.CaseEntry{ID: "c_mp", Factory: func() fox.ITestCase { return failMultipart }})

	// Run with RedactOff first to verify raw request data is preserved when unredacted,
	// while still stripping illegal XML 1.0 control bytes and supporting defensive redaction on render.
	r := fox.NewRunner(nil).
		AllowWithoutEnv().
		WithRedact(fox.RedactOff, false).
		WithHTTPClient(client).
		WithOutput(io.Discard)
	_ = r.RunSuite(suite.List())
	rep := r.LastReport()
	if rep == nil || len(rep.Cases) != 2 {
		t.Fatalf("expected 2 cases, got %+v", rep)
	}

	// 1. Default ("failure"): failed step in <failure> gets Request Headers + Request Body/Multipart + Response Body,
	//    while passed step in <system-out> stays compact (no SN_PASS_100 request body in <system-out>).
	defaultXML, err := rep.MarshalJUnitXML()
	if err != nil {
		t.Fatalf("MarshalJUnitXML default failed: %v", err)
	}
	var defDoc parsedJUnitSuites
	if err := xml.Unmarshal(defaultXML, &defDoc); err != nil {
		t.Fatalf("default JUnit XML unmarshal failed: %v\n%s", err, string(defaultXML))
	}
	c0 := defDoc.Suites[0].Cases[0]
	if c0.Failure == nil {
		t.Fatal("expected failure on c_json")
	}
	for _, want := range []string{
		"Request Headers:",
		"X-Request-Scene: app-bind",
		"Request Body Preview:",
		`"deviceId":"DEV_9001"`,
		"Response Body Preview:",
		`"code":4002`,
	} {
		if !strings.Contains(c0.Failure.Body, want) {
			t.Fatalf("default failure body missing %q:\n%s", want, c0.Failure.Body)
		}
	}
	if strings.Contains(c0.SystemOut, "SN_PASS_100") || strings.Contains(c0.SystemOut, "Request Body Preview:") {
		t.Fatalf("default mode should keep passed steps compact in <system-out>, got:\n%s", c0.SystemOut)
	}

	// Multipart failure body prefers structured MultipartFields without raw binary garbage.
	c1 := defDoc.Suites[0].Cases[1]
	if c1.Failure == nil || !strings.Contains(c1.Failure.Body, "Request Multipart Fields:") ||
		!strings.Contains(c1.Failure.Body, "scene = calibration") ||
		!strings.Contains(c1.Failure.Body, "image = @sensor.png (image/png)") {
		t.Fatalf("multipart failure details missing or malformed:\n%+v", c1.Failure)
	}

	// Standalone synthetic RequestRecord with empty Body and populated MultipartFields also renders cleanly.
	synthRep := &fox.RunReport{
		RunID:     "synth-mp",
		Env:       "sit",
		StartedAt: time.Now(),
		EndedAt:   time.Now(),
		Cases: []fox.CaseReport{{
			ID:    "mp_only",
			Name:  "mp_only",
			State: "failed",
			Steps: []fox.StepReport{{
				Name:  "upload",
				State: "failed",
				Request: &fox.RequestRecord{
					Method: "POST",
					URL:    "https://cgm-sit.example.invalid/v1/upload",
					MultipartFields: []fox.MultipartFieldRecord{
						{Name: "scene", Value: "calibration"},
						{Name: "image", FilePath: "/tmp/secret_dir/sensor.png", ContentType: "image/png", IsFile: true},
					},
				},
			}},
		}},
	}
	synthXML, err := synthRep.MarshalJUnitXML()
	if err != nil || !strings.Contains(string(synthXML), "Request Multipart Fields:") ||
		!strings.Contains(string(synthXML), "image = @sensor.png (image/png)") ||
		strings.Contains(string(synthXML), "secret_dir") {
		t.Fatalf("synthetic MultipartFields fallback failed: err=%v xml=%s", err, string(synthXML))
	}

	// 2. Redacted default ("failure" + RedactMask, PII=true): sensitive header & phone masked in Request Headers / Request Body!
	maskedRed := fox.NewRedactor(fox.RedactMask, true)
	maskedXML, err := rep.MarshalJUnitXMLWithOptions(fox.JUnitReportOptions{Redactor: maskedRed})
	if err != nil {
		t.Fatalf("MarshalJUnitXMLWithOptions masked: %v", err)
	}
	if strings.Contains(string(maskedXML), "tok_bind_secret_123456") || strings.Contains(string(maskedXML), "13800138000") {
		t.Fatalf("masked JUnit XML leaked token or PII phone in request details:\n%s", string(maskedXML))
	}

	// 3. Mode "all": <system-out> includes Request Headers, Request Body, Response Headers, and Response Body for EVERY step!
	allXML, err := rep.MarshalJUnitXMLWithOptions(fox.JUnitReportOptions{
		HTTPDetail: fox.JUnitHTTPDetailAll,
		Redactor:   maskedRed,
	})
	if err != nil {
		t.Fatalf("MarshalJUnitXMLWithOptions(all): %v", err)
	}
	var allDoc parsedJUnitSuites
	if err := xml.Unmarshal(allXML, &allDoc); err != nil {
		t.Fatalf("all JUnit XML unmarshal failed: %v", err)
	}
	allC0 := allDoc.Suites[0].Cases[0]
	if propMap(allC0.Properties)["junit.http_detail"] != "all" {
		t.Fatalf("expected junit.http_detail=all property, got %+v", allC0.Properties)
	}
	for _, want := range []string{
		"X-Client-Ver: 2.1.0",
		"SN_PASS_100",
		"X-Trace-Id: trace-query-001",
		`"status":"online"`,
	} {
		if !strings.Contains(allC0.SystemOut, want) {
			t.Fatalf("mode=all <system-out> missing passed-step detail %q:\n%s", want, allC0.SystemOut)
		}
	}
	if strings.Contains(string(allXML), "tok_bind_secret_123456") || strings.Contains(string(allXML), "13800138000") {
		t.Fatalf("mode=all leaked sensitive values:\n%s", string(allXML))
	}

	// 4. Mode "none": omits Request Headers, Request Body, Multipart Fields, and Response Body Preview even on failed steps!
	noneXML, err := rep.MarshalJUnitXMLWithOptions(fox.JUnitReportOptions{
		HTTPDetail: fox.JUnitHTTPDetailNone,
	})
	if err != nil {
		t.Fatalf("MarshalJUnitXMLWithOptions(none): %v", err)
	}
	var noneDoc parsedJUnitSuites
	if err := xml.Unmarshal(noneXML, &noneDoc); err != nil {
		t.Fatalf("none JUnit XML unmarshal failed: %v", err)
	}
	noneC0 := noneDoc.Suites[0].Cases[0]
	if propMap(noneC0.Properties)["junit.http_detail"] != "none" {
		t.Fatalf("expected junit.http_detail=none property, got %+v", noneC0.Properties)
	}
	for _, forbidden := range []string{"Request Headers:", "Request Body Preview:", "Response Body Preview:", "DEV_9001"} {
		if strings.Contains(noneC0.Failure.Body, forbidden) {
			t.Fatalf("mode=none must omit %q from failure body:\n%s", forbidden, noneC0.Failure.Body)
		}
	}
	if !strings.Contains(noneC0.Failure.Body, "Request: POST https://cgm-sit.example.invalid/v1/device/bind") {
		t.Fatalf("mode=none should keep summary Request line:\n%s", noneC0.Failure.Body)
	}
}

func TestRunnerJUnitHTTPDetailEnvAndOverride(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return jsonHTTPResponse(200, `{"code":0,"echo":"ok_val"}`), nil
	})}
	tc := &fox.TestCase{
		Config: fox.NewConfig("env_detail").WithID("env_detail").SetBaseURL("https://mock.invalid"),
		TestSteps: []fox.IStep{
			fox.NewStep("s").POST("/echo").WithJSON(map[string]any{"hello": "world_payload"}).Validate().AssertEqual("status_code", 200),
		},
	}

	// 1. Invalid FOX_JUNIT_HTTP_DETAIL fails closed with ErrConfig.
	t.Setenv("FOX_JUNIT_HTTP_DETAIL", "verbose_bad")
	badErr := fox.NewRunner(nil).AllowWithoutEnv().WithHTTPClient(client).WithOutput(io.Discard).Run(tc)
	if fox.KindOf(badErr) != fox.ErrConfig {
		t.Fatalf("expected ErrConfig for invalid FOX_JUNIT_HTTP_DETAIL, got %v", badErr)
	}

	// 2. Explicit WithJUnitHTTPDetail overrides invalid env var cleanly.
	junitPath := filepath.Join(t.TempDir(), "out.junit.xml")
	okErr := fox.NewRunner(nil).
		AllowWithoutEnv().
		WithHTTPClient(client).
		WithOutput(io.Discard).
		WithReportDir("").
		WithJUnitReportOut(junitPath).
		WithJUnitHTTPDetail(fox.JUnitHTTPDetailAll).
		Run(tc)
	if okErr != nil {
		t.Fatalf("expected explicit WithJUnitHTTPDetail to override invalid env var, got %v", okErr)
	}
	raw, err := os.ReadFile(junitPath)
	if err != nil || !strings.Contains(string(raw), "world_payload") {
		t.Fatalf("expected passed step request payload in mode=all JUnit XML: err=%v xml=%s", err, string(raw))
	}

	// 3. Valid FOX_JUNIT_HTTP_DETAIL=all is preserved when WithJUnitReportOptions only sets SuiteName.
	t.Setenv("FOX_JUNIT_HTTP_DETAIL", "all")
	junitPath2 := filepath.Join(t.TempDir(), "out2.junit.xml")
	if err := fox.NewRunner(nil).
		AllowWithoutEnv().
		WithHTTPClient(client).
		WithOutput(io.Discard).
		WithReportDir("").
		WithJUnitReportOut(junitPath2).
		WithJUnitReportOptions(fox.JUnitReportOptions{SuiteName: "CustomSuite"}).
		Run(tc); err != nil {
		t.Fatalf("Run with FOX_JUNIT_HTTP_DETAIL=all failed: %v", err)
	}
	raw2, err := os.ReadFile(junitPath2)
	if err != nil || !strings.Contains(string(raw2), `name="CustomSuite"`) || !strings.Contains(string(raw2), "world_payload") {
		t.Fatalf("expected FOX_JUNIT_HTTP_DETAIL=all to be preserved alongside SuiteName: err=%v xml=%s", err, string(raw2))
	}
}

func TestJUnitRawMultipartNeverLeaksPayload(t *testing.T) {
	rawMultipart := strings.Join([]string{
		"--BOUNDARY_RAW_9001",
		`Content-Disposition: form-data; name="password"`,
		"",
		"RAW_MP_SECRET_PW_9001",
		"--BOUNDARY_RAW_9001",
		`Content-Disposition: form-data; name="cert"; filename="/srv/private_dir/client.pem"`,
		"Content-Type: application/x-pem-file",
		"",
		"PRIVATE_PEM_FILE_CONTENT_8899",
		"--BOUNDARY_RAW_9001--",
		"",
	}, "\r\n")

	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return jsonHTTPResponse(500, `{"code":500,"msg":"upload rejected"}`), nil
	})}

	tc := &fox.TestCase{
		Config: fox.NewConfig("raw_mp").WithID("raw_mp").SetBaseURL("https://mock.invalid"),
		TestSteps: []fox.IStep{
			fox.NewStep("raw_with_ct").
				ContinueOnError().
				POST("/upload1").
				WithBody([]byte(rawMultipart), "multipart/form-data; boundary=BOUNDARY_RAW_9001").
				Validate().
				AssertEqual("status_code", 200),
			fox.NewStep("raw_without_ct").
				POST("/upload2").
				WithBody([]byte(rawMultipart), "application/octet-stream").
				Validate().
				AssertEqual("status_code", 200),
		},
	}

	for _, redMode := range []fox.RedactMode{fox.RedactStrict, fox.RedactOff} {
		r := fox.NewRunner(nil).
			AllowWithoutEnv().
			WithRedact(redMode, true).
			WithHTTPClient(client).
			WithOutput(io.Discard)
		_ = r.Run(tc)
		rep := r.LastReport()
		if rep == nil {
			t.Fatal("nil report")
		}
		for _, detail := range []fox.JUnitHTTPDetailMode{
			fox.JUnitHTTPDetailFailure,
			fox.JUnitHTTPDetailAll,
			fox.JUnitHTTPDetailNone,
		} {
			xmlRaw, err := rep.MarshalJUnitXMLWithOptions(fox.JUnitReportOptions{HTTPDetail: detail})
			if err != nil {
				t.Fatalf("MarshalJUnitXMLWithOptions(redact=%s, detail=%s): %v", redMode, detail, err)
			}
			s := string(xmlRaw)
			for _, secret := range []string{"RAW_MP_SECRET_PW_9001", "PRIVATE_PEM_FILE_CONTENT_8899", "private_dir"} {
				if strings.Contains(s, secret) {
					t.Fatalf("raw multipart leaked %q (redact=%s, detail=%s):\n%s", secret, redMode, detail, s)
				}
			}
			if detail != fox.JUnitHTTPDetailNone && !strings.Contains(s, "raw payload omitted") && !strings.Contains(s, "REDACTED multipart payload") {
				t.Fatalf("expected safe multipart placeholder (redact=%s, detail=%s), got:\n%s", redMode, detail, s)
			}
		}
	}
}

func TestJUnitMultipartPrefersStructuredFields(t *testing.T) {
	// 1. Synthetic RequestRecord carrying BOTH unsanitized raw Body and structured MultipartFields.
	rep := &fox.RunReport{
		RunID:     "mp-prefer-structured",
		Env:       "sit",
		StartedAt: time.Now(),
		EndedAt:   time.Now(),
		Cases: []fox.CaseReport{{
			ID:    "mp_case",
			Name:  "mp_case",
			State: "failed",
			Steps: []fox.StepReport{{
				StepID: "s1",
				Name:   "upload",
				State:  "failed",
				Request: &fox.RequestRecord{
					Method:  "POST",
					URL:     "https://mock.invalid/upload",
					Headers: map[string]string{"Content-Type": "multipart/form-data; boundary=xyz"},
					Body:    "--xyz\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nSYNTH_RAW_BODY_SECRET\r\n--xyz--",
					MultipartFields: []fox.MultipartFieldRecord{
						{Name: "password", Value: "STRUCTURED_PW_SECRET"},
						{Name: "scene", Value: "calib"},
						{Name: "doc", FileName: "/srv/host_secret/report.pdf", ContentType: "application/pdf", IsFile: true},
					},
				},
			}},
		}},
	}

	strictRed := fox.NewRedactor(fox.RedactStrict, true)
	for _, detail := range []fox.JUnitHTTPDetailMode{fox.JUnitHTTPDetailFailure, fox.JUnitHTTPDetailAll} {
		xmlRaw, err := rep.MarshalJUnitXMLWithOptions(fox.JUnitReportOptions{
			HTTPDetail: detail,
			Redactor:   strictRed,
		})
		if err != nil {
			t.Fatal(err)
		}
		s := string(xmlRaw)
		for _, forbidden := range []string{"SYNTH_RAW_BODY_SECRET", "STRUCTURED_PW_SECRET", "host_secret"} {
			if strings.Contains(s, forbidden) {
				t.Fatalf("leaked %q in detail=%s:\n%s", forbidden, detail, s)
			}
		}
		for _, want := range []string{"Request Multipart Fields:", "scene = calib", "doc = @report.pdf (application/pdf)"} {
			if !strings.Contains(s, want) {
				t.Fatalf("missing structured field %q in detail=%s:\n%s", want, detail, s)
			}
		}
	}

	// 2. Real Runner structured upload with sensitive form field under RedactStrict.
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return jsonHTTPResponse(400, `{"code":400}`), nil
	})}
	tc := &fox.TestCase{
		Config: fox.NewConfig("real_mp").WithID("real_mp").SetBaseURL("https://mock.invalid"),
		TestSteps: []fox.IStep{
			fox.NewStep("upload").
				POST("/upload").
				WithForm(map[string]any{"password": "REAL_FORM_PW_7788", "scene": "bind"}).
				WithUploadBytes("file", " payload.txt ", "text/plain", []byte("REAL_UPLOADED_FILE_SECRET_BYTES")).
				Validate().
				AssertEqual("status_code", 200),
		},
	}
	r := fox.NewRunner(nil).AllowWithoutEnv().WithRedact(fox.RedactStrict, true).WithHTTPClient(client).WithOutput(io.Discard)
	_ = r.Run(tc)
	realXML, err := r.LastReport().MarshalJUnitXMLWithOptions(fox.JUnitReportOptions{HTTPDetail: fox.JUnitHTTPDetailAll})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(realXML), "REAL_FORM_PW_7788") || strings.Contains(string(realXML), "REAL_UPLOADED_FILE_SECRET_BYTES") {
		t.Fatalf("real Runner structured multipart leaked password or file bytes:\n%s", string(realXML))
	}
}

func TestJUnitRedactsRefererQuerySecrets(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return jsonHTTPResponse(403, `{"code":403}`), nil
	})}
	tc := &fox.TestCase{
		Config: fox.NewConfig("ref_case").WithID("ref_case").SetBaseURL("https://mock.invalid"),
		TestSteps: []fox.IStep{
			fox.NewStep("step_abs").
				ContinueOnError().
				GET("/check1").
				WithHeader("Referer", "https://portal.example.invalid/login?token=REF_QUERY_TOK_1111&scene=web").
				Validate().
				AssertEqual("status_code", 200),
			fox.NewStep("step_rel").
				ContinueOnError().
				GET("/check2").
				WithHeader("referer", "/oauth/authorize?access_token=REF_REL_TOK_2222#jwt=REF_FRAG_TOK_3333").
				Validate().
				AssertEqual("status_code", 200),
			fox.NewStep("step_userinfo_and_bad").
				ContinueOnError().
				GET("/check3").
				WithHeader("Referer", "https://admin:REF_USER_PASS_4444@portal.example.invalid/home").
				Validate().
				AssertEqual("status_code", 200),
			fox.NewStep("step_malformed").
				GET("/check4").
				WithHeader("Referer", "https://portal.example.invalid/login?token=REF_MALFORMED_5555%ZZ").
				Validate().
				AssertEqual("status_code", 200),
		},
	}

	r := fox.NewRunner(nil).AllowWithoutEnv().WithRedact(fox.RedactStrict, true).WithHTTPClient(client).WithOutput(io.Discard)
	_ = r.Run(tc)
	for _, detail := range []fox.JUnitHTTPDetailMode{fox.JUnitHTTPDetailFailure, fox.JUnitHTTPDetailAll} {
		xmlRaw, err := r.LastReport().MarshalJUnitXMLWithOptions(fox.JUnitReportOptions{HTTPDetail: detail})
		if err != nil {
			t.Fatal(err)
		}
		s := string(xmlRaw)
		for _, secret := range []string{
			"REF_QUERY_TOK_1111",
			"REF_REL_TOK_2222",
			"REF_FRAG_TOK_3333",
			"REF_USER_PASS_4444",
			"REF_MALFORMED_5555",
		} {
			if strings.Contains(s, secret) {
				t.Fatalf("Referer secret %q leaked in detail=%s:\n%s", secret, detail, s)
			}
		}
		if !strings.Contains(s, "scene=web") {
			t.Fatalf("expected non-sensitive Referer query param preserved in detail=%s:\n%s", detail, s)
		}
	}
}

func TestJUnitRedactsLocationQuerySecrets(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		resp := jsonHTTPResponse(200, `{"code":0}`)
		resp.Header.Add("Location", "https://app.example.invalid/callback?access_token=LOC_ABS_TOK_6666&ok=1")
		resp.Header.Add("Location", "/relative/cb?api_key=LOC_REL_KEY_7777")
		resp.Header.Set("Content-Location", "https://cdn.example.invalid/item?signature=CONTENT_LOC_SIG_8888")
		return resp, nil
	})}
	tc := &fox.TestCase{
		Config: fox.NewConfig("loc_case").WithID("loc_case").SetBaseURL("https://mock.invalid"),
		TestSteps: []fox.IStep{
			fox.NewStep("redirect_meta").
				GET("/auth/done").
				Validate().
				AssertEqual("status_code", 200),
		},
	}

	r := fox.NewRunner(nil).AllowWithoutEnv().WithRedact(fox.RedactStrict, true).WithHTTPClient(client).WithOutput(io.Discard)
	if err := r.Run(tc); err != nil {
		t.Fatal(err)
	}
	xmlRaw, err := r.LastReport().MarshalJUnitXMLWithOptions(fox.JUnitReportOptions{HTTPDetail: fox.JUnitHTTPDetailAll})
	if err != nil {
		t.Fatal(err)
	}
	s := string(xmlRaw)
	for _, secret := range []string{"LOC_ABS_TOK_6666", "LOC_REL_KEY_7777", "CONTENT_LOC_SIG_8888"} {
		if strings.Contains(s, secret) {
			t.Fatalf("Location/Content-Location secret %q leaked:\n%s", secret, s)
		}
	}
	if !strings.Contains(s, "ok=1") {
		t.Fatalf("expected non-sensitive Location query param preserved:\n%s", s)
	}
}

func TestJUnitReRedactsUntrustedReportMetadata(t *testing.T) {
	now := time.Now()
	untrusted := &fox.RunReport{
		RunID:      "forged-strict-meta",
		Env:        "sit",
		RedactMode: "strict",
		RedactPII:  true,
		StartedAt:  now,
		EndedAt:    now,
		Cases: []fox.CaseReport{{
			ID:         "parent_forged",
			Name:       "parent_forged",
			State:      "failed",
			RedactMode: "strict",
			RedactPII:  true,
			Steps: []fox.StepReport{
				{
					StepID: "s_main",
					Name:   "main_login",
					State:  "failed",
					Request: &fox.RequestRecord{
						Method: "POST",
						URL:    "https://api.example.invalid/login?token=FORGED_URL_TOK_1001",
						Headers: map[string]string{
							"Authorization": "Bearer FORGED_AUTH_TOK_1002",
							"Referer":       "https://api.example.invalid/from?secret=FORGED_REF_SEC_1003",
						},
						Body: `{"password":"FORGED_JSON_PW_1004","phone":"13800138000"}`,
					},
					Response: &fox.ResponseRecord{
						StatusCode:     500,
						Headers:        http.Header{"Location": []string{"/cb?access_token=FORGED_LOC_TOK_1005"}},
						Body:           `{"token":"FORGED_TRUNC_TOK_1006", "broken": `,
						Truncated:      true,
						StageDurations: nil,
					},
				},
				{
					StepID: "s_sub",
					Name:   "call_sub",
					State:  "failed",
					SubCase: &fox.CaseReport{
						ID:         "child_forged",
						Name:       "child_forged",
						State:      "failed",
						RedactMode: "strict",
						RedactPII:  true,
						Steps: []fox.StepReport{{
							StepID: "cs1",
							Name:   "child_req",
							State:  "failed",
							Request: &fox.RequestRecord{
								Method:  "POST",
								URL:     "https://api.example.invalid/sub",
								Headers: map[string]string{"Cookie": "sid=FORGED_SUB_COOKIE_1007"},
								Body:    `{"apiKey":"FORGED_SUB_APIKEY_1008"}`,
							},
						}},
					},
				},
			},
		}},
	}

	// Render with explicit strict Redactor AND with nil Redactor (which inherits report's RedactMode="strict").
	for _, opts := range []fox.JUnitReportOptions{
		{HTTPDetail: fox.JUnitHTTPDetailAll, Redactor: fox.NewRedactor(fox.RedactStrict, true)},
		{HTTPDetail: fox.JUnitHTTPDetailAll},
	} {
		xml1, err := untrusted.MarshalJUnitXMLWithOptions(opts)
		if err != nil {
			t.Fatal(err)
		}
		s := string(xml1)
		for _, secret := range []string{
			"FORGED_URL_TOK_1001",
			"FORGED_AUTH_TOK_1002",
			"FORGED_REF_SEC_1003",
			"FORGED_JSON_PW_1004",
			"13800138000",
			"FORGED_LOC_TOK_1005",
			"FORGED_TRUNC_TOK_1006",
			"FORGED_SUB_COOKIE_1007",
			"FORGED_SUB_APIKEY_1008",
		} {
			if strings.Contains(s, secret) {
				t.Fatalf("forged strict metadata leaked %q:\n%s", secret, s)
			}
		}
	}

	// Caller's original RunReport must remain untouched.
	if !strings.Contains(untrusted.Cases[0].Steps[0].Request.Body, "FORGED_JSON_PW_1004") ||
		!strings.Contains(untrusted.Cases[0].Steps[1].SubCase.Steps[0].Request.Body, "FORGED_SUB_APIKEY_1008") {
		t.Fatal("MarshalJUnitXMLWithOptions mutated caller's original RunReport")
	}

	// Verify strict idempotency on an already properly redacted report.
	red := fox.NewRedactor(fox.RedactStrict, true)
	xmlFirst, err := untrusted.MarshalJUnitXMLWithOptions(fox.JUnitReportOptions{HTTPDetail: fox.JUnitHTTPDetailAll, Redactor: red})
	if err != nil {
		t.Fatal(err)
	}
	rawRepJSON, err := json.Marshal(untrusted)
	if err != nil {
		t.Fatal(err)
	}
	var alreadyRedactedRep fox.RunReport
	if err := json.Unmarshal(rawRepJSON, &alreadyRedactedRep); err != nil {
		t.Fatal(err)
	}
	red.RedactCaseReport(&alreadyRedactedRep.Cases[0])
	xmlSecond, err := alreadyRedactedRep.MarshalJUnitXMLWithOptions(fox.JUnitReportOptions{HTTPDetail: fox.JUnitHTTPDetailAll, Redactor: red})
	if err != nil {
		t.Fatal(err)
	}
	if string(xmlFirst) != string(xmlSecond) {
		t.Fatalf("repeated JUnit redaction is not idempotent:\nfirst:\n%s\nsecond:\n%s", string(xmlFirst), string(xmlSecond))
	}
}

func TestJUnitMultipartFileNameCrossPlatform(t *testing.T) {
	rep := &fox.RunReport{
		RunID:     "cross-platform-fn",
		Env:       "sit",
		StartedAt: time.Now(),
		EndedAt:   time.Now(),
		Cases: []fox.CaseReport{{
			ID:    "fn_case",
			Name:  "fn_case",
			State: "failed",
			Steps: []fox.StepReport{{
				StepID: "s1",
				Name:   "upload_files",
				State:  "failed",
				Request: &fox.RequestRecord{
					Method: "POST",
					URL:    "https://mock.invalid/upload",
					MultipartFields: []fox.MultipartFieldRecord{
						{Name: "unix_fn", FileName: "/srv/dir_private_unix/sensor_unix.png", ContentType: "image/png", IsFile: true},
						{Name: "win_fn", FileName: `C:\win_private_dir\sub\sensor_win.png`, ContentType: "image/png", IsFile: true},
						{Name: "win_drive_rel", FileName: `D:drive_secret\sensor_rel.png`, IsFile: true},
						{Name: "unc_fn", FileName: `\\corp_host\share_secret\folder\sensor_unc.png`, IsFile: true},
						{Name: "unc_root_only", FileName: `\\corp_host\share_secret`, IsFile: true},
						{Name: "win_path_fallback", FilePath: `E:\fallback_secret\calib.csv`, ContentType: "text/csv", IsFile: true},
						{Name: "empty_fn", FileName: "   ", FilePath: "..", IsFile: true},
					},
				},
			}},
		}},
	}

	xmlRaw, err := rep.MarshalJUnitXMLWithOptions(fox.JUnitReportOptions{HTTPDetail: fox.JUnitHTTPDetailAll})
	if err != nil {
		t.Fatal(err)
	}
	s := string(xmlRaw)
	for _, secretDir := range []string{
		"dir_private_unix",
		"win_private_dir",
		"drive_secret",
		"corp_host",
		"share_secret",
		"fallback_secret",
	} {
		if strings.Contains(s, secretDir) {
			t.Fatalf("leaked host directory segment %q in JUnit XML:\n%s", secretDir, s)
		}
	}
	for _, want := range []string{
		"unix_fn = @sensor_unix.png (image/png)",
		"win_fn = @sensor_win.png (image/png)",
		"win_drive_rel = @sensor_rel.png",
		"unc_fn = @sensor_unc.png",
		"unc_root_only = @file",
		"win_path_fallback = @calib.csv (text/csv)",
		"empty_fn = @file",
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("missing sanitized filename %q in JUnit XML:\n%s", want, s)
		}
	}
}

func TestJUnitUploadBytesAbsoluteFileName(t *testing.T) {
	var wireContentDisp string
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		raw, _ := io.ReadAll(req.Body)
		wireContentDisp = string(raw)
		return jsonHTTPResponse(500, `{"code":500}`), nil
	})}

	tc := &fox.TestCase{
		Config: fox.NewConfig("upload_abs").WithID("upload_abs").SetBaseURL("https://mock.invalid"),
		TestSteps: []fox.IStep{
			fox.NewStep("upload").
				POST("/v1/upload").
				WithUploadBytes("unix_img", "/srv/host_private_mac/sensor.png", "image/png", []byte("PNGDATA")).
				WithUploadBytes("win_img", `C:\host_private_win\calib.png`, "image/png", []byte("PNGDATA2")).
				Validate().
				AssertEqual("status_code", 200),
		},
	}

	r := fox.NewRunner(nil).AllowWithoutEnv().WithRedact(fox.RedactStrict, true).WithHTTPClient(client).WithOutput(io.Discard)
	_ = r.Run(tc)
	// Wire upload behavior itself is preserved.
	if !strings.Contains(wireContentDisp, "sensor.png") {
		t.Fatalf("unexpected wire multipart body: %s", wireContentDisp)
	}

	rep := r.LastReport()
	reqRec := rep.Cases[0].Steps[0].Request
	for _, secretDir := range []string{"host_private_mac", "host_private_win"} {
		if strings.Contains(reqRec.Body, secretDir) || strings.Contains(strings.Join(reqRec.MultipartCurl, " "), secretDir) {
			t.Fatalf("RequestRecord summary/cURL leaked %q: body=%s curl=%v", secretDir, reqRec.Body, reqRec.MultipartCurl)
		}
	}

	xmlRaw, err := rep.MarshalJUnitXMLWithOptions(fox.JUnitReportOptions{HTTPDetail: fox.JUnitHTTPDetailAll})
	if err != nil {
		t.Fatal(err)
	}
	s := string(xmlRaw)
	if strings.Contains(s, "host_private_mac") || strings.Contains(s, "host_private_win") {
		t.Fatalf("JUnit XML leaked host directory from WithUploadBytes:\n%s", s)
	}
	if !strings.Contains(s, "unix_img = @sensor.png (image/png)") || !strings.Contains(s, "win_img = @calib.png (image/png)") {
		t.Fatalf("expected clean base filenames in JUnit XML:\n%s", s)
	}
}

func TestJUnitMultipleFailedSteps(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		switch req.URL.Path {
		case "/v1/step1":
			return jsonHTTPResponse(400, `{"code":4001,"msg":"first step bad request"}`), nil
		case "/v1/step2":
			return jsonHTTPResponse(502, `{"code":5002,"msg":"second step gateway error"}`), nil
		default:
			return jsonHTTPResponse(200, `{"code":0}`), nil
		}
	})}

	tc := &fox.TestCase{
		Config: fox.NewConfig("multi_fail").WithID("multi_fail").SetBaseURL("https://mock.invalid"),
		TestSteps: []fox.IStep{
			fox.NewStep("创建设备失败").
				ContinueOnError().
				POST("/v1/step1").
				WithJSON(map[string]any{"reqTag": "REQ_FIRST_STEP_PAYLOAD"}).
				Validate().
				AssertEqual("status_code", 200),
			fox.NewStep("中间成功探活").
				GET("/v1/ok").
				Validate().
				AssertEqual("status_code", 200),
			fox.NewStep("解绑清理失败").
				AlwaysRun().
				POST("/v1/step2").
				WithJSON(map[string]any{"reqTag": "REQ_SECOND_STEP_PAYLOAD"}).
				Validate().
				AssertEqual("status_code", 200),
		},
	}

	r := fox.NewRunner(nil).AllowWithoutEnv().WithHTTPClient(client).WithOutput(io.Discard)
	_ = r.Run(tc)
	xmlRaw, err := r.LastReport().MarshalJUnitXML()
	if err != nil {
		t.Fatal(err)
	}
	var doc parsedJUnitSuites
	if err := xml.Unmarshal(xmlRaw, &doc); err != nil {
		t.Fatal(err)
	}
	failNode := doc.Suites[0].Cases[0].Failure
	if failNode == nil {
		t.Fatal("expected <failure>")
	}
	if !strings.HasPrefix(failNode.Message, "[创建设备失败]") || utf8.RuneCountInString(failNode.Message) > 120 {
		t.Fatalf("unexpected <failure message>: %q", failNode.Message)
	}
	for _, want := range []string{
		"Failed Step [1/2]: 创建设备失败",
		"REQ_FIRST_STEP_PAYLOAD",
		"first step bad request",
		"Failed Step [2/2]: 解绑清理失败",
		"REQ_SECOND_STEP_PAYLOAD",
		"second step gateway error",
	} {
		if !strings.Contains(failNode.Body, want) {
			t.Fatalf("<failure> body missing %q:\n%s", want, failNode.Body)
		}
	}
}

func TestJUnitNestedMultipleFailedSteps(t *testing.T) {
	now := time.Now()
	rep := &fox.RunReport{
		RunID:     "nested-multi-fail",
		Env:       "sit",
		StartedAt: now,
		EndedAt:   now,
		Cases: []fox.CaseReport{
			{
				ID:    "nested_failure_case",
				Name:  "nested_failure_case",
				State: "failed",
				Steps: []fox.StepReport{
					{
						StepID: "p1",
						Name:   "子流程调用",
						State:  "failed",
						SubCase: &fox.CaseReport{
							ID:    "sub_case",
							Name:  "sub_case",
							State: "failed",
							Steps: []fox.StepReport{
								{
									StepID:   "sub1",
									Name:     "子步骤A",
									State:    "failed",
									Request:  &fox.RequestRecord{Method: "POST", URL: "https://mock.invalid/subA", Body: `{"step":"SUB_A_REQ"}`},
									Response: &fox.ResponseRecord{StatusCode: 400, Body: `{"err":"SUB_A_RESP"}`},
									Assertions: []fox.AssertionRecord{
										{Field: "status_code", Kind: "equal", Expected: 200, Actual: 400, Passed: false},
									},
								},
								{
									StepID:   "sub2",
									Name:     "子步骤B",
									State:    "failed",
									Request:  &fox.RequestRecord{Method: "POST", URL: "https://mock.invalid/subB", Body: `{"step":"SUB_B_REQ"}`},
									Response: &fox.ResponseRecord{StatusCode: 500, Body: `{"err":"SUB_B_RESP"}`},
									Assertions: []fox.AssertionRecord{
										{Field: "status_code", Kind: "equal", Expected: 200, Actual: 500, Passed: false},
									},
								},
							},
						},
					},
				},
			},
			{
				ID:        "nested_error_case",
				Name:      "nested_error_case",
				State:     "internal_error",
				ErrorKind: fox.ErrInternal,
				Error:     "panic in cleanup hook",
				Steps: []fox.StepReport{
					{
						StepID:  "e1",
						Name:    "步骤异常一",
						State:   "failed",
						Request: &fox.RequestRecord{Method: "POST", URL: "https://mock.invalid/err1", Body: `{"errReq":"ERR_1_PAYLOAD"}`},
						Error:   "transport reset",
					},
					{
						StepID:  "e2",
						Name:    "步骤异常二",
						State:   "internal_error",
						Request: &fox.RequestRecord{Method: "POST", URL: "https://mock.invalid/err2", Body: `{"errReq":"ERR_2_PAYLOAD"}`},
						Error:   "panic in hook",
					},
				},
			},
		},
	}

	xmlRaw, err := rep.MarshalJUnitXML()
	if err != nil {
		t.Fatal(err)
	}
	var doc parsedJUnitSuites
	if err := xml.Unmarshal(xmlRaw, &doc); err != nil {
		t.Fatal(err)
	}

	fBody := doc.Suites[0].Cases[0].Failure.Body
	for _, want := range []string{
		"Failed Step [1/2]: 子流程调用 -> 子步骤A",
		"SUB_A_REQ",
		"SUB_A_RESP",
		"Failed Step [2/2]: 子流程调用 -> 子步骤B",
		"SUB_B_REQ",
		"SUB_B_RESP",
	} {
		if !strings.Contains(fBody, want) {
			t.Fatalf("nested <failure> body missing %q:\n%s", want, fBody)
		}
	}

	eBody := doc.Suites[0].Cases[1].Error.Body
	for _, want := range []string{
		"Failed Step [1/2]: 步骤异常一",
		"ERR_1_PAYLOAD",
		"Step Error: transport reset",
		"Failed Step [2/2]: 步骤异常二",
		"ERR_2_PAYLOAD",
		"Step Error: panic in hook",
	} {
		if !strings.Contains(eBody, want) {
			t.Fatalf("multi-step <error> body missing %q:\n%s", want, eBody)
		}
	}
}

func TestJUnitHeaderTruncationSingleLine(t *testing.T) {
	longChinese := strings.Repeat("长头部测试内容", 60) // 60 * 21 = 1260 UTF-8 bytes
	rep := &fox.RunReport{
		RunID:     "single-line-trunc",
		Env:       "sit",
		StartedAt: time.Now(),
		EndedAt:   time.Now(),
		Cases: []fox.CaseReport{{
			ID:    "trunc_case",
			Name:  "trunc_case",
			State: "failed",
			Steps: []fox.StepReport{{
				StepID: "s1",
				Name:   "trunc_step",
				State:  "failed",
				Request: &fox.RequestRecord{
					Method:  "POST",
					URL:     "https://mock.invalid/trunc",
					Headers: map[string]string{"X-Long-Req-Header": longChinese},
					MultipartFields: []fox.MultipartFieldRecord{
						{Name: "long_field", Value: longChinese},
					},
				},
				Response: &fox.ResponseRecord{
					StatusCode: 500,
					Headers:    http.Header{"X-Long-Resp-Header": []string{longChinese}},
					Body:       strings.Repeat("多行响应内容\n", 300),
				},
			}},
		}},
	}

	xmlRaw, err := rep.MarshalJUnitXMLWithOptions(fox.JUnitReportOptions{HTTPDetail: fox.JUnitHTTPDetailAll})
	if err != nil {
		t.Fatal(err)
	}
	var doc parsedJUnitSuites
	if err := xml.Unmarshal(xmlRaw, &doc); err != nil {
		t.Fatalf("XML unmarshal failed: %v", err)
	}
	failBody := doc.Suites[0].Cases[0].Failure.Body
	if !utf8.ValidString(failBody) {
		t.Fatal("truncated failure body produced invalid UTF-8")
	}

	foundReqHdr, foundRespHdr, foundMP := false, false, false
	for _, line := range strings.Split(failBody, "\n") {
		if strings.HasPrefix(line, "  X-Long-Req-Header: ") {
			foundReqHdr = true
			val := strings.TrimPrefix(line, "  X-Long-Req-Header: ")
			if !strings.HasSuffix(val, "...[truncated]") || len(val) > 512 {
				t.Fatalf("request header value not single-line truncated within 512B (len=%d): %q", len(val), val)
			}
		}
		if strings.HasPrefix(line, "  X-Long-Resp-Header: ") {
			foundRespHdr = true
			val := strings.TrimPrefix(line, "  X-Long-Resp-Header: ")
			if !strings.HasSuffix(val, "...[truncated]") || len(val) > 512 {
				t.Fatalf("response header value not single-line truncated within 512B (len=%d): %q", len(val), val)
			}
		}
		if strings.HasPrefix(line, "  long_field = ") {
			foundMP = true
			val := strings.TrimPrefix(line, "  long_field = ")
			if !strings.HasSuffix(val, "...[truncated]") || len(val) > 256 {
				t.Fatalf("multipart field value not single-line truncated within 256B (len=%d): %q", len(val), val)
			}
		}
	}
	if !foundReqHdr || !foundRespHdr || !foundMP {
		t.Fatalf("missing truncated lines (req=%v resp=%v mp=%v) in:\n%s", foundReqHdr, foundRespHdr, foundMP, failBody)
	}
	// Multi-line response body preview still uses its own "\n...[truncated]" marker line.
	if !strings.Contains(failBody, "\n...[truncated]") {
		t.Fatalf("expected multi-line response body truncation marker in:\n%s", failBody)
	}
}

func TestJUnitSubCaseSensitiveVarsPropagatedToParentFailureAndPlatformMode(t *testing.T) {
	const (
		subTicketSecret = "SUB_TICKET_SECRET_99001122"
		subShortSecret  = "violet"
	)
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		switch req.URL.Path {
		case "/sub/issue":
			return jsonHTTPResponse(200, `{"sub_ticket":"`+subTicketSecret+`","sub_pin":"`+subShortSecret+`"}`), nil
		default:
			return jsonHTTPResponse(500, `{"err":"rejected ticket `+subTicketSecret+`","users":{"user_`+subShortSecret+`":true}}`), nil
		}
	})}

	makeParent := func() *fox.TestCase {
		subCase := &fox.TestCase{
			Config: fox.NewConfig("sub_ticket_issuer").AsSubCase().SensitiveVars("sub_ticket", "sub_pin").ExportVars("sub_ticket", "sub_pin"),
			TestSteps: []fox.IStep{
				fox.NewStep("issue").GET("/sub/issue").
					Extract().
					WithJSONPath("$.sub_ticket", "sub_ticket").
					WithJSONPath("$.sub_pin", "sub_pin").
					Validate().AssertEqual("status_code", 200),
			},
		}
		return &fox.TestCase{
			Config: fox.NewConfig("parent_order_fail").WithID("parent_order_fail").SetBaseURL("https://mock.invalid"),
			TestSteps: []fox.IStep{
				fox.NewStep("call_sub").CallRefCase(subCase).Export("sub_ticket", "sub_pin"),
				fox.NewStep("submit_order").
					POST("/order").
					WithJSON(map[string]any{"ticket_ctx": "$sub_ticket"}).
					Validate().AssertEqual("status_code", 200),
			},
		}
	}

	// 1. Direct Runner under RedactStrict.
	rStrict := fox.NewRunner(nil).AllowWithoutEnv().WithRedact(fox.RedactStrict, true).WithHTTPClient(client).WithOutput(io.Discard)
	runErr := rStrict.Run(makeParent())
	if runErr == nil {
		t.Fatal("expected parent step failure")
	}
	for _, detail := range []fox.JUnitHTTPDetailMode{fox.JUnitHTTPDetailFailure, fox.JUnitHTTPDetailAll} {
		xmlRaw, err := rStrict.LastReport().MarshalJUnitXMLWithOptions(fox.JUnitReportOptions{HTTPDetail: detail})
		if err != nil {
			t.Fatal(err)
		}
		for _, sec := range []string{subTicketSecret, subShortSecret} {
			if strings.Contains(string(xmlRaw), sec) || strings.Contains(runErr.Error(), sec) {
				t.Fatalf("strict JUnit (detail=%s) or error leaked sub-case SensitiveVar %q:\nerr=%v\nxml=%s", detail, sec, runErr, string(xmlRaw))
			}
		}
	}

	// 2. Multi-tenant RunPlatform starting from RedactOff (platformMode clamps floor to RedactMask).
	dir := t.TempDir()
	junitOut := filepath.Join(dir, "platform.junit.xml")
	suite := fox.NewSuite()
	_ = suite.Register(fox.CaseEntry{ID: "plat_parent", Factory: func() fox.ITestCase { return makeParent() }})
	_, platErr := fox.NewRunner(nil).AllowWithoutEnv().WithRedact(fox.RedactOff, false).WithHTTPClient(client).WithOutput(io.Discard).RunPlatform(fox.PlatformRunConfig{
		TenantID:         "tenant_1",
		ProjectID:        "proj_1",
		BusinessModuleID: "mod_1",
		WorkDir:          dir,
		ReportFormats:    []fox.ReportFormat{fox.ReportFormatNone},
		JUnitReportOut:   junitOut,
		JUnitHTTPDetail:  fox.JUnitHTTPDetailAll,
	}, suite.List())
	if platErr == nil {
		t.Fatal("expected platform run failure")
	}
	platXML, err := os.ReadFile(junitOut)
	if err != nil {
		t.Fatal(err)
	}
	for _, sec := range []string{subTicketSecret, subShortSecret} {
		if strings.Contains(string(platXML), sec) || strings.Contains(platErr.Error(), sec) {
			t.Fatalf("platformMode JUnit XML leaked sub-case SensitiveVar %q:\nerr=%v\nxml=%s", sec, platErr, string(platXML))
		}
	}
}

func TestJUnitRedirectCookiesRefreshOriginLinkAndUserinfoRedaction(t *testing.T) {
	const (
		hopCookieSec = "ROTATED_SID_77889900"
		hopQuerySec  = "violet"
		refreshSec   = "REFRESH_KEY_1122"
		linkTokSec   = "LINK_TOK_3344"
		origUserSec  = "orig_user"
		origPassSec  = "orig_pass_99"
	)
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		switch req.URL.Path {
		case "/start":
			resp := jsonHTTPResponse(http.StatusFound, `{"redirect":1}`)
			resp.Header.Set("Location", "https://mock.invalid/mid?token="+hopQuerySec)
			resp.Header.Add("Set-Cookie", "sid="+hopCookieSec+"; Path=/")
			resp.Request = req
			return resp, nil
		case "/mid":
			resp := jsonHTTPResponse(http.StatusFound, `{"redirect":2}`)
			resp.Header.Set("Location", "https://mock.invalid/final")
			resp.Header.Add("Set-Cookie", "sid=FINAL_SID_0000; Path=/")
			resp.Request = req
			return resp, nil
		default:
			resp := jsonHTTPResponse(http.StatusForbidden, `{"echo_sid":"`+hopCookieSec+`","users":{"user_`+hopQuerySec+`":true}}`)
			resp.Header.Set("Refresh", "0; url=https://mock.invalid/reauth?api_key="+refreshSec)
			resp.Header.Set("Origin", "https://"+origUserSec+":"+origPassSec+"@idp.example.invalid")
			resp.Header.Set("Link", `</next?token=`+linkTokSec+`>; rel="next"`)
			resp.Header.Set("X-Original-Url", hopQuerySec+"@internal.host/admin")
			resp.Request = req
			return resp, nil
		}
	})}

	tc := &fox.TestCase{
		Config: fox.NewConfig("redir_junit").WithID("redir_junit").SetBaseURL("https://mock.invalid").WithCookieJar(true),
		TestSteps: []fox.IStep{
			fox.NewStep("post_redirect").
				POST("/start").
				WithJSON(map[string]any{"hello": "world"}).
				Validate().AssertEqual("status_code", 200),
		},
	}
	r := fox.NewRunner(nil).AllowWithoutEnv().WithRedact(fox.RedactStrict, true).WithHTTPClient(client).WithOutput(io.Discard)
	_ = r.Run(tc)

	xmlRaw, err := r.LastReport().MarshalJUnitXMLWithOptions(fox.JUnitReportOptions{HTTPDetail: fox.JUnitHTTPDetailAll})
	if err != nil {
		t.Fatal(err)
	}
	s := string(xmlRaw)
	for _, sec := range []string{hopCookieSec, hopQuerySec, refreshSec, linkTokSec, origUserSec, origPassSec} {
		if strings.Contains(s, sec) {
			t.Fatalf("JUnit XML leaked redirect/URL-header secret %q:\n%s", sec, s)
		}
	}
	if !strings.Contains(s, "redirects=2") {
		t.Fatalf("expected redirects=2 in <failure> Request summary line:\n%s", s)
	}
}

func TestJUnitPlaintextMalformedJSONTruncatedXMLAndPreambleMultipart(t *testing.T) {
	rawRespMP := "--RESP_BND\r\nContent-Disposition: form-data; name=\"part1\"\r\n\r\nRAW_RESP_MP_BYTES\r\n--RESP_BND--\r\n"
	preambleReqMP := "RFC 2046 preamble line before boundary\r\n--PRE_BND\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nPREAMBLE_MP_PW_9090\r\n--PRE_BND--\r\n"

	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		switch req.URL.Path {
		case "/plain":
			resp := jsonHTTPResponse(500, "upstream error password=PLAIN_PW_1234 cb=https://cb.invalid/hook?token=PLAIN_URL_TOK_5678")
			resp.Header.Set("Content-Type", "text/plain")
			return resp, nil
		case "/badjson1":
			return jsonHTTPResponse(500, `{"pin":839201,"password":"UNCLOSED_JSON_PW_7788`), nil
		case "/badjson2":
			return jsonHTTPResponse(500, `{"tokens":["ARR_TOK_111","ARR_TOK_222"`), nil
		case "/preamble":
			resp := jsonHTTPResponse(500, `{"msg":"fail"}`)
			return resp, nil
		default:
			resp := jsonHTTPResponse(500, rawRespMP)
			resp.Header.Set("Content-Type", "multipart/mixed; boundary=RESP_BND")
			return resp, nil
		}
	})}

	tc := &fox.TestCase{
		Config: fox.NewConfig("unstructured_junit").WithID("unstructured_junit").SetBaseURL("https://mock.invalid"),
		TestSteps: []fox.IStep{
			fox.NewStep("s_plain").ContinueOnError().GET("/plain").Validate().AssertEqual("status_code", 200),
			fox.NewStep("s_json1").ContinueOnError().GET("/badjson1").Validate().AssertEqual("status_code", 200),
			fox.NewStep("s_json2").ContinueOnError().GET("/badjson2").Validate().AssertEqual("status_code", 200),
			fox.NewStep("s_preamble").ContinueOnError().POST("/preamble").WithBody([]byte(preambleReqMP), "text/plain").Validate().AssertEqual("status_code", 200),
			fox.NewStep("s_respmp").GET("/respmp").Validate().AssertEqual("status_code", 200),
		},
	}

	r := fox.NewRunner(nil).AllowWithoutEnv().WithRedact(fox.RedactStrict, true).WithHTTPClient(client).WithOutput(io.Discard)
	_ = r.Run(tc)
	xmlStrict, err := r.LastReport().MarshalJUnitXMLWithOptions(fox.JUnitReportOptions{HTTPDetail: fox.JUnitHTTPDetailAll})
	if err != nil {
		t.Fatal(err)
	}
	for _, sec := range []string{"PLAIN_PW_1234", "PLAIN_URL_TOK_5678", "839201", "UNCLOSED_JSON_PW_7788", "ARR_TOK_111", "PREAMBLE_MP_PW_9090", "RAW_RESP_MP_BYTES"} {
		if strings.Contains(string(xmlStrict), sec) {
			t.Fatalf("strict JUnit XML leaked %q:\n%s", sec, string(xmlStrict))
		}
	}

	// Verify RedactOff raw multipart response body still renders safe placeholder in JUnit XML,
	// and offline strict export of truncated SOAP XML masks unclosed <Password>.
	rOff := fox.NewRunner(nil).AllowWithoutEnv().WithRedact(fox.RedactOff, false).WithHTTPClient(client).WithOutput(io.Discard)
	_ = rOff.Run(&fox.TestCase{
		Config:    fox.NewConfig("off_mp_resp").SetBaseURL("https://mock.invalid"),
		TestSteps: []fox.IStep{fox.NewStep("s").GET("/respmp").Validate().AssertEqual("status_code", 200)},
	})
	xmlOff, err := rOff.LastReport().MarshalJUnitXMLWithOptions(fox.JUnitReportOptions{HTTPDetail: fox.JUnitHTTPDetailAll})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(xmlOff), "RAW_RESP_MP_BYTES") || !strings.Contains(string(xmlOff), "raw payload omitted") {
		t.Fatalf("RedactOff raw multipart response body must emit safe placeholder, got:\n%s", string(xmlOff))
	}

	truncSOAPRep := &fox.RunReport{
		RunID:     "trunc-soap",
		Env:       "sit",
		StartedAt: time.Now(),
		EndedAt:   time.Now(),
		Cases: []fox.CaseReport{{
			ID:    "soap_case",
			Name:  "soap_case",
			State: "failed",
			Steps: []fox.StepReport{{
				StepID: "s1",
				Name:   "soap_login",
				State:  "failed",
				Response: &fox.ResponseRecord{
					StatusCode: 500,
					Headers:    http.Header{"Content-Type": []string{"application/soap+xml"}},
					Body:       `<soap:Envelope><soap:Body><Password>TRUNC_SOAP_SECRET_4455`,
					Truncated:  true,
				},
			}},
		}},
	}
	soapXML, err := truncSOAPRep.MarshalJUnitXMLWithOptions(fox.JUnitReportOptions{
		HTTPDetail: fox.JUnitHTTPDetailAll,
		Redactor:   fox.NewRedactor(fox.RedactStrict, true),
	})
	if err != nil || strings.Contains(string(soapXML), "TRUNC_SOAP_SECRET_4455") {
		t.Fatalf("truncated SOAP XML leaked secret: err=%v xml=%s", err, string(soapXML))
	}
}

func TestJUnitAssertionFiveFieldsAsteriskTokensAndURLIdempotency(t *testing.T) {
	const (
		starSecret       = "ki****wi"
		dotSecret        = "amber.sky"
		shortQuoteSecret = `ab"cd`
		longQuoteSecret  = `ab"cd\ef_secret_1234`
		urlSecret        = "ERR_URL_TOK_123456"
		incSecret        = "INC_URL_TOK_789012"
	)
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		body, _ := json.Marshal(map[string]any{
			"token":      starSecret,
			"api_key":    dotSecret,
			"api_secret": shortQuoteSecret,
			"password":   longQuoteSecret,
			"users": map[string]any{
				starSecret:       true,
				shortQuoteSecret: true,
				"amber":          map[string]any{"sky": "leaf_val"},
			},
			"echo": longQuoteSecret,
			"cb":   "https://idp.example.invalid/oauth?token=" + urlSecret,
		})
		return jsonHTTPResponse(200, string(body)), nil
	})}

	tc := &fox.TestCase{
		Config: fox.NewConfig("assert_five").WithID("assert_five").SetBaseURL("https://mock.invalid"),
		TestSteps: []fox.IStep{
			fox.NewStep("check").
				GET("/profile").
				Validate().
				AssertEqual("$.users."+dotSecret, "mismatch", "check user "+starSecret).
				AssertEqual("$.users['"+shortQuoteSecret+"']", false).
				AssertEqual("$.echo", "expected_other").
				AssertEqual("$.cb", "expected_cb"),
		},
	}
	// Run with RedactOff first so offline JUnit strict rendering harvests all secrets
	// (including short tokens like "amber.sky" used in IncompleteReason) and proves idempotency.
	r := fox.NewRunner(nil).AllowWithoutEnv().WithRedact(fox.RedactOff, false).WithHTTPClient(client).WithOutput(io.Discard)
	_ = r.Run(tc)

	rep := r.LastReport()
	comp := false
	rep.Complete = &comp
	rep.IncompleteReason = "aborted at https://idp.example.invalid/cancel?token=" + incSecret + " user=" + dotSecret + " secret=" + shortQuoteSecret

	strictRed := fox.NewRedactor(fox.RedactStrict, true)
	xml1, err := rep.MarshalJUnitXMLWithOptions(fox.JUnitReportOptions{HTTPDetail: fox.JUnitHTTPDetailAll, Redactor: strictRed})
	if err != nil {
		t.Fatal(err)
	}
	// Also verify re-rendering an already strict-redacted report stays 100% byte-for-byte idempotent.
	rStrict := fox.NewRunner(nil).AllowWithoutEnv().WithRedact(fox.RedactStrict, true).WithHTTPClient(client).WithOutput(io.Discard)
	_ = rStrict.Run(tc)
	repStrict := rStrict.LastReport()
	repStrictPass1, err := repStrict.MarshalJUnitXMLWithOptions(fox.JUnitReportOptions{HTTPDetail: fox.JUnitHTTPDetailAll})
	if err != nil {
		t.Fatal(err)
	}
	repStrictPass2, err := repStrict.MarshalJUnitXMLWithOptions(fox.JUnitReportOptions{HTTPDetail: fox.JUnitHTTPDetailAll, Redactor: fox.NewRedactor(fox.RedactStrict, true)})
	if err != nil {
		t.Fatal(err)
	}
	if string(repStrictPass1) != string(repStrictPass2) {
		t.Fatalf("MarshalJUnitXMLWithOptions not idempotent across passes:\nxml1=%s\nxml2=%s", string(repStrictPass1), string(repStrictPass2))
	}

	for label, s := range map[string]string{"offline-upgrade": string(xml1), "in-process-strict": string(repStrictPass1)} {
		for _, needle := range []string{starSecret, dotSecret, shortQuoteSecret, `ab\"cd`, longQuoteSecret, urlSecret, incSecret, "] len="} {
			if strings.Contains(s, needle) {
				t.Fatalf("%s JUnit XML leaked or double-corrupted %q:\n%s", label, needle, s)
			}
		}
	}
}

func TestJUnitSupplementarySinkAndTeardownErrorsVisible(t *testing.T) {
	now := time.Now()
	rep := &fox.RunReport{
		RunID:     "supp-errors",
		Env:       "sit",
		StartedAt: now,
		EndedAt:   now,
		Cases: []fox.CaseReport{{
			ID:    "supp_case",
			Name:  "supp_case",
			State: "failed",
			Error: "teardown cleanup failed",
			Steps: []fox.StepReport{
				{
					StepID:   "s1",
					Name:     "pass_assert_fail_teardown",
					State:    "failed",
					Request:  &fox.RequestRecord{Method: "POST", URL: "https://mock.invalid/a"},
					Response: &fox.ResponseRecord{StatusCode: 200, Body: `{"ok":true}`},
					Assertions: []fox.AssertionRecord{
						{Field: "status_code", Kind: "equal", Expected: 200, Actual: 200, Passed: true},
					},
					Error: "step \"pass_assert_fail_teardown\" teardown hook failed: db cleanup timeout",
				},
				{
					StepID:   "s2",
					Name:     "fail_assert_and_filesink",
					State:    "failed",
					Request:  &fox.RequestRecord{Method: "POST", URL: "https://mock.invalid/b"},
					Response: &fox.ResponseRecord{StatusCode: 500, Body: `{"ok":false}`},
					Assertions: []fox.AssertionRecord{
						{Field: "status_code", Kind: "equal", Expected: 200, Actual: 500, Passed: false},
					},
					Error: "assertion failed\nFileSink(\"out.csv\") flush: disk full",
				},
			},
		}},
	}
	xmlRaw, err := rep.MarshalJUnitXML()
	if err != nil {
		t.Fatal(err)
	}
	var doc parsedJUnitSuites
	if err := xml.Unmarshal(xmlRaw, &doc); err != nil {
		t.Fatal(err)
	}
	c := doc.Suites[0].Cases[0]
	if !strings.Contains(c.SystemOut, "db cleanup timeout") {
		t.Fatalf("expected teardown error in <system-out> even when assertions passed:\n%s", c.SystemOut)
	}
	if !strings.Contains(c.Failure.Body, "Step Error:") || !strings.Contains(c.Failure.Body, "disk full") {
		t.Fatalf("expected supplementary FileSink Step Error in <failure>:\n%s", c.Failure.Body)
	}
}

func TestJUnitFinalReviewEncodedURLMultipartTaintForgedAndXML(t *testing.T) {
	oversizedNote := strings.Repeat("n", (256<<10)+1)
	overBudgetMP := "--bnd\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\n" + oversizedNote +
		"\r\n--bnd\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nCREDMARK_JUNIT_BUDGET\r\n--bnd--\r\n"
	longPreambleMP := strings.Repeat("p", 8192) +
		"\r\n--pre\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nCREDMARK_JUNIT_PRE\r\n--pre--\r\n"

	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		switch req.URL.Path {
		case "/url":
			h := make(http.Header)
			h.Set("Content-Type", "application/json")
			h.Add("Link", "</p#access_token=a%26CREDMARK_JUNIT_LNK>; rel=next")
			h.Set("Location", "/p;token=a%2FCREDMARK_JUNIT_LOC")
			return &http.Response{
				StatusCode: 500,
				Header:     h,
				Body:       io.NopCloser(strings.NewReader(`{"user_a&CREDMARK_JUNIT_LNK":true,"user_a/CREDMARK_JUNIT_LOC":true}`)),
				Request:    req,
			}, nil
		case "/pre":
			return jsonHTTPResponse(500, `{"user_CREDMARK_JUNIT_PRE":true}`), nil
		case "/budget":
			return jsonHTTPResponse(500, `{"user_CREDMARK_JUNIT_BUDGET":true}`), nil
		case "/xml":
			h := make(http.Header)
			h.Set("Content-Type", "application/xml")
			return &http.Response{
				StatusCode: 500,
				Header:     h,
				Body:       io.NopCloser(strings.NewReader(`<envelope><password><![CDATA[CREDMARK_JUNIT_CDATA]]></password><tokens><item>CREDMARK_JUNIT_NEST</item></tokens></envelope>`)),
				Request:    req,
			}, nil
		default:
			return jsonHTTPResponse(500, `{"user_123":true}`), nil
		}
	})}

	tc := &fox.TestCase{
		Config: fox.NewConfig("junit_final_review").SetBaseURL("https://mock.invalid"),
		TestSteps: []fox.IStep{
			fox.NewStep("s_url").GET("/url").Validate().AssertEqual("status_code", 200),
			fox.NewStep("s_pre").POST("/pre").WithBody([]byte(longPreambleMP), "text/plain").Validate().AssertEqual("status_code", 200),
			fox.NewStep("s_budget").POST("/budget").WithBody([]byte(overBudgetMP), "multipart/form-data; boundary=bnd").Validate().AssertEqual("status_code", 200),
			fox.NewStep("s_xml").GET("/xml").Validate().AssertEqual("status_code", 200),
			fox.NewStep("s_short").POST("/short").WithFormField("password", "123").WithFormField("api_secret", "@cobaltJUnit").WithUploadBytes("file_123", "/tmp/localdir/id_123.txt", "text/plain", []byte("FILEMARK")).Validate().AssertEqual("status_code", 200),
		},
	}

	r := fox.NewRunner(nil).AllowWithoutEnv().WithHTTPClient(client).WithRedact(fox.RedactStrict, true).WithOutput(io.Discard)
	_ = r.Run(tc)
	rep := r.LastReport()

	xmlBytes, err := rep.MarshalJUnitXMLWithOptions(fox.JUnitReportOptions{HTTPDetail: fox.JUnitHTTPDetailAll})
	if err != nil {
		t.Fatal(err)
	}
	jsonBytes, err := rep.MarshalJSONBytes()
	if err != nil {
		t.Fatal(err)
	}
	safeBytes, err := rep.MarshalSafeReportV1(fox.SafeReportOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for name, out := range map[string]string{"JUnit": string(xmlBytes), "JSON": string(jsonBytes), "Safe": string(safeBytes)} {
		for _, needle := range []string{
			"CREDMARK_JUNIT_LNK", "CREDMARK_JUNIT_LOC", "CREDMARK_JUNIT_PRE", "CREDMARK_JUNIT_BUDGET",
			"CREDMARK_JUNIT_CDATA", "CREDMARK_JUNIT_NEST", "@cobaltJUnit", "cobaltJUnit",
			"FILEMARK", "/tmp/localdir", "file_123", "id_123.txt", "user_123",
		} {
			if strings.Contains(out, needle) {
				t.Fatalf("%s leaked %q:\n%s", name, needle, out)
			}
		}
	}
}

func TestJUnitFinalReviewSecondOrderRedTeamRegressions(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		switch req.URL.Path {
		case "/qplus":
			return jsonHTTPResponse(500, `{"echo":"eyJ+CREDMARK_JU_QPLUS/xy==","user_eyJ+CREDMARK_JU_QPLUS/xy==":true}`), nil
		default:
			return jsonHTTPResponse(500, `{"user_c/CREDMARK_JU_DBL":true}`), nil
		}
	})}

	tc := &fox.TestCase{
		Config: fox.NewConfig("junit_second_order").SetBaseURL("https://rt.invalid"),
		TestSteps: []fox.IStep{
			fox.NewStep("s_qplus").GET("/qplus?access_token=eyJ+CREDMARK_JU_QPLUS/xy%3D%3D").Validate().AssertEqual("status_code", 200),
			fox.NewStep("s_dbl").GET("/dbl;token=c%252FCREDMARK_JU_DBL").Validate().AssertEqual("status_code", 200),
		},
	}
	r := fox.NewRunner(nil).AllowWithoutEnv().WithHTTPClient(client).WithRedact(fox.RedactStrict, true).WithOutput(io.Discard)
	_ = r.Run(tc)
	liveXML, err := r.LastReport().MarshalJUnitXMLWithOptions(fox.JUnitReportOptions{HTTPDetail: fox.JUnitHTTPDetailAll})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(liveXML), "CREDMARK_JU_QPLUS") || strings.Contains(string(liveXML), "CREDMARK_JU_DBL") {
		t.Fatalf("live JUnit XML leaked query '+' or double-encoded token:\n%s", string(liveXML))
	}

	xmlPI := `<auth><password><?pi CREDMARK_JU_XMLPI?></password></auth>`
	xmlDir := `<envelope><password><!NOTATION CREDMARK_JU_XMLDIR SYSTEM "http://x.invalid"></password></envelope>`
	forgedNearMiss := `[redacted malformed json body: bytes=10 sha256=CREDMARK_JU_HEXFAKE]`
	forgedSplit := `[redacted trick ] sha256=CREDMARK_JU_SPLIT]`
	forgedBadCT := `[redacted unparseable multipart body: content-type="text/plain:CREDMARK_JU_BADCT" bytes=10 sha256=1234abcd]`

	respWithForgedMsg, _ := json.Marshal(map[string]any{
		"user_7": true,
		"msg":    forgedNearMiss,
	})
	offlineDoc := map[string]any{
		"runId":      "offline-ju-second-order",
		"env":        "sit",
		"redactMode": "strict",
		"startedAt":  "2026-04-12T10:00:00Z",
		"endedAt":    "2026-04-12T10:00:01Z",
		"cases": []any{
			map[string]any{
				"id": "c_ju_rt", "name": "c_ju_rt", "state": "failed", "redactMode": "strict",
				"error": forgedSplit,
				"steps": []any{
					map[string]any{
						"stepId": "s1", "name": "curl_only", "state": "failed",
						"error": `detail="retry failed; password=CREDMARK_JU_QUOTED"`,
						"request": map[string]any{
							"method":        "POST",
							"url":           "https://rt.invalid/upload",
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
						"stepId":  "s2",
						"name":    "xml_pi_dir",
						"state":   "failed",
						"request": map[string]any{"method": "POST", "url": "https://rt.invalid/xml", "headers": map[string]any{"Content-Type": "application/xml"}, "body": xmlPI},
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

	var offlineRep fox.RunReport
	if err := json.Unmarshal(offlineJSON, &offlineRep); err != nil {
		t.Fatal(err)
	}
	juBytes, err := offlineRep.MarshalJUnitXMLWithOptions(fox.JUnitReportOptions{HTTPDetail: fox.JUnitHTTPDetailAll})
	if err != nil {
		t.Fatal(err)
	}
	jsBytes, err := offlineRep.MarshalJSONBytes()
	if err != nil {
		t.Fatal(err)
	}
	sfBytes, err := offlineRep.MarshalSafeReportV1(fox.SafeReportOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for name, out := range map[string]string{"JUnit": string(juBytes), "JSON": string(jsBytes), "Safe": string(sfBytes)} {
		for _, needle := range []string{
			"CREDMARK_JU_HEXFAKE", "CREDMARK_JU_SPLIT", "CREDMARK_JU_BADCT",
			"CREDMARK_JU_QUOTED", "CREDMARK_JU_XMLPI", "CREDMARK_JU_XMLDIR",
			"/Users/alice", "file_7", "id_7.txt", "user_7",
		} {
			if strings.Contains(out, needle) {
				t.Fatalf("%s leaked %q:\n%s", name, needle, out)
			}
		}
	}
}

func TestJUnitMixedEscapeCredentialEcho(t *testing.T) {
	for _, token := range []string{"a%ZZCREDMARK%26b", "a%ZZCREDMARK%2526b", "a%ZZCREDMARK%26b%"} {
		echo := "a%ZZCREDMARK&b"
		if strings.HasSuffix(token, "%") {
			echo += "%"
		}
		body := `{"user_` + echo + `":true}`
		doc := `{"redactMode":"strict","cases":[{"name":"case","state":"failed","error":"failed","steps":[{"name":"echo","state":"failed","error":"failed","request":{"method":"GET","url":"https://echo.invalid/?token=` + token + `"},"response":{"statusCode":502,"body":` + strconv.Quote(body) + `}}]}]}`
		var r fox.RunReport
		if err := json.Unmarshal([]byte(doc), &r); err != nil {
			t.Fatal(err)
		}
		for _, detail := range []fox.JUnitHTTPDetailMode{fox.JUnitHTTPDetailFailure, fox.JUnitHTTPDetailAll, fox.JUnitHTTPDetailNone} {
			b, err := r.MarshalJUnitXMLWithOptions(fox.JUnitReportOptions{HTTPDetail: detail})
			if err != nil || strings.Contains(string(b), "CREDMARK") || !strings.Contains(string(b), "<failure") {
				t.Errorf("unsafe or missing %s diagnostics: %v", detail, err)
			}
		}
		if r.Cases[0].Steps[0].Response.Body != body {
			t.Error("report mutated")
		}
	}
}
