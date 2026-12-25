package fox

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

type fnRT func(*http.Request) (*http.Response, error)

func (f fnRT) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type subtestConfigProbe struct {
	*TestCase
	observe func()
}

func (p subtestConfigProbe) GetConfig() *Config { p.observe(); return p.TestCase.GetConfig() }

func TestSubTestRowName_RedactsCaseLevelConfigAndFallbackOnUnreadableConfig(t *testing.T) {
	tmp := t.TempDir()
	if err := os.WriteFile(filepath.Join(tmp, "mask_cfg.json"), []byte(`{"base_url":"https://mock.invalid","report":{"redact":"mask"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "corrupt_cfg.json"), []byte(`{"base_url":`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "bad_field_cfg.json"), []byte(`{"base_url":"https://mock.invalid","timeout_ms":"not_int","report":{"redact":"mask"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: fnRT(func(req *http.Request) (*http.Response, error) {
		if req.URL.Path == "/fail" {
			return &http.Response{
				StatusCode: 500,
				Header:     make(http.Header),
				Body:       io.NopCloser(bytes.NewBufferString(`{"code":500}`)),
				Request:    req,
			}, nil
		}
		return &http.Response{
			StatusCode: 200,
			Header:     make(http.Header),
			Body:       io.NopCloser(bytes.NewBufferString(`{"code":0}`)),
			Request:    req,
		}, nil
	})}

	assertAllReportArtifactsClean := func(t *testing.T, repDir string, r *Runner, runErr error, forbidden ...string) {
		t.Helper()
		rep := r.LastReport()
		if rep == nil || len(rep.Cases) == 0 {
			t.Fatalf("expected non-empty LastReport")
		}
		rawJSON, err := rep.MarshalJSONBytes()
		if err != nil {
			t.Fatalf("MarshalJSONBytes: %v", err)
		}
		rawSafe, err := rep.MarshalSafeReportV1(SafeReportOptions{EnvironmentID: "sit"})
		if err != nil {
			t.Fatalf("MarshalSafeReportV1: %v", err)
		}
		rawHTML, err := rep.MarshalHTMLWithOptions(SafeReportOptions{EnvironmentID: "sit"})
		if err != nil {
			t.Fatalf("MarshalHTMLWithOptions: %v", err)
		}
		rawJUnit, err := rep.MarshalJUnitXML()
		if err != nil {
			t.Fatalf("MarshalJUnitXML: %v", err)
		}
		journals, _ := filepath.Glob(filepath.Join(repDir, "*", "*", "*.journal.ndjson"))
		if len(journals) != 1 {
			t.Fatalf("expected 1 journal in %s, got %v", repDir, journals)
		}
		rawJournal, err := os.ReadFile(journals[0])
		if err != nil {
			t.Fatalf("read journal: %v", err)
		}
		for _, sec := range forbidden {
			if runErr != nil && strings.Contains(runErr.Error(), sec) {
				t.Fatalf("returned error leaked %q: %v", sec, runErr)
			}
			for _, c := range rep.Cases {
				if strings.Contains(c.Name, sec) || strings.Contains(c.RowName, sec) || strings.Contains(c.Error, sec) {
					t.Fatalf("CaseReport leaked %q: name=%q row=%q err=%q", sec, c.Name, c.RowName, c.Error)
				}
			}
			// A PIN may occur by chance inside timestamps, hashes, and request IDs.
			// Match the fixture value independently of those longer numeric/hex fields.
			pin := regexp.MustCompile("(^|[^[:xdigit:]])" + regexp.QuoteMeta(sec) + "([^[:xdigit:]]|$)")
			for label, blob := range map[string][]byte{
				"fox-report.json":  rawJSON,
				"safe-report.json": rawSafe,
				"report.html":      rawHTML,
				"junit.xml":        rawJUnit,
				"journal.ndjson":   rawJournal,
			} {
				if pin.Match(blob) {
					t.Fatalf("%s leaked %q:\n%s", label, sec, string(blob))
				}
			}
		}
	}

	// 1. Base runner is RedactOff, case enables mask via config file + custom SensitiveVars("my_pin").
	var activeSubTestName string
	var r *Runner
	rows, err := ParametersProduct(ParameterAxis{Name: "my_pin", Values: []any{"7391"}})
	if err != nil {
		t.Fatal(err)
	}
	tc := &TestCase{
		Config: NewConfig("case_mask").
			WithConfigFile("mask_cfg.json").
			SensitiveVars("my_pin").
			WithParameters(rows),
		TestSteps: []IStep{
			NewStep("s").GET("/ok").TeardownHook(func(_ *HookContext) error {
				if r != nil && r.t != nil {
					activeSubTestName = r.t.Name()
				}
				return nil
			}),
		},
	}
	repDir1 := t.TempDir()
	t.Run("case_cfg_mask", func(subT *testing.T) {
		r = NewRunner(subT).WithEnv("sit").WithWorkDir(tmp).WithReportDir(repDir1).WithOutput(io.Discard).WithHTTPClient(client)
		if err := r.Run(tc); err != nil {
			subT.Fatalf("run failed: %v", err)
		}
	})
	if activeSubTestName == "" || strings.Contains(activeSubTestName, "7391") {
		t.Fatalf("go test subtest name leaked short custom pin 7391: %q", activeSubTestName)
	}
	assertAllReportArtifactsClean(t, repDir1, r, nil, "7391")

	// 2. Missing config, corrupt config, and field-unmarshal-error config across Run, RunSuite, and RunWithParameters:
	//    every exit (t.Name(), CaseReport.Name, RowName, journal, reports, returned error) MUST fallback to "row-1".
	for _, cfgFile := range []string{"nonexistent.json", "corrupt_cfg.json", "bad_field_cfg.json"} {
		tcUnreadable := &TestCase{
			Config: NewConfig("unreadable_" + cfgFile).
				WithID("ID_" + cfgFile).
				WithConfigFile(cfgFile).
				SensitiveVars("my_pin").
				WithParameters(rows),
			TestSteps: []IStep{NewStep("s").GET("/ok")},
		}

		t.Run(cfgFile, func(parent *testing.T) {
			runner := NewRunner(parent).WithWorkDir(tmp).WithEnv("sit").WithOutput(io.Discard).WithReportDir("").WithHTTPClient(client)
			var observed string
			probe := subtestConfigProbe{tcUnreadable, func() {
				if runner.t != parent {
					observed = runner.t.Name()
				}
			}}
			if err := runner.Run(probe); err == nil {
				parent.Fatal("expected config error")
			}
			if observed != parent.Name()+"/row-1" {
				parent.Fatalf("actual subtest name=%q", observed)
			}
		})
		repDirRun := t.TempDir()
		rRun := NewRunner(nil).WithEnv("sit").WithWorkDir(tmp).WithReportDir(repDirRun).WithOutput(io.Discard).WithHTTPClient(client)
		errRun := rRun.Run(tcUnreadable)
		if errRun == nil {
			t.Fatalf("%s: expected config load failure", cfgFile)
		}
		assertAllReportArtifactsClean(t, repDirRun, rRun, errRun, "7391")
		if rRun.LastReport().Cases[0].RowName != "row-1" || !strings.HasSuffix(rRun.LastReport().Cases[0].Name, "[row-1]") {
			t.Fatalf("%s: expected CaseReport row-1 fallback, got row=%q name=%q", cfgFile, rRun.LastReport().Cases[0].RowName, rRun.LastReport().Cases[0].Name)
		}

		// 2b. RunSuite
		repDirSuite := t.TempDir()
		rSuite := NewRunner(nil).WithEnv("sit").WithWorkDir(tmp).WithReportDir(repDirSuite).WithOutput(io.Discard).WithHTTPClient(client)
		errSuite := rSuite.RunSuite([]CaseEntry{{
			ID:      "SUITE_" + cfgFile,
			Name:    "suite_" + cfgFile,
			WorkDir: tmp,
			Factory: func() ITestCase { return tcUnreadable },
		}})
		if errSuite == nil {
			t.Fatalf("%s: expected RunSuite config load failure", cfgFile)
		}
		assertAllReportArtifactsClean(t, repDirSuite, rSuite, errSuite, "7391")
		if rSuite.LastReport().Cases[0].RowName != "row-1" {
			t.Fatalf("%s RunSuite: expected RowName=row-1, got %q", cfgFile, rSuite.LastReport().Cases[0].RowName)
		}

		// 2c. RunWithParameters
		tcNoCfgParams := &TestCase{
			Config: NewConfig("rwp_" + cfgFile).
				WithConfigFile(cfgFile).
				SensitiveVars("my_pin"),
			TestSteps: []IStep{NewStep("s").GET("/ok")},
		}
		repDirRWP := t.TempDir()
		rRWP := NewRunner(nil).WithEnv("sit").WithWorkDir(tmp).WithReportDir(repDirRWP).WithOutput(io.Discard).WithHTTPClient(client)
		errRWP := rRWP.RunWithParameters(tcNoCfgParams, rows)
		if errRWP == nil {
			t.Fatalf("%s: expected RunWithParameters config load failure", cfgFile)
		}
		assertAllReportArtifactsClean(t, repDirRWP, rRWP, errRWP, "7391")
		if rRWP.LastReport().Cases[0].RowName != "row-1" {
			t.Fatalf("%s RunWithParameters: expected RowName=row-1, got %q", cfgFile, rRWP.LastReport().Cases[0].RowName)
		}
	}

	// 3. Custom composite row names embedding short sensitive PINs (delimited, glued without separator,
	//    non-sensitive collision id=1_my_pin=1, and step-level WithParameters).
	compositeRows := []ParameterRow{
		{Name: "login-pin-7391", Vars: map[string]any{"my_pin": "7391"}},
		{Name: "业务前缀8642", Vars: map[string]any{"my_pin": "8642"}},
		{Name: "id=1_my_pin=1", Vars: map[string]any{"id": 1, "my_pin": "1"}},
	}
	stepRows := []ParameterRow{
		{Name: "step-pin-9513", Vars: map[string]any{"my_pin": "9513"}},
		{Name: "步骤前缀6420", Vars: map[string]any{"my_pin": "6420"}},
	}
	var observedSubNames []string
	var rComp *Runner
	tcComp := &TestCase{
		Config: NewConfig("composite_row_mask").
			WithConfigFile("mask_cfg.json").
			SensitiveVars("my_pin").
			WithParameters(compositeRows),
		TestSteps: []IStep{
			NewStep("probe").GET("/ok").
				WithParameters(stepRows).
				TeardownHook(func(_ *HookContext) error {
					if rComp != nil && rComp.t != nil {
						observedSubNames = append(observedSubNames, rComp.t.Name())
					}
					return nil
				}),
		},
	}
	repDirComp := t.TempDir()
	t.Run("composite_names", func(subT *testing.T) {
		rComp = NewRunner(subT).WithEnv("sit").WithWorkDir(tmp).WithReportDir(repDirComp).WithOutput(io.Discard).WithHTTPClient(client)
		if err := rComp.Run(tcComp); err != nil {
			subT.Fatalf("composite run failed: %v", err)
		}
	})
	if len(observedSubNames) == 0 {
		t.Fatal("expected live subtest names to be captured")
	}
	for _, n := range observedSubNames {
		for _, sec := range []string{"7391", "8642", "9513", "6420"} {
			if strings.Contains(n, sec) {
				t.Fatalf("live t.Name() %q leaked embedded short PIN %q", n, sec)
			}
		}
	}
	assertAllReportArtifactsClean(t, repDirComp, rComp, nil, "7391", "8642", "9513", "6420")
	// Non-sensitive id=1 MUST be preserved while my_pin=1 is masked without false fallback to row-3.
	if !strings.HasPrefix(rComp.LastReport().Cases[2].RowName, "id=1_my_pin=*** [len=1 ") {
		t.Fatalf("expected non-sensitive id=1 preserved alongside masked my_pin=1, got %q", rComp.LastReport().Cases[2].RowName)
	}
	// Also verify failure error wrapping on custom composite row name never leaks short PIN.
	tcCompFail := &TestCase{
		Config: NewConfig("composite_fail").
			WithConfigFile("mask_cfg.json").
			SensitiveVars("my_pin").
			WithParameters([]ParameterRow{{Name: "业务前缀7391", Vars: map[string]any{"my_pin": "7391"}}}),
		TestSteps: []IStep{
			NewStep("fail_step").GET("/fail").Validate().AssertEqual("status_code", 200),
		},
	}
	repDirFail := t.TempDir()
	rFail := NewRunner(nil).WithEnv("sit").WithWorkDir(tmp).WithReportDir(repDirFail).WithOutput(io.Discard).WithHTTPClient(client)
	errFail := rFail.Run(tcCompFail)
	if errFail == nil {
		t.Fatal("expected assertion failure")
	}
	assertAllReportArtifactsClean(t, repDirFail, rFail, errFail, "7391")
}

func TestFinalReviewFix_R4RunnerBoundaries(t *testing.T) {
	for _, mode := range []string{"step", "config", "explicit"} {
		for _, label := range []string{"login-pin-7391", "业务前缀7391"} {
			t.Run(mode+"/"+label, func(t *testing.T) {
				rows := []ParameterRow{{Name: "example", Vars: map[string]any{"my_pin": "7391", "caseName": label}}}
				cfg := NewConfig("row").SetBaseURL("https://mock.invalid").SensitiveVars("my_pin")
				step := NewStep("save_user_act-$caseName").POST("/").WithJSON(map[string]any{"content": "$caseName"})
				if mode == "config" {
					cfg.WithParameters(rows)
				}
				if mode == "step" {
					step.WithParameters(rows)
				}
				tc := &TestCase{Config: cfg, TestSteps: []IStep{step.Validate().AssertEqual("status_code", 201)}}
				var sent string
				r := NewRunner(nil).WithEnv("sit").WithWorkDir(t.TempDir()).WithReportDir(t.TempDir()).WithOutput(io.Discard).WithRedact(RedactMask, false).WithHTTPClient(&http.Client{Transport: fnRT(func(req *http.Request) (*http.Response, error) {
					b, e := io.ReadAll(req.Body)
					sent = string(b)
					return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("{}")), Request: req}, e
				})})
				var err error
				if mode == "explicit" {
					err = r.RunWithParameters(tc, rows)
				} else {
					err = r.Run(tc)
				}
				if KindOf(err) != ErrAssertion || !strings.Contains(sent, label) {
					t.Fatalf("wrong execution: body=%q err=%v", sent, err)
				}
				rep := r.LastReport()
				stepReport := rep.Cases[0].Steps[0]
				if mode == "step" {
					stepReport = stepReport.SubCase.Steps[0]
				}
				if strings.Contains(stepReport.Name, "7391") {
					t.Fatal("unsafe step name", stepReport.Name)
				}
				journals, e := filepath.Glob(filepath.Join(r.reportDir, "*", "*", "*.journal.ndjson"))
				if e != nil || len(journals) != 1 {
					t.Fatalf("journal: %v %v", journals, e)
				}
				journal, e := os.ReadFile(journals[0])
				if e != nil || bytes.Contains(journal, []byte(label)) {
					t.Fatal("unsafe journal", e)
				}
				for _, export := range []func() ([]byte, error){rep.MarshalJSONBytes, rep.MarshalJUnitXML, func() ([]byte, error) { return rep.MarshalHTMLWithOptions(SafeReportOptions{}) }, func() ([]byte, error) { return rep.MarshalSafeReportV1(SafeReportOptions{}) }} {
					b, e := export()
					if e != nil || bytes.Contains(b, []byte(label)) || strings.Contains(err.Error(), "7391") {
						t.Fatal("report or error exposes PIN", e)
					}
				}
			})
		}
	}
	for _, mode := range []string{"cases", "config", "explicit"} {
		t.Run("cancel/"+mode, func(t *testing.T) {
			calls := 0
			cfg := NewConfig("stop").SetBaseURL("https://mock.invalid")
			tc := &TestCase{Config: cfg, TestSteps: []IStep{NewStep("cancel").GET("/").SetupHook(func(*HookContext) error {
				calls++
				if calls == 1 {
					return context.Canceled
				}
				return nil
			})}}
			requests := 0
			r := NewRunner(nil).WithEnv("sit").WithWorkDir(t.TempDir()).WithReportDir("").WithOutput(io.Discard).WithHTTPClient(&http.Client{Transport: fnRT(func(*http.Request) (*http.Response, error) { requests++; return nil, context.Canceled })})
			rows := []ParameterRow{{Name: "first", Vars: map[string]any{"n": 1}}, {Name: "next", Vars: map[string]any{"n": 2}}}
			var err error
			switch mode {
			case "cases":
				err = r.Run(tc, tc)
			case "config":
				cfg.WithParameters(rows)
				err = r.Run(tc)
			default:
				err = r.RunWithParameters(tc, rows)
			}
			if KindOf(err) != ErrCancelled || calls != 1 || requests != 0 || r.LastReport().IsComplete() {
				t.Fatalf("calls=%d err=%v complete=%v", calls, err, r.LastReport().IsComplete())
			}
		})
	}
	t.Run("dynamic missing", func(t *testing.T) {
		calls := 0
		RegisterFunc("r4_missing_key", func(...string) (any, error) { calls++; return "absent", nil })
		s := newVarScope("sit", nil)
		s.jsonFiles = []loadedJSONFile{{raw: []byte(`{"accounts":{}}`)}}
		_, err := s.evalDisplayString("$.accounts.${r4_missing_key()}", NewRedactor(RedactMask, false))
		if err == nil || calls != 1 {
			t.Fatalf("calls=%d err=%v", calls, err)
		}
	})
	t.Run("hidden slice", func(t *testing.T) {
		cfg := NewConfig("hidden").SetBaseURL("https://mock.invalid").WithVariables(map[string]any{"v": struct{ items []string }{make([]string, 0, 4)}})
		err := NewRunner(nil).WithEnv("sit").WithWorkDir(t.TempDir()).WithReportDir("").WithOutput(io.Discard).Run(&TestCase{Config: cfg, TestSteps: []IStep{NewStep("never").GET("/").SetupHook(func(*HookContext) error { return context.Canceled })}})
		if KindOf(err) != ErrConfig || !strings.Contains(err.Error(), "items") {
			t.Fatalf("expected ErrConfig, got %v", err)
		}
	})
}
