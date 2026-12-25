package fox

import (
	"bytes"
	"context"
	"net/http"
	"strings"
	"testing"
)

func TestRequestGuardSources(t *testing.T) {
	type ids []string
	type meta map[string][2]string
	type payload struct {
		IDs     ids    `json:"image_id_list"`
		Meta    meta   `json:"meta"`
		Ignored string `json:"-"`
	}
	var logs bytes.Buffer
	r := reviewRunner(t, t.TempDir(), func(req *http.Request) (*http.Response, error) {
		return reviewResponse(req, 200, `{"text":"$fromUpstream ${literal()} $.item"}`), nil
	}).WithOutput(&logs).WithRedact(RedactMask, true)
	secret := strings.Repeat("private", 4)
	tc := reviewCase(NewConfig("guard").SetBaseURL("https://guard.test"),
		NewStep("typed").POST("/").WithJSON(map[string]any{"data": payload{ids{"$imgId"}, meta{"v": {"${func()}", "$.path"}}, "$ignored"}}).Extract().WithJSONPath("$.text", "text"),
		NewStep("escaped").POST("/$$id").WithHeader("X-Literal", "$$escaped").WithParams(map[string]any{"q": "$text"}).WithJSON(map[string]any{"values": []string{"$$escaped", "$100", "<>&$@#", "^end$", "$", "$text", "$$.path", "$$[0]"}}),
		NewStep("raw").POST("/").WithHeader("Authorization", "Bearer "+secret).WithBody([]byte(`{"x":["$[0]","$raw","${func('`+secret+`')}","$`+secret+`"]}`), "application/json"),
		NewStep("other").POST("/%24path").WithHeader("X-Test", "prefix $.head").WithParams(map[string]any{"k": ids{"$item"}}).WithFormField("form", ids{"$form"}).WithUploadBytes("file-$.target", "file-$.name", "text/plain", []byte("$binary")))
	if err := r.Run(tc); err != nil {
		t.Fatalf("unexpected failure of kind %s", KindOf(err))
	}
	report := r.LastReport()
	for i, want := range [][]string{{"data.image_id_list[0]", "$imgId", "${func()}", "$.path"}, {}, {"$[0]", "$raw", "func(...)"}, {"$path", "$.head", "$item", "$form", "$.target", "$.name"}} {
		st := report.Cases[0].Steps[i]
		got := strings.Join(st.Warnings, "\n")
		if st.State != "passed" || len(want) == 0 && got != "" || strings.Contains(got, "$ignored") || strings.Contains(got, "$binary") || strings.Contains(got, secret) {
			t.Errorf("unexpected warnings or state in step %d", i)
		}
		for _, s := range want {
			if !strings.Contains(got, s) {
				t.Errorf("missing guard diagnostic %q in step %d", s, i)
			}
		}
	}
	html, err := report.MarshalHTML()
	data, _ := report.MarshalJSONBytes()
	if err != nil || !strings.Contains(logs.String(), "    [WARN] [unresolved-var]") || !bytes.Contains(html, []byte("[unresolved-var]")) || !bytes.Contains(data, []byte("[unresolved-var]")) || strings.Contains(logs.String(), secret) {
		t.Error("missing or unsafe diagnostics")
	}
}

func TestAlwaysRunOrderAndFailure(t *testing.T) {
	for _, declarative := range []bool{false, true} {
		var paths []string
		dir := t.TempDir()
		r := reviewRunner(t, dir, func(req *http.Request) (*http.Response, error) {
			paths = append(paths, req.URL.Path)
			return reviewResponse(req, 200, "{}"), nil
		})
		tc := reviewCase(NewConfig("restore").SetBaseURL("https://cleanup.test"),
			NewStep("main").POST("/main").Validate().AssertEqual("status_code", 201, "primary"),
			NewStep("regular").GET("/skip"),
			NewStep("when").AlwaysRun().When(VarNotEmpty("unset")).POST("/conditional"),
			NewStep("failed").POST("/first").Validate().AssertEqual("status_code", 202, "secondary").AlwaysRun(),
			NewStep("last").DELETE("/last").AlwaysRun())
		if declarative {
			var err error
			tc, err = LoadTestCaseFile(reviewFile(t, dir, "cleanup.yaml", `config: {name: restore, base_url: "https://cleanup.test"}
teststeps:
- name: main
  request: {method: POST, url: /main}
  validate: [{eq: [status_code, 201, primary]}]
- name: regular
  request: {method: GET, url: /skip}
- name: when
  always_run: true
  when: {not_empty: unset}
  request: {method: POST, url: /conditional}
- name: failed
  always_run: true
  request: {method: POST, url: /first}
  validate: [{eq: [status_code, 202, secondary]}]
- name: last
  always_run: true
  request: {method: DELETE, url: /last}
`))
			if err != nil {
				t.Fatal(err)
			}
		}
		err := r.Run(tc)
		c := r.LastReport().Cases[0]
		if KindOf(err) != ErrAssertion || !strings.Contains(err.Error(), "primary") || !strings.Contains(c.Error, "primary") || strings.Join(paths, ",") != "/main,/first,/last" || len(c.Steps) != 4 || c.Steps[1].State != "skipped" || c.Steps[2].State != "failed" || c.Steps[3].State != "passed" {
			t.Fatalf("declarative=%v err=%v paths=%v steps=%d", declarative, err, paths, len(c.Steps))
		}
	}
}

func TestAlwaysRunSafety(t *testing.T) {
	for _, kind := range []ErrKind{ErrCancelled, ErrGate, ErrAssertion} {
		ctx, cancel := context.WithCancel(context.Background())
		calls := 0
		r := reviewRunner(t, t.TempDir(), func(req *http.Request) (*http.Response, error) {
			calls++
			if kind == ErrCancelled {
				cancel()
				return nil, ctx.Err()
			}
			return reviewResponse(req, 200, "{}"), nil
		})
		var first IStep = NewStep("main").GET("/main")
		if kind == ErrGate {
			first = NewStep("blocked").CallRefCase(reviewCase(NewConfig("blocked").WithEnvs("other").AsSubCase(), NewStep("child").GET("/"))).AlwaysRun()
		}
		cleanup := NewStep("cleanup").DynamicSteps(func(*DynamicContext) ([]IStep, error) {
			return []IStep{NewStep("restore").POST("/cleanup").Validate().AssertEqual("status_code", 201)}, nil
		}).AlwaysRun()
		err := r.RunContext(ctx, reviewCase(NewConfig("test").SetBaseURL("https://cleanup.test"), first, cleanup))
		cancel()
		if KindOf(err) != kind || calls != map[ErrKind]int{ErrCancelled: 1, ErrGate: 0, ErrAssertion: 2}[kind] {
			t.Errorf("expected %s, got %v, calls=%d", kind, err, calls)
		}
	}
}

func TestAlwaysRunNestedStopPreservesPrimary(t *testing.T) {
	calls := 0
	r := reviewRunner(t, t.TempDir(), func(req *http.Request) (*http.Response, error) {
		calls++
		return reviewResponse(req, 200, "{}"), nil
	})
	restricted := reviewCase(NewConfig("restricted").WithEnvs("other").AsSubCase(), NewStep("blocked").GET("/blocked"))
	child := reviewCase(NewConfig("inner").AsSubCase(), NewStep("business").GET("/business").Validate().AssertEqual("status_code", 201, "primary"),
		NewStep("cleanup").CallRefCase(restricted).AlwaysRun(), NewStep("never").POST("/never").AlwaysRun())
	err := r.Run(reviewCase(NewConfig("outer").SetBaseURL("https://cleanup.test"), NewStep("child").CallRefCase(child).ContinueOnError(), NewStep("outer cleanup").DELETE("/never").AlwaysRun()))
	if calls != 1 || KindOf(err) != ErrAssertion || !strings.Contains(err.Error(), "primary") {
		t.Errorf("calls=%d err=%v", calls, err)
	}
}
