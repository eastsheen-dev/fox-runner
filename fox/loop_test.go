package fox_test

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/eastsheen-dev/fox-runner/fox"
	"github.com/eastsheen-dev/fox-runner/fox/catalog"
)

func TestRequestStepLoopGoDSLEarlyBreakFailAndExhaustion(t *testing.T) {
	// 1. Early break on 2nd iteration out of 5 -> exact 2 requests, 0 extra sleep, Extract & Validate run on 2nd response.
	var calls atomic.Int32
	client := &http.Client{
		Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
			n := calls.Add(1)
			if n == 1 {
				return memResp(200, `{"code":0,"data":{"task_status_tag":1,"next_chk_interval_secs":2}}`, nil), nil
			}
			return memResp(200, `{"code":0,"data":{"task_status_tag":2,"result":"done-on-2"}}`, nil), nil
		}),
	}

	tc := &fox.TestCase{
		Config: fox.NewConfig("loop_early_break").SetBaseURL("https://mock.invalid").WithVariables(map[string]any{
			"submitWaitSecs": 1,
		}),
		TestSteps: []fox.IStep{
			fox.NewStep("poll_result").
				POST("/async/get").
				WithTimeout(5*time.Second).
				Loop(fox.LoopPolicy{
					MaxAttempts:     5,
					Interval:        5 * time.Millisecond,
					IntervalPath:    "$.data.next_chk_interval_secs",
					InitialDelayVar: "$submitWaitSecs",
					MaxInterval:     5 * time.Millisecond,
					BreakWhen:       fox.JSONEquals("$.data.task_status_tag", 2),
					FailWhen:        fox.JSONEquals("$.data.task_status_tag", 3),
				}).
				Extract().
				WithJSONPath("$.data.result", "finalRes").
				Validate().
				AssertEqual("status_code", 200).
				AssertEqual("$.code", 0).
				AssertEqual("$.data.result", "done-on-2"),
		},
	}

	runner := fox.NewRunner(nil).AllowWithoutEnv().WithHTTPClient(client).WithOutput(io.Discard)
	if err := runner.Run(tc); err != nil {
		t.Fatalf("expected early break on 2nd request to pass, got: %v", err)
	}
	if calls.Load() != 2 {
		t.Fatalf("expected exact 2 HTTP requests (early break), got %d", calls.Load())
	}
	rep := runner.LastReport()
	if rep == nil || len(rep.Cases) != 1 || len(rep.Cases[0].Steps) != 1 || rep.Cases[0].Steps[0].LoopIterations != 2 {
		t.Fatalf("expected LoopIterations=2 in StepReport, got %+v", rep)
	}

	// 2. FailWhen aborts immediately on iteration 2 with ErrAssertion (does NOT send 3..5).
	calls.Store(0)
	failClient := &http.Client{
		Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
			n := calls.Add(1)
			if n == 1 {
				return memResp(200, `{"code":0,"data":{"task_status_tag":1}}`, nil), nil
			}
			return memResp(200, `{"code":0,"data":{"task_status_tag":3}}`, nil), nil
		}),
	}
	failErr := fox.NewRunner(nil).AllowWithoutEnv().WithHTTPClient(failClient).WithOutput(io.Discard).Run(tc)
	if fox.KindOf(failErr) != fox.ErrAssertion || calls.Load() != 2 {
		t.Fatalf("expected ErrAssertion on 2nd poll when FailWhen matches, got err=%v (kind=%s) calls=%d", failErr, fox.KindOf(failErr), calls.Load())
	}

	// 3. Exhausting MaxAttempts=5 returns ErrTimeout after exact 5 HTTP calls.
	calls.Store(0)
	exhaustClient := &http.Client{
		Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
			calls.Add(1)
			return memResp(200, `{"code":0,"data":{"task_status_tag":1}}`, nil), nil
		}),
	}
	exErr := fox.NewRunner(nil).AllowWithoutEnv().WithHTTPClient(exhaustClient).WithOutput(io.Discard).Run(tc)
	if fox.KindOf(exErr) != fox.ErrTimeout || calls.Load() != 5 {
		t.Fatalf("expected ErrTimeout after exact 5 polls, got err=%v (kind=%s) calls=%d", exErr, fox.KindOf(exErr), calls.Load())
	}
}

func TestRequestStepLoopTimeoutsCancelAndYAML(t *testing.T) {
	// 1. TotalTimeout aborts loop sleep with ErrTimeout (while parent ctx cancel yields ErrCancelled).
	slowLoopClient := &http.Client{
		Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
			return memResp(200, `{"status":"pending"}`, nil), nil
		}),
	}
	totalTimeoutTC := &fox.TestCase{
		Config: fox.NewConfig("loop_total_timeout").SetBaseURL("https://mock.invalid"),
		TestSteps: []fox.IStep{
			fox.NewStep("poll").GET("/status").Loop(fox.LoopPolicy{
				MaxAttempts:  10,
				TotalTimeout: 25 * time.Millisecond,
				Interval:     40 * time.Millisecond,
				BreakWhen:    fox.JSONEquals("$.status", "ready"),
			}),
		},
	}
	tErr := fox.NewRunner(nil).AllowWithoutEnv().WithHTTPClient(slowLoopClient).WithOutput(io.Discard).Run(totalTimeoutTC)
	if fox.KindOf(tErr) != fox.ErrTimeout {
		t.Fatalf("expected ErrTimeout on LoopPolicy.TotalTimeout, got %v (kind=%s)", tErr, fox.KindOf(tErr))
	}

	parentCtx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(15 * time.Millisecond)
		cancel()
	}()
	cancelTC := &fox.TestCase{
		Config: fox.NewConfig("loop_parent_cancel").SetBaseURL("https://mock.invalid"),
		TestSteps: []fox.IStep{
			fox.NewStep("poll").GET("/status").Loop(fox.LoopPolicy{
				MaxAttempts: 10,
				Interval:    200 * time.Millisecond,
				BreakWhen:   fox.JSONEquals("$.status", "ready"),
			}),
		},
	}
	cErr := fox.NewRunner(nil).AllowWithoutEnv().WithHTTPClient(slowLoopClient).WithOutput(io.Discard).RunContext(parentCtx, cancelTC)
	if fox.KindOf(cErr) != fox.ErrCancelled {
		t.Fatalf("expected ErrCancelled when parent context cancelled during loop sleep, got %v (kind=%s)", cErr, fox.KindOf(cErr))
	}

	// 2. Declarative YAML `loop:` execution + static catalog scanning.
	ws := t.TempDir()
	yamlSrc := `config:
  id: YAML_loop_demo
  name: 声明式循环轮询示例
  base_url: https://mock.invalid
teststeps:
  - name: poll_job
    request:
      method: POST
      url: /job/get
      timeout_ms: 5000
      json:
        task_id: "$taskId"
    loop:
      max_attempts: 4
      interval_ms: 2
      max_interval_ms: 2
      initial_delay_var: "$initWait"
      interval_path: "$.data.wait_secs"
      break_path: "$.data.state"
      break_in: ["done", "completed"]
      fail_equals: "failed"
    extract:
      answer: "$.data.answer"
    validate:
      - eq: ["$.data.answer", "42"]
`
	yamlFile := filepath.Join(ws, "loop_case.yaml")
	if err := os.WriteFile(yamlFile, []byte(yamlSrc), 0o600); err != nil {
		t.Fatal(err)
	}

	manifest, err := catalog.ScanEntrypoints(ws, catalog.CatalogOptions{})
	if err != nil || len(manifest.Interfaces) != 1 {
		t.Fatalf("ScanEntrypoints YAML loop case failed: err=%v len=%d", err, len(manifest.Interfaces))
	}
	var inNames []string
	for _, in := range manifest.Interfaces[0].Inputs {
		inNames = append(inNames, in.Name)
	}
	if strings.Join(inNames, ",") != "initWait,taskId" {
		t.Fatalf("expected inputs [initWait,taskId] scanned from YAML request+loop, got %v", inNames)
	}

	loaded, err := fox.LoadTestCaseFile(yamlFile)
	if err != nil {
		t.Fatalf("LoadTestCaseFile: %v", err)
	}
	var yamlCalls atomic.Int32
	yamlClient := &http.Client{
		Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
			n := yamlCalls.Add(1)
			if n < 3 {
				return memResp(200, fmt.Sprintf(`{"data":{"state":"running","wait_secs":1,"seq":%d}}`, n), nil), nil
			}
			return memResp(200, `{"data":{"state":"completed","answer":"42"}}`, nil), nil
		}),
	}
	if err := fox.NewRunner(nil).AllowWithoutEnv().
		WithPlatformVars(map[string]any{"taskId": "T-1", "initWait": 0}).
		WithHTTPClient(yamlClient).
		WithOutput(io.Discard).
		Run(loaded); err != nil {
		t.Fatalf("run YAML loop case failed: %v", err)
	}
	if yamlCalls.Load() != 3 {
		t.Fatalf("expected YAML loop to break on 3rd attempt, got %d calls", yamlCalls.Load())
	}
}

func TestLoopReviewRegressions(t *testing.T) {
	// 1. [P2-1] FailWhen takes precedence over non-mutually-exclusive BreakWhen
	failPrecedenceClient := &http.Client{
		Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
			return memResp(200, `{"code":500,"data":{"payload":"non-empty-error-detail"}}`, nil), nil
		}),
	}
	tcFail := &fox.TestCase{
		Config: fox.NewConfig("loop_fail_precedence").SetBaseURL("https://mock.example.invalid"),
		TestSteps: []fox.IStep{
			fox.NewStep("poll").GET("/status").Loop(fox.LoopPolicy{
				MaxAttempts: 3,
				Interval:    -1,
				BreakWhen:   fox.JSONNotEmpty("$.data.payload"),
				FailWhen:    fox.JSONEquals("$.code", 500),
			}),
		},
	}
	err := fox.NewRunner(nil).AllowWithoutEnv().WithHTTPClient(failPrecedenceClient).WithOutput(io.Discard).Run(tcFail)
	if fox.KindOf(err) != fox.ErrAssertion {
		t.Fatalf("expected FailWhen ErrAssertion to take precedence over BreakWhen, got %v", err)
	}

	// 2. [P1-1] Iteration 2 transport error clears Iteration 1's stale HTTP 200 ResponseRecord
	var iterCnt atomic.Int32
	iter2ErrClient := &http.Client{
		Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
			if iterCnt.Add(1) == 1 {
				return memResp(200, `{"status":"running"}`, nil), nil
			}
			return nil, io.ErrUnexpectedEOF
		}),
	}
	tcStale := &fox.TestCase{
		Config: fox.NewConfig("loop_clear_stale_resp").SetBaseURL("https://mock.example.invalid"),
		TestSteps: []fox.IStep{
			fox.NewStep("poll").GET("/status").Loop(fox.LoopPolicy{
				MaxAttempts: 3,
				Interval:    -1,
				BreakWhen:   fox.JSONEquals("$.status", "done"),
			}),
		},
	}
	runner := fox.NewRunner(nil).AllowWithoutEnv().WithHTTPClient(iter2ErrClient).WithOutput(io.Discard)
	if rErr := runner.Run(tcStale); fox.KindOf(rErr) != fox.ErrTransport {
		t.Fatalf("expected ErrTransport on iter 2, got %v", rErr)
	}
	rep := runner.LastReport()
	if rep == nil || len(rep.Cases) != 1 || len(rep.Cases[0].Steps) != 1 {
		t.Fatalf("unexpected report structure: %+v", rep)
	}
	if rep.Cases[0].Steps[0].Response != nil {
		t.Fatalf("expected stale Iteration 1 ResponseRecord cleared on Iteration 2 failure, got %+v", rep.Cases[0].Steps[0].Response)
	}

	// 3. [P2-2] & [P3-2] Variable resolution in JSONEquals + YAML `break_equals: null` + HTML `[loop]` log
	dir := t.TempDir()
	yamlNull := `config:
  name: loop_null_and_var
  base_url: https://mock.example.invalid
  variables:
    doneState: "ready"
teststeps:
  - name: poll_null_err_and_var
    request:
      method: GET
      url: /job
    loop:
      max_attempts: 2
      interval_ms: 0
      break_path: "$.pending_lock"
      break_equals: null
      fail_path: "$.state"
      fail_equals: "$badState"
`
	yamlNullPath := filepath.Join(dir, "null_loop.yaml")
	if wErr := os.WriteFile(yamlNullPath, []byte(yamlNull), 0o600); wErr != nil {
		t.Fatal(wErr)
	}
	loadedNull, lErr := fox.LoadTestCaseFile(yamlNullPath)
	if lErr != nil {
		t.Fatalf("LoadTestCaseFile break_equals:null failed: %v", lErr)
	}
	var nullCalls atomic.Int32
	nullClient := &http.Client{
		Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
			if nullCalls.Add(1) == 1 {
				return memResp(200, `{"pending_lock":"locked","state":"running"}`, nil), nil
			}
			return memResp(200, `{"pending_lock":null,"state":"ready"}`, nil), nil
		}),
	}
	rNull := fox.NewRunner(nil).AllowWithoutEnv().
		WithPlatformVars(map[string]any{"badState": "crashed"}).
		WithHTTPClient(nullClient).
		WithOutput(io.Discard)
	if runErr := rNull.Run(loadedNull); runErr != nil {
		t.Fatalf("run break_equals:null failed: %v", runErr)
	}
	rawHTML, hErr := rNull.LastReport().MarshalHTML()
	if hErr != nil {
		t.Fatalf("MarshalHTML failed: %v", hErr)
	}
	if !strings.Contains(string(rawHTML), "Executed 2 HTTP loop iteration(s)") {
		t.Fatalf("expected HTML report to display loop iteration count")
	}
}
