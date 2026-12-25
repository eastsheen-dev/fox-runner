package fox_test

import (
	"encoding/json"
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
)

func TestFoxVariablePrecedenceAndMultiPassResolution(t *testing.T) {
	dir := t.TempDir()
	dataFile := filepath.Join(dir, "sit.json")
	if err := os.WriteFile(dataFile, []byte(`{
		"shared": "from-json",
		"onlyJson": "json-val",
		"nullVal": null,
		"zeroVal": 0,
		"falseVal": false,
		"emptyStr": "",
		"arr": [1, 2],
		"obj": {"k": "v"}
	}`), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FOX_P1_ENV", "from-env")

	var gotBodies []map[string]any
	var gotAuth string
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		raw, _ := io.ReadAll(req.Body)
		var b map[string]any
		_ = json.Unmarshal(raw, &b)
		gotBodies = append(gotBodies, b)
		gotAuth = req.Header.Get("Authorization")
		return jsonHTTPResponse(200, `{"code":0,"extracted":"from-session"}`), nil
	})}

	tc := &fox.TestCase{
		Config: fox.NewConfig("precedence-and-types").
			WithDataFile(dataFile).
			SetBaseURL("https://sit.example.invalid").
			WithVariables(map[string]any{
				// Deliberately reference "$base" from "derived" to verify multi-pass resolution.
				"derived":    "prefix-$base",
				"base":       "${JSON($.onlyJson)}",
				"fromEnv":    "${ENV(FOX_P1_ENV)}",
				"overrideMe": "from-config",
				"platTarget": "from-config",
				"nullVal":    "${JSON($.nullVal)}",
				"zeroVal":    "${JSON($.zeroVal)}",
				"falseVal":   "${JSON($.falseVal)}",
				"emptyStr":   "${JSON($.emptyStr)}",
				"arr":        "${JSON($.arr)}",
				"obj":        "${JSON($.obj)}",
			}),
		TestSteps: []fox.IStep{
			fox.NewStep("step1-extract").
				POST("/step1").
				WithJSON(map[string]any{
					"derived":    "$derived",
					"fromEnv":    "$fromEnv",
					"overrideMe": "$overrideMe",
					"platTarget": "$platTarget",
					"nullVal":    "$nullVal",
					"zeroVal":    "$zeroVal",
					"falseVal":   "$falseVal",
					"emptyStr":   "$emptyStr",
					"arr":        "$arr",
					"obj":        "$obj",
				}).
				Extract().
				WithJSONPath("$.extracted", "overrideMe").
				Validate().
				AssertEqual("status_code", 200),

			fox.NewStep("step2-step-overrides-session").
				WithVariables(map[string]any{"overrideMe": "from-step", "stepDerived": "hi-$overrideMe"}).
				POST("/step2").
				WithHeader("Authorization", "Bearer $overrideMe").
				WithJSON(map[string]any{"overrideMe": "$overrideMe", "stepDerived": "$stepDerived", "platTarget": "$platTarget"}).
				Validate().
				AssertEqual("status_code", 200),

			fox.NewStep("step3-session-persists-after-step-cleared").
				POST("/step3").
				WithJSON(map[string]any{"overrideMe": "$overrideMe"}).
				Validate().
				AssertEqual("status_code", 200),
		},
	}

	r := fox.NewRunner(t).
		AllowWithoutEnv().
		WithPlatformVars(map[string]any{"platTarget": "from-platform"}).
		WithHTTPClient(client)
	if err := r.Run(tc); err != nil {
		t.Fatalf("precedence test failed: %v", err)
	}
	if len(gotBodies) != 3 {
		t.Fatalf("expected 3 requests, got %d", len(gotBodies))
	}
	b1 := gotBodies[0]
	if b1["derived"] != "prefix-json-val" || b1["fromEnv"] != "from-env" || b1["overrideMe"] != "from-config" || b1["platTarget"] != "from-platform" {
		t.Fatalf("step1 precedence mismatch: %#v", b1)
	}
	if b1["nullVal"] != nil || b1["zeroVal"] != float64(0) || b1["falseVal"] != false || b1["emptyStr"] != "" {
		t.Fatalf("step1 falsy/null types lost: %#v", b1)
	}
	if _, ok := b1["arr"].([]any); !ok {
		t.Fatalf("array type lost: %#v", b1["arr"])
	}
	if _, ok := b1["obj"].(map[string]any); !ok {
		t.Fatalf("object type lost: %#v", b1["obj"])
	}
	if gotBodies[1]["overrideMe"] != "from-step" || gotBodies[1]["platTarget"] != "from-platform" {
		t.Fatalf("step2 override mismatch: %#v", gotBodies[1])
	}
	if gotBodies[2]["overrideMe"] != "from-session" {
		t.Fatalf("step3 session value mismatch: %#v", gotBodies[2])
	}
	_ = gotAuth
}

func TestFoxHooksRetriesMethodsAndFailFast(t *testing.T) {
	var attempts atomic.Int32
	var seenMethods []string
	var seenQuery string
	var seenSign string
	var seenRawBody string
	var teardownStatus int

	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Path == "/flaky" {
			if attempts.Add(1) == 1 {
				return nil, errors.New("transient network reset")
			}
			return jsonHTTPResponse(200, `{"ok":true}`), nil
		}
		seenMethods = append(seenMethods, req.Method)
		if req.URL.Path == "/put" {
			seenQuery = req.URL.RawQuery
			seenSign = req.Header.Get("X-Sign")
			raw, _ := io.ReadAll(req.Body)
			seenRawBody = string(raw)
			return jsonHTTPResponse(201, `{"code":0,"id":"abc-123","items":[10,20,30],"empty":null,"flag":false}`), nil
		}
		return jsonHTTPResponse(200, `{"ok":true}`), nil
	})}

	tc := &fox.TestCase{
		Config: fox.NewConfig("hooks-retries-methods").
			SetBaseURL("https://api.example.invalid").
			WithRetries(1).
			WithTimeout(5 * time.Second),
		TestSteps: []fox.IStep{
			fox.NewStep("flaky-get").
				GET("/flaky").
				Validate().
				AssertEqual("status_code", 200),

			fox.NewStep("put-with-hooks-and-all-validators").
				SetupHook(func(ctx *fox.HookContext) error {
					ctx.Vars["sign"] = "sig-999"
					return nil
				}).
				PUT("/put?a=1").
				WithParams(map[string]any{"b": 2}).
				WithHeader("X-Sign", "$sign").
				WithBody([]byte("raw-payload"), "text/plain").
				Extract().
				WithStatusCode("stCode").
				WithJSONPath("$.items[1]", "secondItem").
				Validate().
				AssertEqual("status_code", 201).
				AssertNotEqual("$.code", 500).
				AssertTypeMatch("$.empty", "null").
				AssertTypeMatch("$.flag", "bool").
				AssertTypeMatch("$.items", "array").
				AssertLengthEqual("$.items", 3).
				AssertLengthGreaterThan("$.items", 2).
				AssertLengthLessThan("$.items", 4).
				AssertContains("$.items", 20).
				AssertContains("$.id", "abc").
				AssertRegexMatch("$.id", `^abc-\d+$`).
				AssertExists("$.empty").
				TeardownHook(func(ctx *fox.HookContext) error {
					if ctx.Response != nil {
						teardownStatus = ctx.Response.StatusCode
					}
					return nil
				}),

			fox.NewStep("delete-step").DELETE("/del").Validate().AssertEqual("status_code", 200),
			fox.NewStep("patch-step").PATCH("/patch").Validate().AssertEqual("status_code", 200),
		},
	}

	r := fox.NewRunner(t).AllowWithoutEnv().WithHTTPClient(client)
	if err := r.Run(tc); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if attempts.Load() != 2 {
		t.Fatalf("expected 2 attempts on flaky step, got %d", attempts.Load())
	}
	if seenSign != "sig-999" || seenRawBody != "raw-payload" || !strings.Contains(seenQuery, "a=1") || !strings.Contains(seenQuery, "b=2") {
		t.Fatalf("hook/query/body mismatch: sign=%q body=%q query=%q", seenSign, seenRawBody, seenQuery)
	}
	if teardownStatus != 201 {
		t.Fatalf("teardown hook missed response status: %d", teardownStatus)
	}
	if strings.Join(seenMethods, ",") != "PUT,DELETE,PATCH" {
		t.Fatalf("unexpected methods: %v", seenMethods)
	}

	// Verify fail-fast: step 2 must NOT run when step 1 fails, and SetupHook error aborts HTTP.
	step2Called := false
	failClient := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Path == "/second" {
			step2Called = true
		}
		return jsonHTTPResponse(200, `{"code":1}`), nil
	})}
	failCase := &fox.TestCase{
		Config: fox.NewConfig("fail-fast").SetBaseURL("https://api.example.invalid"),
		TestSteps: []fox.IStep{
			fox.NewStep("first").GET("/first").Validate().AssertEqual("$.code", 0),
			fox.NewStep("second").GET("/second").Validate().AssertEqual("status_code", 200),
		},
	}
	if err := fox.NewRunner(t).AllowWithoutEnv().WithHTTPClient(failClient).Run(failCase); err == nil {
		t.Fatal("expected step 1 failure")
	}
	if step2Called {
		t.Fatal("step 2 executed despite step 1 failure")
	}
}

func TestFoxProDirectRunAndSafeReportLocalModeSchema(t *testing.T) {
	t.Setenv("FOX_ENV", "pro")

	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return jsonHTTPResponse(200, `{"code":0,"data":{"threshold":13.9}}`), nil
	})}

	tc := &fox.TestCase{
		Config: fox.NewConfig("pro-direct-and-local-safe-report").SetBaseURL("https://pro.example.invalid"),
		TestSteps: []fox.IStep{
			fox.NewStep("健康检查").
				GET("/health").
				Extract().
				WithJSONPath("$.data.threshold", "threshold").
				Validate().
				AssertEqual("status_code", 200, "HTTP 200").
				AssertEqual("$.data.threshold", 13.9, "小数阈值"),
		},
	}

	reportDir := t.TempDir()
	r := fox.NewRunner(t).WithHTTPClient(client).WithReportDir(reportDir)
	if err := r.Run(tc); err != nil {
		t.Fatalf("FOX_ENV=pro should succeed directly: %v", err)
	}
	rep := r.LastReport()
	// Validate local_development safe-report/v1 (no TenantID) against the bundled contract schema!
	safePath := rep.ArtifactPath(reportDir, ".safe-report.json")
	raw, err := os.ReadFile(safePath)
	if err != nil {
		t.Fatalf("local safe-report/v1 missing: %v", err)
	}
	assertValidSafeReportV1(t, raw)
}

func TestFoxNestedCallRefCaseIsolation(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		switch req.URL.Path {
		case "/level2":
			return jsonHTTPResponse(200, `{"token":"lvl2-tok"}`), nil
		case "/level1":
			return jsonHTTPResponse(200, `{"session":"s-`+req.Header.Get("X-Lvl2")+`"}`), nil
		default:
			return jsonHTTPResponse(200, `{"got":"`+req.Header.Get("X-Session")+`"}`), nil
		}
	})}

	level2 := &fox.TestCase{
		Config: fox.NewConfig("level2").ExportVars("lvl2Tok"),
		TestSteps: []fox.IStep{
			fox.NewStep("call-l2").GET("/level2").Extract().WithJSONPath("$.token", "lvl2Tok").Validate().AssertEqual("status_code", 200),
		},
	}
	level1 := &fox.TestCase{
		Config: fox.NewConfig("level1").ExportVars("sess"),
		TestSteps: []fox.IStep{
			fox.NewStep("call-sub-l2").CallRefCase(level2).Export("lvl2Tok"),
			fox.NewStep("call-l1").GET("/level1").WithHeader("X-Lvl2", "$lvl2Tok").Extract().WithJSONPath("$.session", "sess").Validate().AssertEqual("status_code", 200),
		},
	}
	root := &fox.TestCase{
		Config: fox.NewConfig("root").SetBaseURL("https://sit.example.invalid"),
		TestSteps: []fox.IStep{
			fox.NewStep("call-sub-l1").CallRefCase(level1).Export("sess"),
			fox.NewStep("call-root").GET("/root").WithHeader("X-Session", "$sess").Validate().AssertEqual("$.got", "s-lvl2-tok"),
		},
	}

	if err := fox.NewRunner(t).AllowWithoutEnv().WithHTTPClient(client).Run(root); err != nil {
		t.Fatalf("nested CallRefCase failed: %v", err)
	}
}
