package examples_test

import (
	"testing"
	"time"

	"github.com/eastsheen-dev/fox-runner/fox"
	"github.com/eastsheen-dev/fox-runner/fox/tag"
)

// NewPublicHTTPBinCase demonstrates a multi-step Go DSL case against https://httpbin.org
// with variable extraction, JSON payload chaining, and response assertions.
func NewPublicHTTPBinCase() *fox.TestCase {
	return &fox.TestCase{
		Config: fox.NewConfig("Public HTTPBin Echo Flow").
			WithID("DEMO_httpbin_go_flow").
			WithTags("demo", tag.Smoke, tag.Positive, tag.Readonly).
			WithEnvs("demo").
			SetBaseURL("https://httpbin.org").
			WithTimeout(15 * time.Second).
			WithVariables(map[string]any{
				"serviceName": "fox-runner",
			}),
		TestSteps: []fox.IStep{
			fox.NewStep("get_query_echo").
				GET("/get").
				WithParams(map[string]any{"framework": "$serviceName"}).
				Extract().
				WithJSONPath("$.origin", "clientOrigin").
				Validate().
				AssertEqual("status_code", 200, "HTTP 200 OK").
				AssertEqual("$.args.framework", "fox-runner", "query parameter echoed").
				AssertNotEmpty("$.origin", "origin IP returned"),

			fox.NewStep("post_json_echo").
				POST("/post").
				WithHeader("X-Demo-Client", "$serviceName").
				WithJSON(map[string]any{
					"origin": "$clientOrigin",
					"items":  []int{1, 2, 3},
				}).
				Validate().
				AssertEqual("status_code", 200, "HTTP 200 OK").
				AssertEqual("$.json.origin", "$clientOrigin", "extracted origin passed to next step").
				AssertLengthEqual("$.json.items", 3, "array payload preserved"),
		},
	}
}

// TestPublicHTTPBinFlow skips automatically during offline `go test ./...` runs
// when FOX_ENV is unset, and executes real requests when FOX_ENV=demo is specified.
func TestPublicHTTPBinFlow(t *testing.T) {
	if err := fox.NewRunner(t).WithRedact(fox.RedactMask, true).Run(NewPublicHTTPBinCase()); err != nil {
		t.Fatalf("public HTTPBin Go DSL example failed: %v", err)
	}
}

// TestPublicHTTPBinYAMLFlow executes the declarative httpbin_smoke.yaml example
// when FOX_ENV=demo is set.
func TestPublicHTTPBinYAMLFlow(t *testing.T) {
	if err := fox.NewRunner(t).WithRedact(fox.RedactMask, true).RunFile("httpbin_smoke.yaml"); err != nil {
		t.Fatalf("public HTTPBin YAML example failed: %v", err)
	}
}

// TestPublicExamplesOfflineValid validates that both Go DSL and YAML example
// definitions parse and build cleanly without issuing external network calls.
func TestPublicExamplesOfflineValid(t *testing.T) {
	goCase := NewPublicHTTPBinCase()
	if goCase.GetConfig().ID != "DEMO_httpbin_go_flow" || len(goCase.GetSteps()) != 2 {
		t.Fatalf("unexpected Go DSL example case: %+v", goCase.GetConfig())
	}
	yamlCase, err := fox.LoadTestCaseFile("httpbin_smoke.yaml")
	if err != nil {
		t.Fatalf("LoadTestCaseFile(httpbin_smoke.yaml): %v", err)
	}
	if yamlCase.GetConfig().ID != "DEMO_httpbin_echo_flow" || len(yamlCase.GetSteps()) != 2 {
		t.Fatalf("unexpected YAML example case: %+v", yamlCase.GetConfig())
	}
}
