package foxcli_test

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/eastsheen-dev/fox-runner/fox"
	"github.com/eastsheen-dev/fox-runner/fox/foxcli"
)

func TestFoxCLIPluggableSubcommandAndCoreCommands(t *testing.T) {
	suite := fox.NewSuite()
	if err := suite.Register(fox.CaseEntry{
		ID:   "demo_ping",
		Name: "示例探活",
		Tags: []string{"smoke"},
		Envs: []string{"sit"},
		Factory: func() fox.ITestCase {
			return &fox.TestCase{
				Config: fox.NewConfig("示例探活").WithID("demo_ping"),
			}
		},
	}); err != nil {
		t.Fatal(err)
	}

	var customArgSeen string
	customCmd := foxcli.Subcommand{
		Name:      "custom-check",
		UsageLine: "fox custom-check",
		Summary:   "Custom business extension command",
		Run: func(args []string, stdout, _ io.Writer) int {
			customArgSeen = strings.Join(args, ",")
			_, _ = stdout.Write([]byte("custom-ok\n"))
			return 0
		},
	}

	var out, errBuf bytes.Buffer
	code := foxcli.Run([]string{"help"}, &out, &errBuf, foxcli.WithSuite(suite), foxcli.WithSubcommand(customCmd))
	if code != 0 || !strings.Contains(out.String(), "fox custom-check") {
		t.Fatalf("help failed: code=%d out=%s", code, out.String())
	}

	out.Reset()
	errBuf.Reset()
	code = foxcli.Run([]string{"custom-check", "--flag", "v1"}, &out, &errBuf, foxcli.WithSuite(suite), foxcli.WithSubcommand(customCmd))
	if code != 0 || customArgSeen != "--flag,v1" || strings.TrimSpace(out.String()) != "custom-ok" {
		t.Fatalf("custom subcommand dispatch failed: code=%d args=%q out=%q", code, customArgSeen, out.String())
	}

	out.Reset()
	errBuf.Reset()
	code = foxcli.Run([]string{"list"}, &out, &errBuf, foxcli.WithSuite(suite))
	if code != 0 || !strings.Contains(out.String(), "demo_ping") {
		t.Fatalf("foxcli list failed: code=%d out=%q", code, out.String())
	}
}

func TestFoxCLISignalCancelIdempotentAndSubcommandValidation(t *testing.T) {
	// 1. SetupGracefulSignalContext cancel function MUST be idempotent (never panic on double call)
	_, cancel := foxcli.SetupGracefulSignalContext()
	cancel()
	cancel()

	// 2. Reject reserved built-in subcommand names ("run") and names with whitespace ("bad name")
	var out, errBuf bytes.Buffer
	code := foxcli.Run([]string{"list"}, &out, &errBuf, foxcli.WithSubcommand(foxcli.Subcommand{
		Name: "run",
		Run:  func([]string, io.Writer, io.Writer) int { return 0 },
	}))
	if code != 2 || !strings.Contains(errBuf.String(), "cannot override built-in") {
		t.Fatalf("expected exit code 2 for reserved subcommand 'run', got code=%d stderr=%q", code, errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	code = foxcli.Run([]string{"list"}, &out, &errBuf, foxcli.WithSubcommand(foxcli.Subcommand{
		Name: "bad name",
		Run:  func([]string, io.Writer, io.Writer) int { return 0 },
	}))
	if code != 2 || !strings.Contains(errBuf.String(), "whitespace") {
		t.Fatalf("expected exit code 2 for whitespace subcommand, got code=%d stderr=%q", code, errBuf.String())
	}

	// 3. report render write failure must exit with delivery error code 4
	dir := t.TempDir()
	inJSON := filepath.Join(dir, "sample.fox-report.json")
	if err := (&fox.RunReport{RunID: "test-run"}).WriteJSON(inJSON); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	// Passing an existing directory as --out triggers write delivery error -> exit code 4
	code = foxcli.Run([]string{"report", "render", "--in", inJSON, "--out", dir}, &out, &errBuf)
	if code != 4 {
		t.Fatalf("expected exit code 4 when report render --out fails to write, got %d (stderr=%s)", code, errBuf.String())
	}
}

func TestFoxCLIRunJUnitFlagsReportFormatsAndRenderJUnit(t *testing.T) {
	suite := fox.NewSuite()
	if err := suite.Register(fox.CaseEntry{
		ID:   "jenkins_smoke_01",
		Name: "Jenkins冒烟探活",
		Tags: []string{"smoke"},
		Envs: []string{"sit"},
		Factory: func() fox.ITestCase {
			return &fox.TestCase{
				Config: fox.NewConfig("Jenkins冒烟探活").WithID("jenkins_smoke_01").WithEnvs("sit"),
				TestSteps: []fox.IStep{
					fox.NewStep("探活接口").DynamicSteps(func(_ *fox.DynamicContext) ([]fox.IStep, error) {
						return nil, nil
					}),
				},
			}
		},
	}); err != nil {
		t.Fatal(err)
	}

	// 1. Invalid --report-format returns exit code 2.
	var out, errBuf bytes.Buffer
	code := foxcli.Run([]string{"run", "--env", "sit", "--report-format", "invalid_fmt"}, &out, &errBuf, foxcli.WithSuite(suite))
	if code != 2 || !strings.Contains(errBuf.String(), "invalid report format") {
		t.Fatalf("expected exit code 2 on invalid --report-format, got code=%d stderr=%s", code, errBuf.String())
	}

	// 2. Fixed --junit-out with --report-dir "" MUST override FOX_REPORT_DIR env var.
	dir := t.TempDir()
	envRepDir := filepath.Join(dir, "from-env-should-be-disabled")
	t.Setenv("FOX_REPORT_DIR", envRepDir)
	t.Setenv("FOX_REPORT_FORMAT", "none")
	junitOut := filepath.Join(dir, "jenkins-junit.xml")
	out.Reset()
	errBuf.Reset()
	code = foxcli.Run([]string{
		"run",
		"--env", "sit",
		"--report-dir", "",
		"--junit-out", junitOut,
		"--junit-suite", "Jenkins-API-Smoke",
		"--junit-classname", "testcase.shop.smoke",
		"--summary-json",
	}, &out, &errBuf, foxcli.WithSuite(suite))
	if code != 0 {
		t.Fatalf("fox run --junit-out failed: code=%d stderr=%s out=%s", code, errBuf.String(), out.String())
	}
	if _, statErr := os.Stat(envRepDir); !os.IsNotExist(statErr) {
		t.Fatalf("expected --report-dir \"\" to override FOX_REPORT_DIR=%q, but dir exists (err=%v)", envRepDir, statErr)
	}
	rawXML, err := os.ReadFile(junitOut)
	if err != nil {
		t.Fatalf("read junit-out: %v", err)
	}
	xmlStr := string(rawXML)
	for _, want := range []string{
		`name="Jenkins-API-Smoke"`,
		`classname="testcase.shop.smoke"`,
		`name="Jenkins冒烟探活"`,
		`<properties>`,
		`name="case.id" value="jenkins_smoke_01"`,
		`<system-out>`,
		`探活接口 (PASSED,`,
	} {
		if !strings.Contains(xmlStr, want) {
			t.Fatalf("expected %q in JUnit XML, got:\n%s", want, xmlStr)
		}
	}
	// Verify FOX_RESULT JSON summary contains junitReport and omits htmlReport.
	var foundResult bool
	for _, line := range strings.Split(out.String(), "\n") {
		if strings.HasPrefix(line, "FOX_RESULT ") {
			foundResult = true
			var summary map[string]any
			if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "FOX_RESULT ")), &summary); err != nil {
				t.Fatalf("parse FOX_RESULT: %v", err)
			}
			if summary["junitReport"] != junitOut {
				t.Fatalf("expected junitReport=%q in FOX_RESULT, got %+v", junitOut, summary)
			}
			if _, hasHTML := summary["htmlReport"]; hasHTML {
				t.Fatalf("expected no htmlReport in FOX_RESULT when HTML disabled, got %+v", summary)
			}
		}
	}
	if !foundResult {
		t.Fatalf("missing FOX_RESULT line in stdout:\n%s", out.String())
	}

	// 3. --report-format json in reportDir, then offline `fox report render --format junit`
	repDir := filepath.Join(dir, "rep")
	out.Reset()
	errBuf.Reset()
	code = foxcli.Run([]string{
		"run",
		"--env", "sit",
		"--run-id", "offline-render-01",
		"--report-dir", repDir,
		"--report-format", "json",
	}, &out, &errBuf, foxcli.WithSuite(suite))
	if code != 0 {
		t.Fatalf("fox run --report-format json failed: code=%d stderr=%s", code, errBuf.String())
	}
	jsonMatches, _ := filepath.Glob(filepath.Join(repDir, "*", "*", "*.fox-report.json"))
	if len(jsonMatches) != 1 {
		t.Fatalf("expected 1 fox-report.json, got %v", jsonMatches)
	}
	htmlMatches, _ := filepath.Glob(filepath.Join(repDir, "*", "*", "*.html"))
	if len(htmlMatches) != 0 {
		t.Fatalf("expected 0 html files when --report-format json, got %v", htmlMatches)
	}

	renderedJUnit := filepath.Join(dir, "rendered.junit.xml")
	out.Reset()
	errBuf.Reset()
	code = foxcli.Run([]string{
		"report", "render",
		"--in", jsonMatches[0],
		"--format", "junit",
		"--junit-classname", "rendered.shop.smoke",
		"--out", renderedJUnit,
	}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("fox report render --format junit failed: code=%d stderr=%s", code, errBuf.String())
	}
	renderedRaw, err := os.ReadFile(renderedJUnit)
	if err != nil || !strings.Contains(string(renderedRaw), `classname="rendered.shop.smoke"`) {
		t.Fatalf("unexpected rendered JUnit XML: err=%v xml=%s", err, string(renderedRaw))
	}
}

func TestFoxCLIInvalidRedactEnvFailsClosed(t *testing.T) {
	t.Setenv("FOX_REDACT", "strcit")
	var out, errBuf bytes.Buffer
	if code := foxcli.Run([]string{"run", "--env", "sit"}, &out, &errBuf, foxcli.WithSuite(fox.NewSuite())); code != 2 {
		t.Fatalf("invalid FOX_REDACT must exit 2, got %d (stderr=%s)", code, errBuf.String())
	}
	// An explicit valid --redact overrides the broken environment value.
	out.Reset()
	errBuf.Reset()
	if code := foxcli.Run([]string{"run", "--env", "sit", "--redact", "mask"}, &out, &errBuf, foxcli.WithSuite(fox.NewSuite())); code == 2 && strings.Contains(errBuf.String(), "redact") {
		t.Fatalf("explicit --redact mask must override FOX_REDACT, stderr=%s", errBuf.String())
	}
}

func TestFoxCLIInvalidConcurrencyFailsClosed(t *testing.T) {
	suite := func() *fox.Suite {
		s := fox.NewSuite()
		if err := s.Register(fox.CaseEntry{ID: "noop", Factory: func() fox.ITestCase {
			return &fox.TestCase{Config: fox.NewConfig("noop")}
		}}); err != nil {
			t.Fatal(err)
		}
		return s
	}
	for _, args := range [][]string{
		{"run", "--env", "sit", "--concurrency", "0"},
		{"run", "--env", "sit", "--concurrency", "65"},
		{"run", "--env", "sit", "--concurrency", "010"},
		{"run", "--env", "sit", "--concurrency", "0x4"},
	} {
		var out, errBuf bytes.Buffer
		if code := foxcli.Run(args, &out, &errBuf, foxcli.WithSuite(suite())); code != 2 || !strings.Contains(errBuf.String(), "concurrency") {
			t.Fatalf("%v must exit 2 with a concurrency error, got %d (stderr=%s)", args, code, errBuf.String())
		}
	}
	t.Setenv("FOX_CONCURRENCY", "many")
	var out, errBuf bytes.Buffer
	if code := foxcli.Run([]string{"run", "--env", "sit"}, &out, &errBuf, foxcli.WithSuite(suite())); code != 2 || !strings.Contains(errBuf.String(), "FOX_CONCURRENCY") {
		t.Fatalf("invalid FOX_CONCURRENCY must exit 2, got %d (stderr=%s)", code, errBuf.String())
	}
}

func TestFoxCLIUpdateSchemasFlagAndPlatformGuard(t *testing.T) {
	dir := t.TempDir()
	suite := fox.NewSuite()
	if err := suite.Register(fox.CaseEntry{
		ID:      "cli_schema_case",
		WorkDir: dir,
		Factory: func() fox.ITestCase {
			return &fox.TestCase{
				Config: fox.NewConfig("cli_schema_case").SetBaseURL("https://cli-schema.test"),
				TestSteps: []fox.IStep{
					fox.NewStep("ping").GET("/ping").Validate(),
				},
			}
		},
	}); err != nil {
		t.Fatal(err)
	}

	// Platform mode (--tenant-id) combined with --update-schemas must exit 2 (ErrConfig).
	var out, errBuf bytes.Buffer
	code := foxcli.Run([]string{
		"run", "--env", "sit",
		"--tenant-id", "tenant-a", "--project-id", "proj-a", "--module-id", "mod-a",
		"--update-schemas",
	}, &out, &errBuf, foxcli.WithSuite(suite))
	if code != 2 || !strings.Contains(errBuf.String(), "platform mode") {
		t.Fatalf("expected exit 2 rejecting --update-schemas in platform mode, got %d (stderr=%s)", code, errBuf.String())
	}

	// Invalid FOX_UPDATE_SCHEMAS fails closed with exit 2 unless overridden by explicit --update-schemas=false.
	t.Setenv("FOX_UPDATE_SCHEMAS", "invalid_bool")
	out.Reset()
	errBuf.Reset()
	if code := foxcli.Run([]string{"run", "--env", "sit"}, &out, &errBuf, foxcli.WithSuite(suite)); code != 2 {
		t.Fatalf("invalid FOX_UPDATE_SCHEMAS must exit 2, got %d", code)
	}
}

func TestFoxCLIDuplicateAndInvalidConcurrencyFlagsFailClosed(t *testing.T) {
	dir := t.TempDir()
	suite := fox.NewSuite()
	if err := suite.Register(fox.CaseEntry{
		ID:      "cli_conc_dup",
		WorkDir: dir,
		Factory: func() fox.ITestCase {
			return &fox.TestCase{
				Config:    fox.NewConfig("cli_conc_dup").SetBaseURL("https://conc-dup.test"),
				TestSteps: []fox.IStep{fox.NewStep("s").GET("/ok").Validate()},
			}
		},
	}); err != nil {
		t.Fatal(err)
	}

	for _, args := range [][]string{
		{"run", "--env", "sit", "--concurrency", "0", "--concurrency", "4"},
		{"run", "--env", "sit", "--concurrency", "bad", "--concurrency", "2"},
		{"run", "--env", "sit", "--concurrency", "2", "--concurrency", "4"},
		{"run", "--env", "sit", "--concurrency=2", "--concurrency=2"},
	} {
		var out, errBuf bytes.Buffer
		code := foxcli.Run(args, &out, &errBuf, foxcli.WithSuite(suite))
		if code != 2 {
			t.Fatalf("args %v must fail closed with exit code 2, got %d (stderr=%s)", args, code, errBuf.String())
		}
	}
}
