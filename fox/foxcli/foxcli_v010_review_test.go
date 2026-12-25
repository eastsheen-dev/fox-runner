package foxcli_test

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/eastsheen-dev/fox-runner/fox"
	"github.com/eastsheen-dev/fox-runner/fox/foxcli"
)

// TestV010_VarsFileNullAndNonObjectDoNotPanic verifies that --vars-file containing
// JSON `null`, an array, or trailing garbage combined with --var k=v fails cleanly
// with exit code 2 instead of panicking on a nil map assignment.
func TestV010_VarsFileNullAndNonObjectDoNotPanic(t *testing.T) {
	suite := fox.NewSuite()
	if err := suite.Register(fox.CaseEntry{
		ID:   "dummy",
		Name: "dummy",
		Envs: []string{"sit"},
		Factory: func() fox.ITestCase {
			return &fox.TestCase{
				Config: fox.NewConfig("dummy").WithID("dummy").SetBaseURL("https://example.invalid"),
			}
		},
	}); err != nil {
		t.Fatal(err)
	}

	tmp := t.TempDir()
	for name, content := range map[string]string{
		"null.json":     "null",
		"array.json":    "[1, 2]",
		"trailing.json": `{"a":1} {"b":2}`,
	} {
		p := filepath.Join(tmp, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		var out, errBuf bytes.Buffer
		code := foxcli.Run(
			[]string{"run", "--env", "sit", "--vars-file", p, "--var", "k=v", "--report-dir", ""},
			&out,
			&errBuf,
			foxcli.WithSuite(suite),
		)
		if code != 2 {
			t.Errorf("%s: expected exit code 2, got %d (stderr=%s)", name, code, errBuf.String())
		}
		if !strings.Contains(errBuf.String(), "parse platform vars") {
			t.Errorf("%s: expected platform vars error message, got %q", name, errBuf.String())
		}
	}
}

// TestV010_GracefulSignalContextDoubleSignalDoesNotExitProcess verifies that
// SetupGracefulSignalContext cancels the context on the first signal and survives
// a second signal without terminating the host/test process via os.Exit.
func TestV010_GracefulSignalContextDoubleSignalDoesNotExitProcess(t *testing.T) {
	ctx, cancel := foxcli.SetupGracefulSignalContext()
	defer cancel()

	p, err := os.FindProcess(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Signal(syscall.SIGINT); err != nil {
		t.Skipf("cannot send SIGINT to self: %v", err)
	}
	select {
	case <-ctx.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("context was not cancelled after first SIGINT")
	}
	// Second signal must NOT invoke os.Exit(130) in library mode.
	_ = p.Signal(syscall.SIGINT)
	time.Sleep(30 * time.Millisecond)
}

// TestV010_FoxCLICoverage_ListRunReportCatalogAndErrorBranches exercises list --json,
// run (--file, --summary-json, --stop-on-fail, --timeout, env gates), report render,
// catalog sync, MapRunExitCode, PlatformOpenCommand, and invalid flag branches.
func TestV010_FoxCLICoverage_ListRunReportCatalogAndErrorBranches(t *testing.T) {
	suite := fox.NewSuite()
	if err := suite.Register(fox.CaseEntry{
		ID:      "cli_ok",
		Name:    "CLI OK Case",
		Tags:    []string{"smoke", "p0"},
		Envs:    []string{"sit"},
		WorkDir: ".",
		Factory: func() fox.ITestCase {
			return &fox.TestCase{
				Config: fox.NewConfig("CLI OK Case").WithID("cli_ok").WithEnvs("sit"),
				TestSteps: []fox.IStep{
					fox.NewStep("noop").DynamicSteps(func(_ *fox.DynamicContext) ([]fox.IStep, error) {
						return nil, nil
					}),
				},
			}
		},
	}); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer

	// 1. Empty args, help, unknown command, invalid subcommand options.
	if code := foxcli.Run(nil, &out, &errBuf, foxcli.WithSuite(suite)); code != 2 {
		t.Errorf("empty args: want 2, got %d", code)
	}
	if code := foxcli.Run([]string{"--help"}, &out, &errBuf, foxcli.WithSuite(suite)); code != 0 {
		t.Errorf("--help: want 0, got %d", code)
	}
	if code := foxcli.Run([]string{"no-such-cmd"}, &out, &errBuf, foxcli.WithSuite(suite)); code != 2 {
		t.Errorf("unknown cmd: want 2, got %d", code)
	}
	if code := foxcli.Run([]string{"list"}, &out, &errBuf, foxcli.WithSubcommand(foxcli.Subcommand{Name: "run"})); code != 2 {
		t.Errorf("reserved subcommand collision: want 2, got %d", code)
	}
	if code := foxcli.Run([]string{"list"}, &out, &errBuf, foxcli.WithSubcommand(foxcli.Subcommand{Name: "empty-handler"})); code != 2 {
		t.Errorf("nil Run handler: want 2, got %d", code)
	}
	if code := foxcli.Run([]string{"list"}, &out, &errBuf, foxcli.WithSubcommand(foxcli.Subcommand{
		Name: "bad space",
		Run:  func(_ []string, _, _ io.Writer) int { return 0 },
	})); code != 2 {
		t.Errorf("whitespace subcommand name: want 2, got %d", code)
	}

	// 2. list (text + --json + invalid regex).
	out.Reset()
	errBuf.Reset()
	if code := foxcli.Run([]string{"list", "--tag", "smoke", "--json"}, &out, &errBuf, foxcli.WithSuite(suite)); code != 0 || !strings.Contains(out.String(), `"cli_ok"`) {
		t.Errorf("list --json failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}
	if code := foxcli.Run([]string{"list", "--filter", "["}, &out, &errBuf, foxcli.WithSuite(suite)); code != 2 {
		t.Errorf("list invalid regex: want 2, got %d", code)
	}

	// 3. run batch with --summary-json, report generation, and fox report render.
	repDir := t.TempDir()
	varsPath := filepath.Join(t.TempDir(), "vars.json")
	if err := os.WriteFile(varsPath, []byte("\xef\xbb\xbf"+`{"region":"cn"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	code := foxcli.Run([]string{
		"run",
		"--env", "sit",
		"--case", "cli_ok",
		"--report-dir", repDir,
		"--summary-json",
		"--stop-on-fail",
		"--timeout", "30s",
		"--redact", "mask,pii",
		"--vars-file", varsPath,
		"--var", "extra=1",
	}, &out, &errBuf, foxcli.WithSuite(suite))
	if code != 0 || !strings.Contains(out.String(), "FOX_RESULT ") {
		t.Fatalf("fox run failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}

	// Locate generated *.fox-report.json and render HTML via `fox report render`.
	var foundJSON string
	_ = filepath.WalkDir(repDir, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() && strings.HasSuffix(d.Name(), ".fox-report.json") {
			foundJSON = p
		}
		return nil
	})
	if foundJSON == "" {
		t.Fatalf("expected .fox-report.json under %s", repDir)
	}
	renderedHTML := filepath.Join(t.TempDir(), "rendered.html")
	out.Reset()
	errBuf.Reset()
	if code := foxcli.Run([]string{"report", "render", "--in", foundJSON, "--out", renderedHTML}, &out, &errBuf); code != 0 {
		t.Fatalf("report render failed: code=%d err=%s", code, errBuf.String())
	}
	if _, err := os.Stat(renderedHTML); err != nil {
		t.Fatalf("rendered HTML missing: %v", err)
	}
	if code := foxcli.Run([]string{"report"}, &out, &errBuf); code != 2 {
		t.Errorf("report missing subcommand: want 2, got %d", code)
	}
	if code := foxcli.Run([]string{"report", "render"}, &out, &errBuf); code != 2 {
		t.Errorf("report render missing --in: want 2, got %d", code)
	}
	if code := foxcli.Run([]string{"report", "render", "--in", filepath.Join(repDir, "missing.json")}, &out, &errBuf); code != 1 {
		t.Errorf("report render missing file: want 1, got %d", code)
	}

	// 4. run error branches: missing env (3), no matching case (2), bad --var (2), bad --redact (2), --file boundary block (2).
	t.Setenv("FOX_ENV", "")
	if code := foxcli.Run([]string{"run", "--case", "cli_ok", "--report-dir", ""}, &out, &errBuf, foxcli.WithSuite(suite)); code != 3 {
		t.Errorf("missing env gate: want 3, got %d", code)
	}
	if code := foxcli.Run([]string{"run", "--env", "sit", "--case", "nonexistent"}, &out, &errBuf, foxcli.WithSuite(suite)); code != 2 {
		t.Errorf("unknown case: want 2, got %d", code)
	}
	if code := foxcli.Run([]string{"run", "--env", "sit", "--var", "badpair"}, &out, &errBuf, foxcli.WithSuite(suite)); code != 2 {
		t.Errorf("bad --var: want 2, got %d", code)
	}
	if code := foxcli.Run([]string{"run", "--env", "sit", "--redact", "invalid"}, &out, &errBuf, foxcli.WithSuite(suite)); code != 2 {
		t.Errorf("bad --redact: want 2, got %d", code)
	}
	outsideFile := filepath.Join(t.TempDir(), "outside.yaml")
	_ = os.WriteFile(outsideFile, []byte("config:\n  name: out\nteststeps:\n  - name: s\n    request:\n      method: GET\n      url: https://example.invalid\n"), 0o600)
	if code := foxcli.Run([]string{"run", "--env", "sit", "--tenant-id", "t1", "--project-id", "p1", "--module-id", "m1", "--work-dir", repDir, "--file", outsideFile}, &out, &errBuf, foxcli.WithSuite(suite)); code != 2 {
		t.Errorf("--file outside tenant boundary: want 2, got %d", code)
	}

	// 5. catalog delegation & exit code mapping helpers.
	if code := foxcli.Run([]string{"catalog"}, &out, &errBuf); code != 2 {
		t.Errorf("catalog without sync: want 2, got %d", code)
	}
	if foxcli.PlatformOpenCommand() == "" {
		t.Error("PlatformOpenCommand returned empty string")
	}
	if foxcli.MapRunExitCode(nil, true, false) != 130 ||
		foxcli.MapRunExitCode(nil, false, true) != 124 ||
		foxcli.MapRunExitCode(&fox.FoxError{Kind: fox.ErrCancelled}, false, false) != 130 ||
		foxcli.MapRunExitCode(&fox.FoxError{Kind: fox.ErrConfig}, false, false) != 2 ||
		foxcli.MapRunExitCode(&fox.FoxError{Kind: fox.ErrGate}, false, false) != 3 ||
		foxcli.MapRunExitCode(&fox.FoxError{Kind: fox.ErrDelivery}, false, false) != 4 ||
		foxcli.MapRunExitCode(&fox.FoxError{Kind: fox.ErrAssertion}, false, false) != 1 {
		t.Error("MapRunExitCode mismatch")
	}
}
