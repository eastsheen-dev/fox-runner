// Package foxcli implements the embeddable, business-agnostic command-line
// driver for the fox API automation framework (`list`, `run`, `catalog`,
// `report`, plus pluggable business subcommands).
//
// Business testcase repositories embed foxcli via a 10-line `cmd/fox/main.go`
// that blank-imports their generated `zz_register_gen.go` package and calls
// `os.Exit(foxcli.Main())`.
package foxcli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"

	"github.com/eastsheen-dev/fox-runner/fox"
	"github.com/eastsheen-dev/fox-runner/fox/catalog"
)

// Subcommand registers an optional domain-specific CLI subcommand (e.g. `fox eval`)
// from a business testcase repository without introducing reverse dependencies into fox-runner.
type Subcommand struct {
	Name      string
	UsageLine string // e.g. "fox eval"; defaults to "fox " + Name
	Summary   string
	Run       func(args []string, stdout, stderr io.Writer) int
}

type config struct {
	suite          *fox.Suite
	httpClient     *http.Client
	subOrder       []string
	subcmds        map[string]Subcommand
	configErr      error
	onSecondSignal func(int)
}

var reservedSubcommandNames = map[string]bool{
	"list":    true,
	"run":     true,
	"catalog": true,
	"report":  true,
	"help":    true,
	"-h":      true,
	"--help":  true,
}

// Option customizes foxcli execution.
type Option func(*config)

// WithSuite overrides fox.DefaultSuite() (primarily for isolated unit testing).
func WithSuite(s *fox.Suite) Option {
	return func(c *config) {
		c.suite = s
	}
}

// WithHTTPClient injects a custom *http.Client into `fox run` (primarily for
// socket-free in-memory transport tests in restricted CI/sandbox environments).
func WithHTTPClient(client *http.Client) Option {
	return func(c *config) {
		c.httpClient = client
	}
}

// WithSubcommand attaches a custom subcommand to the CLI dispatcher and help text.
// Empty names, names containing whitespace, nil handlers, or names colliding with
// built-in fox commands cause Run to fail closed with exit code 2.
func WithSubcommand(cmd Subcommand) Option {
	return func(c *config) {
		if c.configErr != nil {
			return
		}
		name := strings.TrimSpace(cmd.Name)
		if name == "" || cmd.Run == nil {
			c.configErr = fmt.Errorf("invalid custom subcommand registration: empty name or nil Run handler")
			return
		}
		if strings.IndexFunc(name, unicode.IsSpace) >= 0 {
			c.configErr = fmt.Errorf("invalid custom subcommand %q: name must not contain whitespace", name)
			return
		}
		if reservedSubcommandNames[name] {
			c.configErr = fmt.Errorf("invalid custom subcommand %q: cannot override built-in fox command", name)
			return
		}
		cmd.Name = name
		if c.subcmds == nil {
			c.subcmds = make(map[string]Subcommand)
		}
		if _, exists := c.subcmds[name]; !exists {
			c.subOrder = append(c.subOrder, name)
		}
		c.subcmds[name] = cmd
	}
}

type stringSliceFlag []string

func (s *stringSliceFlag) String() string { return strings.Join(*s, ",") }
func (s *stringSliceFlag) Set(v string) error {
	*s = append(*s, v)
	return nil
}

type concurrencyFlag struct {
	set   bool
	value int
	raw   string
}

func (c *concurrencyFlag) String() string { return c.raw }
func (c *concurrencyFlag) Set(v string) error {
	if c.set {
		return fmt.Errorf("duplicate --concurrency flag is not allowed")
	}
	n, err := fox.ParseConcurrencySpec(v)
	if err != nil {
		return err
	}
	c.set = true
	c.value = n
	c.raw = v
	return nil
}

type junitHTTPDetailFlag struct {
	envRaw string
	set    bool
	raw    string
	mode   fox.JUnitHTTPDetailMode
}

func newJUnitHTTPDetailFlag() junitHTTPDetailFlag {
	return junitHTTPDetailFlag{envRaw: strings.TrimSpace(os.Getenv("FOX_JUNIT_HTTP_DETAIL"))}
}

func (f *junitHTTPDetailFlag) String() string {
	if f.set {
		return f.raw
	}
	return f.envRaw
}

func (f *junitHTTPDetailFlag) Set(v string) error {
	if f.set {
		return fmt.Errorf("duplicate --junit-http-detail flag is not allowed")
	}
	trimmed := strings.TrimSpace(v)
	var parsed fox.JUnitHTTPDetailMode
	if trimmed != "" {
		var err error
		parsed, err = fox.ParseJUnitHTTPDetailMode(trimmed)
		if err != nil {
			return err
		}
	}
	f.set = true
	f.raw = v
	f.mode = parsed
	return nil
}

func (f *junitHTTPDetailFlag) resolve() (fox.JUnitHTTPDetailMode, bool, error) {
	if f.set {
		return f.mode, true, nil
	}
	if f.envRaw == "" {
		return "", false, nil
	}
	parsed, err := fox.ParseJUnitHTTPDetailMode(f.envRaw)
	if err != nil {
		return "", false, err
	}
	return parsed, false, nil
}

// Main runs the fox CLI against os.Args[1:], os.Stdout, and os.Stderr.
// Unlike library-level Run, Main forces process exit (code 130) if a second
// SIGINT/SIGTERM arrives after graceful shutdown has already begun.
func Main(opts ...Option) int {
	mainOpts := make([]Option, 0, len(opts)+1)
	mainOpts = append(mainOpts, func(c *config) {
		c.onSecondSignal = os.Exit
	})
	mainOpts = append(mainOpts, opts...)
	return Run(os.Args[1:], os.Stdout, os.Stderr, mainOpts...)
}

// Run dispatches fox subcommands and returns semantic exit codes:
//
//	0   = success
//	1   = test case assertion/extraction/transport/panic failure or catalog drift
//	2   = invalid CLI flags / usage / case config error / unknown case
//	3   = environment safety gate blocked execution (missing FOX_ENV or --confirm-env)
//	4   = report file write or platform callback delivery failure
//	124 = global --timeout deadline exceeded
//	130 = interrupted by SIGINT / SIGTERM
func Run(args []string, stdout, stderr io.Writer, opts ...Option) int {
	cfg := config{}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	if cfg.configErr != nil {
		fmt.Fprintf(stderr, "fox cli configuration error: %v\n", cfg.configErr)
		return 2
	}
	suite := cfg.suite
	if suite == nil {
		suite = fox.DefaultSuite()
	}
	if len(args) == 0 {
		printUsage(stderr, &cfg)
		return 2
	}
	switch args[0] {
	case "list":
		return runList(args[1:], stdout, stderr, suite)
	case "run":
		return runBatch(args[1:], stdout, stderr, suite, cfg.httpClient, cfg.onSecondSignal)
	case "catalog":
		return runCatalog(args[1:], stdout, stderr)
	case "report":
		return runReport(args[1:], stdout, stderr)
	case "-h", "--help", "help":
		printUsage(stdout, &cfg)
		return 0
	default:
		if cmd, ok := cfg.subcmds[args[0]]; ok {
			return cmd.Run(args[1:], stdout, stderr)
		}
		fmt.Fprintf(stderr, "unknown command %q\n\n", args[0])
		printUsage(stderr, &cfg)
		return 2
	}
}

func printUsage(w io.Writer, cfg *config) {
	fmt.Fprintln(w, "fox — HttpRunner v5-style Go API automation CLI")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Commands:")
	fmt.Fprintln(w, "  fox list           List registered fox test cases")
	fmt.Fprintln(w, "  fox run            Batch-run fox cases and emit unified JSON/safe-report/HTML/JUnit reports")
	fmt.Fprintln(w, "  fox catalog sync   Statically scan testcase/ and generate/check fox.entrypoints.json & zz_register_gen.go")
	fmt.Fprintln(w, "  fox report render  Render a fox-report.json or journal.ndjson into HTML/JUnit/safe-report")
	if cfg != nil {
		for _, name := range cfg.subOrder {
			cmd := cfg.subcmds[name]
			usage := strings.TrimSpace(cmd.UsageLine)
			if usage == "" {
				usage = "fox " + cmd.Name
			}
			fmt.Fprintf(w, "  %-17s  %s\n", usage, cmd.Summary)
		}
	}
}

func runList(args []string, stdout, stderr io.Writer, suite *fox.Suite) int {
	fs := flag.NewFlagSet("fox list", flag.ContinueOnError)
	fs.SetOutput(stderr)
	tags := fs.String("tag", "", "comma-separated tags to match")
	filter := fs.String("filter", "", "regex filter matched against case ID or Name")
	asJSON := fs.Bool("json", false, "output JSON array")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	entries, err := suite.Filter(fox.FilterOptions{
		Tags:        splitCSV(*tags),
		NamePattern: *filter,
	})
	if err != nil {
		fmt.Fprintf(stderr, "list error: %v\n", err)
		return 2
	}
	if *asJSON {
		type item struct {
			ID      string   `json:"id"`
			Name    string   `json:"name"`
			Tags    []string `json:"tags"`
			Envs    []string `json:"envs"`
			WorkDir string   `json:"workDir,omitempty"`
		}
		out := make([]item, 0, len(entries))
		for _, e := range entries {
			out = append(out, item{ID: e.ID, Name: e.Name, Tags: e.Tags, Envs: e.Envs, WorkDir: e.WorkDir})
		}
		enc := json.NewEncoder(stdout)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		if err := enc.Encode(out); err != nil {
			fmt.Fprintf(stderr, "encode json: %v\n", err)
			return 2
		}
		return 0
	}
	for _, e := range entries {
		if e.WorkDir != "" {
			fmt.Fprintf(stdout, "%-36s  tags=%-20s  envs=%-14s  dir=%-26s  %s\n", e.ID, strings.Join(e.Tags, ","), strings.Join(e.Envs, ","), e.WorkDir, e.Name)
		} else {
			fmt.Fprintf(stdout, "%-36s  tags=%-20s  envs=%-14s  %s\n", e.ID, strings.Join(e.Tags, ","), strings.Join(e.Envs, ","), e.Name)
		}
	}
	return 0
}

func runBatch(args []string, stdout, stderr io.Writer, suite *fox.Suite, httpClient *http.Client, onSecondSignal func(int)) int {
	defaultReportDir := strings.TrimSpace(os.Getenv("FOX_REPORT_DIR"))
	if defaultReportDir == "" {
		defaultReportDir = fox.DefaultReportDir
	}
	fs := flag.NewFlagSet("fox run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	env := fs.String("env", os.Getenv("FOX_ENV"), "target environment (e.g. sit, uat, pro)")
	confirmEnv := fs.String("confirm-env", os.Getenv("FOX_CONFIRM_ENV"), "explicit confirmation required when target env is in protectedEnvs")
	cases := fs.String("case", "", "comma-separated exact case IDs (empty = all)")
	tags := fs.String("tag", "", "comma-separated tags")
	filter := fs.String("filter", "", "regex matched against case ID or Name")
	workDir := fs.String("work-dir", "", "base directory for resolving case WorkDir")
	reportDir := fs.String("report-dir", defaultReportDir, "directory to write fox-report/safe-report/HTML/JUnit (empty disables)")
	defaultReportFmt := strings.TrimSpace(os.Getenv("FOX_REPORT_FORMAT"))
	var reportFormat string
	fs.StringVar(&reportFormat, "report-format", defaultReportFmt, "comma-separated report formats in --report-dir: all (default), junit, html, json, safe, none")
	fs.StringVar(&reportFormat, "report-formats", defaultReportFmt, "alias of --report-format")
	safeOut := fs.String("safe-report-out", "", "exact output file path for fox.safe-report/v1 JSON")
	junitOut := fs.String("junit-out", strings.TrimSpace(os.Getenv("FOX_JUNIT_OUT")), "exact output file path for JUnit XML report")
	htmlOut := fs.String("html-out", strings.TrimSpace(os.Getenv("FOX_HTML_OUT")), "exact output file path for offline HTML report")
	junitSuite := fs.String("junit-suite", strings.TrimSpace(os.Getenv("FOX_JUNIT_SUITE")), "optional JUnit <testsuite> name override")
	junitClassName := fs.String("junit-classname", strings.TrimSpace(os.Getenv("FOX_JUNIT_CLASSNAME")), "optional JUnit <testcase> classname override")
	junitHTTPDetail := newJUnitHTTPDetailFlag()
	fs.Var(&junitHTTPDetail, "junit-http-detail", "HTTP request/response detail in JUnit XML: failure (default, failed step request/response preview), all (every step), or none")
	stopOnFail := fs.Bool("stop-on-fail", false, "stop batch run on first failed case")
	var concFlag concurrencyFlag
	fs.Var(&concFlag, "concurrency", "cases (scenarios) to run at the same time, base-10 integer 1-64; steps inside a case stay sequential (default: FOX_CONCURRENCY, then envs.json, else 1)")
	updateSchemas := fs.Bool("update-schemas", false, "record or merge response schema baseline files referenced by schema_drift assertions (disallowed in platform mode)")
	runID := fs.String("run-id", "", "explicit runId (for platform / CI correlation)")
	collectionID := fs.String("collection-id", "", "collectionId in fox.safe-report/v1")
	environmentID := fs.String("environment-id", "", "environmentId in fox.safe-report/v1 (defaults to --env)")
	rowID := fs.String("row-id", "", "rowId in fox.safe-report/v1")
	tenantID := fs.String("tenant-id", "", "platform tenantId (enables platform_approved report mode)")
	projectID := fs.String("project-id", "", "platform projectId")
	moduleID := fs.String("module-id", "", "platform businessModuleId")
	requestHash := fs.String("request-hash", "", "optional 64-hex SHA-256 requestHash for fox.safe-report/v1")
	callbackURL := fs.String("callback-url", "", "optional HTTP endpoint to POST fox.safe-report/v1 JSON")
	callbackToken := fs.String("callback-token", "", "optional Bearer token for --callback-url (prefer --callback-token-file or FOX_CALLBACK_TOKEN)")
	callbackTokenFile := fs.String("callback-token-file", "", "file containing Bearer token for --callback-url")
	callbackTimeout := fs.Duration("callback-timeout", 15*time.Second, "per-attempt HTTP timeout for --callback-url")
	callbackRequireHTTPS := fs.Bool("callback-require-https", false, "reject non-loopback plaintext http:// callback URLs")
	redactSpec := fs.String("redact", os.Getenv("FOX_REDACT"), "report/log redaction mode: off (default), mask, strict, mask,pii, strict,pii")
	proxyURL := fs.String("proxy", os.Getenv("FOX_PROXY"), "optional HTTP/HTTPS proxy URL")
	runTimeout := fs.Duration("timeout", 0, "optional overall execution timeout (e.g. 5m; exits with code 124 on expiry)")
	allowAbsPaths := fs.Bool("allow-abs-paths", false, "allow case asset/template paths outside workspace boundary in platform mode")
	summaryJSON := fs.Bool("summary-json", os.Getenv("FOX_SUMMARY_JSON") == "1", "emit machine-readable FOX_RESULT JSON line to stdout")
	varsFile := fs.String("vars-file", "", "optional JSON file of platform-injected variables")
	var varFlags stringSliceFlag
	fs.Var(&varFlags, "var", "platform-injected variable key=value (repeatable)")
	var fileFlags stringSliceFlag
	fs.Var(&fileFlags, "file", "YAML/JSON test case file or directory to run directly without catalog sync (repeatable)")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	activeSuite := suite
	if len(fileFlags) > 0 {
		boundaryRoot := ""
		if strings.TrimSpace(*tenantID) != "" && !*allowAbsPaths {
			boundaryRoot = strings.TrimSpace(*workDir)
			if boundaryRoot == "" {
				if cwd, err := os.Getwd(); err == nil {
					boundaryRoot = cwd
				}
			}
		}
		tempSuite := fox.NewSuite()
		for _, p := range fileFlags {
			loaded, err := fox.LoadCaseEntriesFromPathWithBoundary(p, boundaryRoot)
			if err != nil {
				fmt.Fprintf(stderr, "load --file %q: %v\n", p, err)
				return 2
			}
			for _, e := range loaded {
				if err := tempSuite.Register(e); err != nil {
					fmt.Fprintf(stderr, "register --file entry %q: %v\n", e.ID, err)
					return 2
				}
			}
		}
		activeSuite = tempSuite
	}

	entries, err := activeSuite.Filter(fox.FilterOptions{
		IDs:         splitCSV(*cases),
		Tags:        splitCSV(*tags),
		NamePattern: *filter,
	})
	if err != nil {
		fmt.Fprintf(stderr, "select cases: %v\n", err)
		return 2
	}
	if len(entries) == 0 {
		fmt.Fprintln(stderr, "no matching fox cases selected")
		return 2
	}

	platformVars, err := parsePlatformVars(*varsFile, varFlags)
	if err != nil {
		fmt.Fprintf(stderr, "parse platform vars: %v\n", err)
		return 2
	}

	redMode, redPII, err := fox.ParseRedactSpec(*redactSpec)
	if err != nil {
		fmt.Fprintf(stderr, "%v\n", err)
		return 2
	}

	parsedFormats, fmtErr := fox.ParseReportFormats(reportFormat)
	if fmtErr != nil {
		fmt.Fprintf(stderr, "%v\n", fmtErr)
		return 2
	}
	junitDetailMode, junitDetailFlagVisited, junitDetailErr := junitHTTPDetail.resolve()
	if junitDetailErr != nil {
		fmt.Fprintf(stderr, "%v\n", junitDetailErr)
		return 2
	}
	cfgReportFormats := parsedFormats
	if len(parsedFormats) == 0 {
		cfgReportFormats = []fox.ReportFormat{fox.ReportFormatNone}
	}

	policy := fox.FailurePolicyContinue
	if *stopOnFail {
		policy = fox.FailurePolicyStopOnFail
	}

	sigCtx, cancelSig := setupSignalContext(onSecondSignal)
	defer cancelSig()

	execCtx := sigCtx
	var timeoutCtx context.Context
	var cancelTimeout context.CancelFunc
	if *runTimeout > 0 {
		timeoutCtx, cancelTimeout = context.WithTimeout(sigCtx, *runTimeout)
		execCtx = timeoutCtx
		defer cancelTimeout()
	}

	runner := fox.NewRunner(nil).
		WithOutput(stdout).
		WithConfirmEnv(*confirmEnv).
		WithRedact(redMode, redPII).
		WithProxy(*proxyURL).
		WithAllowAbsPaths(*allowAbsPaths).
		WithReportDir(*reportDir).
		WithReportFormats(cfgReportFormats...).
		WithSafeReportOut(*safeOut).
		WithJUnitReportOut(*junitOut).
		WithHTMLReportOut(*htmlOut).
		WithJUnitReportOptions(fox.JUnitReportOptions{
			SuiteName:  *junitSuite,
			ClassName:  *junitClassName,
			HTTPDetail: junitDetailMode,
		}).
		WithSuppressReportHint(true)
	if concFlag.set {
		runner.WithConcurrency(concFlag.value)
	}
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "update-schemas" {
			runner.WithUpdateSchemas(*updateSchemas)
		}
	})
	if junitDetailFlagVisited && junitDetailMode == "" {
		runner = runner.WithJUnitHTTPDetail("")
	}
	if httpClient != nil {
		runner = runner.WithHTTPClient(httpClient)
	}

	rep, runErr := runner.RunPlatformContext(execCtx, fox.PlatformRunConfig{
		RunID:                *runID,
		Env:                  *env,
		CollectionID:         *collectionID,
		EnvironmentID:        *environmentID,
		RowID:                *rowID,
		TenantID:             *tenantID,
		ProjectID:            *projectID,
		BusinessModuleID:     *moduleID,
		RequestHash:          *requestHash,
		WorkDir:              *workDir,
		FailurePolicy:        policy,
		Variables:            platformVars,
		ReportDir:            *reportDir,
		ReportFormats:        cfgReportFormats,
		SafeReportOut:        *safeOut,
		JUnitReportOut:       *junitOut,
		HTMLReportOut:        *htmlOut,
		JUnitSuiteName:       *junitSuite,
		JUnitClassName:       *junitClassName,
		JUnitHTTPDetail:      junitDetailMode,
		CallbackURL:          *callbackURL,
		CallbackToken:        *callbackToken,
		CallbackTokenFile:    *callbackTokenFile,
		CallbackRequireHTTPS: *callbackRequireHTTPS,
		CallbackTimeout:      *callbackTimeout,
	}, entries)

	overallTimedOut := timeoutCtx != nil && errors.Is(timeoutCtx.Err(), context.DeadlineExceeded) && sigCtx.Err() == nil
	exitCode := MapRunExitCode(runErr, sigCtx.Err() != nil, overallTimedOut)

	var htmlPath, junitPath string
	if rep != nil {
		passed := 0
		skipped := 0
		failed := 0
		for _, c := range rep.Cases {
			switch c.State {
			case "passed":
				passed++
			case "skipped":
				skipped++
			default:
				failed++
			}
		}
		fmt.Fprintf(stdout, "\n=== FOX SUMMARY runId=%s env=%s passed=%d/%d skipped=%d duration=%dms ===\n", rep.RunID, rep.Env, passed, len(rep.Cases), skipped, rep.DurationMs)
		htmlPath = runner.LastHTMLReportPath()
		junitPath = runner.LastJUnitReportPath()
		if htmlPath != "" {
			absHTML, absErr := filepath.Abs(htmlPath)
			if absErr != nil {
				absHTML = htmlPath
			}
			fmt.Fprintf(stdout, "HTML 报告: %s (file://%s)\n打开方式: %s %s\n", absHTML, filepath.ToSlash(absHTML), PlatformOpenCommand(), htmlPath)
		} else if junitPath != "" {
			absJUnit, absErr := filepath.Abs(junitPath)
			if absErr != nil {
				absJUnit = junitPath
			}
			fmt.Fprintf(stdout, "JUnit 报告: %s\n", absJUnit)
		}
		if *summaryJSON {
			summaryDoc := map[string]any{
				"runId":      rep.RunID,
				"env":        rep.Env,
				"exitCode":   exitCode,
				"passed":     passed,
				"failed":     failed,
				"skipped":    skipped,
				"total":      len(rep.Cases),
				"complete":   rep.IsComplete(),
				"durationMs": rep.DurationMs,
			}
			if htmlPath != "" {
				summaryDoc["htmlReport"] = htmlPath
			}
			if junitPath != "" {
				summaryDoc["junitReport"] = junitPath
			}
			if rawSum, mErr := json.Marshal(summaryDoc); mErr == nil {
				fmt.Fprintf(stdout, "FOX_RESULT %s\n", string(rawSum))
			}
		}
	}
	if runErr != nil {
		fmt.Fprintf(stderr, "fox run failed: %v\n", runErr)
	}
	return exitCode
}

// SetupGracefulSignalContext traps SIGINT/SIGTERM and cancels the returned context
// on signal arrival without calling os.Exit, keeping library callers and tests safe.
func SetupGracefulSignalContext() (context.Context, context.CancelFunc) {
	return setupSignalContext(nil)
}

func setupSignalContext(onSecondSignal func(int)) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(context.Background())
	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	done := make(chan struct{})
	go func() {
		select {
		case <-sigCh:
			cancel()
			select {
			case <-sigCh:
				if onSecondSignal != nil {
					onSecondSignal(130)
				}
			case <-done:
			}
		case <-done:
		}
	}()
	var stopOnce sync.Once
	return ctx, func() {
		stopOnce.Do(func() {
			signal.Stop(sigCh)
			close(done)
			cancel()
		})
	}
}

// MapRunExitCode maps a fox execution error and signal/timeout state into the
// standardized CLI exit codes (0, 1, 2, 3, 4, 124, 130).
func MapRunExitCode(runErr error, signalCancelled bool, overallTimedOut bool) int {
	if signalCancelled {
		return 130
	}
	if overallTimedOut {
		return 124
	}
	if runErr == nil {
		return 0
	}
	switch fox.KindOf(runErr) {
	case fox.ErrCancelled:
		return 130
	case fox.ErrConfig:
		return 2
	case fox.ErrGate:
		return 3
	case fox.ErrDelivery:
		return 4
	case fox.ErrAssertion, fox.ErrExtract, fox.ErrTransport, fox.ErrTimeout, fox.ErrInternal:
		return 1
	default:
		return 1
	}
}

// PlatformOpenCommand returns the OS-specific shell command to open an HTML report.
func PlatformOpenCommand() string {
	switch runtime.GOOS {
	case "darwin":
		return "open"
	case "windows":
		return "start"
	default:
		return "xdg-open"
	}
}

func runReport(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "render" {
		fmt.Fprintln(stderr, "usage: fox report render --in <fox-report.json|journal.ndjson> [--format html|junit|safe|json] [--out <path>]")
		return 2
	}
	fs := flag.NewFlagSet("fox report render", flag.ContinueOnError)
	fs.SetOutput(stderr)
	inPath := fs.String("in", "", "input *.fox-report.json or *.journal.ndjson file path")
	outPath := fs.String("out", "", "output file path (defaults to reports/<YYYY-MM-DD>/<base>/<base>.<ext>)")
	formatFlag := fs.String("format", "html", "target report format: html (default), junit, safe, or json")
	redactSpec := fs.String("redact", os.Getenv("FOX_REDACT"), "optional redaction floor when rendering: off, mask, strict, mask,pii, strict,pii")
	junitSuite := fs.String("junit-suite", strings.TrimSpace(os.Getenv("FOX_JUNIT_SUITE")), "optional JUnit <testsuite> name override")
	junitClassName := fs.String("junit-classname", strings.TrimSpace(os.Getenv("FOX_JUNIT_CLASSNAME")), "optional JUnit <testcase> classname override")
	junitHTTPDetail := newJUnitHTTPDetailFlag()
	fs.Var(&junitHTTPDetail, "junit-http-detail", "HTTP request/response detail in JUnit XML: failure (default), all, or none")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if strings.TrimSpace(*inPath) == "" {
		fmt.Fprintln(stderr, "--in is required")
		return 2
	}
	redMode, redPII, err := fox.ParseRedactSpec(*redactSpec)
	if err != nil {
		fmt.Fprintf(stderr, "%v\n", err)
		return 2
	}
	junitDetailMode, _, junitDetailErr := junitHTTPDetail.resolve()
	if junitDetailErr != nil {
		fmt.Fprintf(stderr, "%v\n", junitDetailErr)
		return 2
	}
	var targetFmt fox.ReportFormat
	switch strings.ToLower(strings.TrimSpace(*formatFlag)) {
	case "", "html":
		targetFmt = fox.ReportFormatHTML
	case "junit", "junit-xml", "xml":
		targetFmt = fox.ReportFormatJUnit
	case "safe", "safe-report", "safev1":
		targetFmt = fox.ReportFormatSafe
	case "json", "fox", "fox-report":
		targetFmt = fox.ReportFormatJSON
	default:
		fmt.Fprintf(stderr, "invalid --format %q (expected html, junit, safe, or json)\n", *formatFlag)
		return 2
	}

	rep, err := fox.LoadRunReportFile(*inPath)
	if err != nil {
		fmt.Fprintf(stderr, "load report %q: %v\n", *inPath, err)
		return 1
	}
	red := fox.NewRedactor(redMode, redPII)
	target := strings.TrimSpace(*outPath)
	switch targetFmt {
	case fox.ReportFormatHTML:
		if target == "" {
			target = rep.ArtifactPath(fox.DefaultReportDir, ".html")
		}
		if err := rep.WriteHTMLWithOptions(target, fox.SafeReportOptions{Redactor: red}); err != nil {
			fmt.Fprintf(stderr, "write html report %q: %v\n", target, err)
			return 4
		}
		absTarget, absErr := filepath.Abs(target)
		if absErr != nil {
			absTarget = target
		}
		fmt.Fprintf(stdout, "HTML 报告已生成: %s\n打开方式: %s %s\n", absTarget, PlatformOpenCommand(), target)
	case fox.ReportFormatJUnit:
		if target == "" {
			target = rep.ArtifactPath(fox.DefaultReportDir, ".junit.xml")
		}
		if err := rep.WriteJUnitXMLWithOptions(target, fox.JUnitReportOptions{
			SuiteName:  *junitSuite,
			ClassName:  *junitClassName,
			Redactor:   red,
			HTTPDetail: junitDetailMode,
		}); err != nil {
			fmt.Fprintf(stderr, "write junit report %q: %v\n", target, err)
			return 4
		}
		absTarget, absErr := filepath.Abs(target)
		if absErr != nil {
			absTarget = target
		}
		fmt.Fprintf(stdout, "JUnit 报告已生成: %s\n", absTarget)
	case fox.ReportFormatSafe:
		if target == "" {
			target = rep.ArtifactPath(fox.DefaultReportDir, ".safe-report.json")
		}
		if err := rep.WriteSafeReportV1(target, fox.SafeReportOptions{Redactor: red}); err != nil {
			fmt.Fprintf(stderr, "write safe-report/v1 %q: %v\n", target, err)
			return 4
		}
		absTarget, absErr := filepath.Abs(target)
		if absErr != nil {
			absTarget = target
		}
		fmt.Fprintf(stdout, "Safe-Report 报告已生成: %s\n", absTarget)
	case fox.ReportFormatJSON:
		if target == "" {
			target = rep.ArtifactPath(fox.DefaultReportDir, ".fox-report.json")
		}
		if err := rep.WriteJSONWithRedactor(target, red); err != nil {
			fmt.Fprintf(stderr, "write fox report %q: %v\n", target, err)
			return 4
		}
		absTarget, absErr := filepath.Abs(target)
		if absErr != nil {
			absTarget = target
		}
		fmt.Fprintf(stdout, "JSON 报告已生成: %s\n", absTarget)
	}
	return 0
}

func runCatalog(args []string, stdout, stderr io.Writer) int {
	return catalog.CatalogMain(args, stdout, stderr)
}

func splitCSV(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	var out []string
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func parsePlatformVars(varsFile string, pairs []string) (map[string]any, error) {
	out := make(map[string]any)
	if strings.TrimSpace(varsFile) != "" {
		raw, err := os.ReadFile(varsFile)
		if err != nil {
			return nil, fmt.Errorf("read --vars-file %q: %w", varsFile, err)
		}
		trimmed := bytes.TrimSpace(bytes.TrimPrefix(raw, []byte("\xef\xbb\xbf")))
		if len(trimmed) == 0 || trimmed[0] != '{' {
			return nil, fmt.Errorf("decode --vars-file %q: expected top-level JSON object", varsFile)
		}
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.UseNumber()
		if err := dec.Decode(&out); err != nil {
			return nil, fmt.Errorf("decode --vars-file %q: %w", varsFile, err)
		}
		var trailing any
		if err := dec.Decode(&trailing); err != io.EOF {
			return nil, fmt.Errorf("decode --vars-file %q: unexpected trailing content", varsFile)
		}
		if out == nil {
			out = make(map[string]any)
		}
	}
	for _, pair := range pairs {
		k, v, ok := strings.Cut(pair, "=")
		if !ok || strings.TrimSpace(k) == "" {
			return nil, fmt.Errorf("invalid --var %q (expected key=value)", pair)
		}
		out[strings.TrimSpace(k)] = v
	}
	return out, nil
}
