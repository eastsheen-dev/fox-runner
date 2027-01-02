package fox

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/big"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptrace"
	"net/textproto"
	"net/url"
	"os"
	"path/filepath"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"
)

// Runner executes one or more fox TestCases in-process (supporting go test and
// IDE debugging), enforces Way B FOX_ENV safety guard, logs actual requests and
// assertions, and optionally writes JSON + fox.safe-report/v1 reports.
//
// Concurrency contract: builder methods (`With*`, `AllowWithoutEnv`) mutate Runner
// configuration and are not safe for concurrent mutation. Once configured, calling
// `Run*` methods concurrently across goroutines on a `NewRunner(nil)` instance is
// safe (output writes and last-report state are mutex-protected; callers needing
// isolated per-goroutine reports should either use separate Runner instances or
// inspect `RunPlatformContext` return values). Runners bound to a `*testing.T`
// (`NewRunner(t)`) follow `testing.T` subtest rules and should not be invoked
// concurrently from background goroutines.
type Runner struct {
	t                  *testing.T
	parentRunner       *Runner
	env                string
	confirmEnv         string
	runID              string
	workDir            string
	failurePolicy      FailurePolicy
	platformVars       map[string]any
	platformMode       bool
	allowAbsPaths      bool
	proxyURL           string
	redactor           *Redactor
	limits             ReportLimits
	httpClient         *http.Client
	reportDir          string
	reportFormats      []ReportFormat
	reportFormatsSet   bool
	safeReportOut      string
	junitReportOut     string
	htmlReportOut      string
	safeReportOpts     SafeReportOptions
	junitReportOpts    JUnitReportOptions
	output             io.Writer
	outMu              *sync.Mutex
	allowWithoutEnv    bool
	suppressReportHint bool
	// envRedactErr / envReportFmtErr / envJUnitDetailErr record invalid FOX_*
	// values. Runs fail closed with ErrConfig until an explicit With* call
	// overrides the environment.
	envRedactErr      error
	envReportFmtErr   error
	envJUnitDetailErr error
	junitDetailErr    error
	// concurrency is the explicit case-level worker count (WithConcurrency or
	// FOX_CONCURRENCY). Zero defers to envs.json and then to serial execution.
	concurrency      int
	concurrencyErr   error
	updateSchemas    bool
	updateSchemasErr error
	schemaTracker    *schemaUpdateTracker
	onWorkerDone     func(string)
	resMu            sync.Mutex
	lastReport       *RunReport
	lastHTMLPath     string
	lastJUnitPath    string
	sinks            *sinkManager
}

// NewRunner creates a Runner bound to an optional *testing.T.
func NewRunner(t *testing.T) *Runner {
	redMode, redPII, redErr := ParseRedactSpec(os.Getenv("FOX_REDACT"))
	if redErr != nil {
		// Fail closed: never silently downgrade to RedactOff on a typo.
		redMode, redPII = RedactStrict, true
	}
	r := &Runner{
		t:              t,
		confirmEnv:     strings.TrimSpace(os.Getenv("FOX_CONFIRM_ENV")),
		failurePolicy:  FailurePolicyContinue,
		platformVars:   make(map[string]any),
		proxyURL:       strings.TrimSpace(os.Getenv("FOX_PROXY")),
		redactor:       NewRedactor(redMode, redPII),
		reportDir:      os.Getenv("FOX_REPORT_DIR"),
		junitReportOut: strings.TrimSpace(os.Getenv("FOX_JUNIT_OUT")),
		htmlReportOut:  strings.TrimSpace(os.Getenv("FOX_HTML_OUT")),
		junitReportOpts: JUnitReportOptions{
			SuiteName: strings.TrimSpace(os.Getenv("FOX_JUNIT_SUITE")),
			ClassName: strings.TrimSpace(os.Getenv("FOX_JUNIT_CLASSNAME")),
		},
		output:       os.Stdout,
		outMu:        &sync.Mutex{},
		envRedactErr: redErr,
	}
	if rawConc := strings.TrimSpace(os.Getenv("FOX_CONCURRENCY")); rawConc != "" {
		if n, err := parseConcurrencyValue(rawConc); err == nil {
			r.concurrency = n
		} else {
			r.concurrencyErr = newFoxErrf(ErrConfig, "", "invalid FOX_CONCURRENCY: %v", err)
		}
	}
	if rawUpd := strings.TrimSpace(os.Getenv("FOX_UPDATE_SCHEMAS")); rawUpd != "" {
		if b, err := parseBoolEnvFlag(rawUpd); err == nil {
			r.updateSchemas = b
		} else {
			r.updateSchemasErr = newFoxErrf(ErrConfig, "", "invalid FOX_UPDATE_SCHEMAS: %v", err)
		}
	}
	if rawFmt := strings.TrimSpace(os.Getenv("FOX_REPORT_FORMAT")); rawFmt != "" {
		if fmts, err := ParseReportFormats(rawFmt); err == nil {
			if len(fmts) == 0 {
				r.WithReportFormats(ReportFormatNone)
			} else {
				r.WithReportFormats(fmts...)
			}
		} else {
			r.envReportFmtErr = err
		}
	}
	if rawDetail := strings.TrimSpace(os.Getenv("FOX_JUNIT_HTTP_DETAIL")); rawDetail != "" {
		if mode, err := ParseJUnitHTTPDetailMode(rawDetail); err == nil {
			r.junitReportOpts.HTTPDetail = mode
		} else {
			r.envJUnitDetailErr = err
		}
	}
	return r
}

// WithRedact configures report and log redaction mode ("off", "mask", or "strict")
// plus optional PII phone masking and custom sensitive key names.
func (r *Runner) WithRedact(mode RedactMode, pii bool, extraKeys ...string) *Runner {
	r.envRedactErr = nil
	r.redactor = NewRedactor(mode, pii, extraKeys...)
	return r
}

// WithRedactor attaches a pre-configured Redactor instance.
func (r *Runner) WithRedactor(red *Redactor) *Runner {
	r.envRedactErr = nil
	if red == nil {
		r.redactor = NewRedactor(RedactOff, false)
	} else {
		r.redactor = red
	}
	return r
}

// WithProxy sets a default HTTP/HTTPS proxy URL for this Runner (overriding FOX_PROXY).
func (r *Runner) WithProxy(proxyURL string) *Runner {
	r.proxyURL = strings.TrimSpace(proxyURL)
	return r
}

// WithReportLimits configures response capture and JSON/HTML report body size limits.
func (r *Runner) WithReportLimits(limits ReportLimits) *Runner {
	r.limits = limits
	return r
}

// WithAllowAbsPaths permits case-referenced template/upload/config files outside
// the workspace root even when platformMode (TenantID != "") is active.
func (r *Runner) WithAllowAbsPaths(allow bool) *Runner {
	r.allowAbsPaths = allow
	return r
}

// WithSuppressReportHint disables the inline `[FOX REPORT] HTML: ...` log line
// when an outer CLI caller prints its own unified report summary.
func (r *Runner) WithSuppressReportHint(suppress bool) *Runner {
	r.suppressReportHint = suppress
	return r
}

// WithConfirmEnv explicitly confirms execution against a protected environment
// declared in envs.json `protectedEnvs` (overriding FOX_CONFIRM_ENV).
func (r *Runner) WithConfirmEnv(env string) *Runner {
	r.confirmEnv = strings.TrimSpace(env)
	return r
}

// WithEnv explicitly sets the target environment (e.g. "sit", "uat", "pro"),
// overriding FOX_ENV.
func (r *Runner) WithEnv(env string) *Runner {
	r.env = strings.TrimSpace(env)
	return r
}

// WithRunID sets an explicit run identifier (for platform / CI correlation).
func (r *Runner) WithRunID(runID string) *Runner {
	r.runID = strings.TrimSpace(runID)
	return r
}

// WithWorkDir sets a base directory used to resolve relative config/data file paths.
func (r *Runner) WithWorkDir(dir string) *Runner {
	r.workDir = strings.TrimSpace(dir)
	return r
}

// WithFailurePolicy configures whether batch runs continue or stop on first failure.
func (r *Runner) WithFailurePolicy(policy FailurePolicy) *Runner {
	if policy == FailurePolicyStopOnFail || policy == FailurePolicyContinue {
		r.failurePolicy = policy
	}
	return r
}

// WithConcurrency sets how many cases (scenarios) a suite run executes at the
// same time. Steps inside one case always run sequentially. n must be between
// 1 and 64; 1 keeps the original serial behaviour. An explicit value overrides
// FOX_CONCURRENCY and envs.json. Invalid values fail the run with ErrConfig.
func (r *Runner) WithConcurrency(n int) *Runner {
	if n < 1 || n > maxConcurrency {
		r.concurrency = 0
		r.concurrencyErr = newFoxErrf(ErrConfig, "", "invalid concurrency %d: must be between 1 and %d", n, maxConcurrency)
		return r
	}
	r.concurrency = n
	r.concurrencyErr = nil
	return r
}

// WithUpdateSchemas toggles recording/updating of response schema baseline files
// referenced by schema_drift assertions. An explicit call overrides FOX_UPDATE_SCHEMAS.
// Updating baselines is rejected in platform mode with ErrConfig.
func (r *Runner) WithUpdateSchemas(enable bool) *Runner {
	r.updateSchemas = enable
	r.updateSchemasErr = nil
	return r
}

// WithSafeReportOut sets an exact output file path for writing the fox.safe-report/v1 JSON.
func (r *Runner) WithSafeReportOut(path string) *Runner {
	r.safeReportOut = strings.TrimSpace(path)
	return r
}

// WithJUnitReportOut sets an exact output file path for writing the JUnit XML report
// (useful in Jenkins/CI pipelines expecting a deterministic path such as reports/junit.xml).
func (r *Runner) WithJUnitReportOut(path string) *Runner {
	r.junitReportOut = strings.TrimSpace(path)
	return r
}

// WithHTMLReportOut sets an exact output file path for writing the offline HTML report.
func (r *Runner) WithHTMLReportOut(path string) *Runner {
	r.htmlReportOut = strings.TrimSpace(path)
	return r
}

// WithReportFormats selects which report artifact formats are emitted into ReportDir
// (e.g. ReportFormatJUnit, ReportFormatHTML, ReportFormatJSON, ReportFormatSafe,
// ReportFormatAll, or ReportFormatNone). Explicit *ReportOut paths remain active
// regardless of ReportDir format selection.
func (r *Runner) WithReportFormats(formats ...ReportFormat) *Runner {
	r.envReportFmtErr = nil
	if len(formats) == 0 {
		r.reportFormatsSet = false
		r.reportFormats = nil
		return r
	}
	r.reportFormatsSet = true
	var out []ReportFormat
	seen := make(map[ReportFormat]bool, 4)
	add := func(f ReportFormat) {
		if !seen[f] {
			seen[f] = true
			out = append(out, f)
		}
	}
	for _, f := range formats {
		switch ReportFormat(strings.ToLower(strings.TrimSpace(string(f)))) {
		case ReportFormatNone, "off":
			r.reportFormats = nil
			return r
		case ReportFormatAll:
			for _, df := range DefaultReportFormats() {
				add(df)
			}
		case ReportFormatJSON, "fox", "fox-report":
			add(ReportFormatJSON)
		case ReportFormatSafe, "safe-report", "safev1":
			add(ReportFormatSafe)
		case ReportFormatHTML:
			add(ReportFormatHTML)
		case ReportFormatJUnit, "junit-xml", "xml":
			add(ReportFormatJUnit)
		}
	}
	r.reportFormats = out
	return r
}

// WithJUnitReportOptions sets optional suite/classname overrides and HTTP
// payload detail level for JUnit XML output. When opts.HTTPDetail is empty, any
// previously configured HTTPDetail (e.g. from FOX_JUNIT_HTTP_DETAIL or
// WithJUnitHTTPDetail) is preserved.
func (r *Runner) WithJUnitReportOptions(opts JUnitReportOptions) *Runner {
	prevDetail := r.junitReportOpts.HTTPDetail
	r.junitReportOpts = opts
	if strings.TrimSpace(string(opts.HTTPDetail)) == "" {
		r.junitReportOpts.HTTPDetail = prevDetail
		return r
	}
	r.envJUnitDetailErr = nil
	if parsed, err := ParseJUnitHTTPDetailMode(string(opts.HTTPDetail)); err == nil {
		r.junitReportOpts.HTTPDetail = parsed
		r.junitDetailErr = nil
	} else {
		r.junitDetailErr = err
	}
	return r
}

// WithJUnitHTTPDetail configures how much HTTP request/response payload detail
// is embedded into JUnit XML ("failure" by default, "all" for every step, or
// "none" to omit body/header previews), overriding FOX_JUNIT_HTTP_DETAIL.
func (r *Runner) WithJUnitHTTPDetail(mode JUnitHTTPDetailMode) *Runner {
	r.envJUnitDetailErr = nil
	if strings.TrimSpace(string(mode)) == "" {
		r.junitDetailErr = nil
		r.junitReportOpts.HTTPDetail = ""
		return r
	}
	parsed, err := ParseJUnitHTTPDetailMode(string(mode))
	if err != nil {
		r.junitDetailErr = err
		return r
	}
	r.junitDetailErr = nil
	r.junitReportOpts.HTTPDetail = parsed
	return r
}

// WithPlatformVars supplies variables injected by a test platform or CI runner.
// Precedence: Step > Session (Extract/Export/ParameterRow) > Platform > Config > JSON > ENV.
func (r *Runner) WithPlatformVars(vars map[string]any) *Runner {
	if r.platformVars == nil {
		r.platformVars = make(map[string]any, len(vars))
	}
	for k, v := range vars {
		r.platformVars[k] = deepCloneValue(v)
	}
	return r
}

// WithHTTPClient injects a custom *http.Client (useful for unit tests or custom transports).
func (r *Runner) WithHTTPClient(client *http.Client) *Runner {
	r.httpClient = client
	return r
}

// WithReportDir enables writing both fox JSON and fox.safe-report/v1 reports
// into dir after Run completes.
func (r *Runner) WithReportDir(dir string) *Runner {
	r.reportDir = dir
	return r
}

// WithSafeReportOptions sets metadata used when exporting fox.safe-report/v1.
func (r *Runner) WithSafeReportOptions(opts SafeReportOptions) *Runner {
	r.safeReportOpts = opts
	return r
}

// WithOutput sets the writer for real-time execution logs.
func (r *Runner) WithOutput(w io.Writer) *Runner {
	r.output = w
	return r
}

// AllowWithoutEnv bypasses the FOX_ENV guard (intended for local httptest unit tests).
func (r *Runner) AllowWithoutEnv() *Runner {
	r.allowWithoutEnv = true
	return r
}

// LastReport returns the RunReport from the most recent Run call.
func (r *Runner) LastReport() *RunReport {
	r.resMu.Lock()
	defer r.resMu.Unlock()
	return r.lastReport
}

// LastHTMLReportPath returns the HTML report path written during the most recent
// Run call, or "" when no HTML report was generated or writing failed.
func (r *Runner) LastHTMLReportPath() string {
	r.resMu.Lock()
	defer r.resMu.Unlock()
	return r.lastHTMLPath
}

// LastJUnitReportPath returns the JUnit XML report path written during the most
// recent Run call, or "" when no JUnit XML report was generated or writing failed.
func (r *Runner) LastJUnitReportPath() string {
	r.resMu.Lock()
	defer r.resMu.Unlock()
	return r.lastJUnitPath
}

func (r *Runner) resetLastResults() {
	r.resMu.Lock()
	r.lastReport = nil
	r.lastHTMLPath = ""
	r.lastJUnitPath = ""
	r.resMu.Unlock()
}

func (r *Runner) setLastReport(rep *RunReport) {
	r.resMu.Lock()
	r.lastReport = rep
	r.resMu.Unlock()
}

func (r *Runner) setLastHTMLPath(path string) {
	r.resMu.Lock()
	r.lastHTMLPath = path
	r.resMu.Unlock()
}

func (r *Runner) setLastJUnitPath(path string) {
	r.resMu.Lock()
	r.lastJUnitPath = path
	r.resMu.Unlock()
}

func (r *Runner) setLastResults(rep *RunReport, htmlPath, junitPath string) {
	r.resMu.Lock()
	r.lastReport = rep
	r.lastHTMLPath = htmlPath
	r.lastJUnitPath = junitPath
	r.resMu.Unlock()
}

func (r *Runner) cloneForExecution() *Runner {
	r.resMu.Lock()
	if r.outMu == nil {
		r.outMu = &sync.Mutex{}
	}
	sharedOutMu := r.outMu
	r.resMu.Unlock()

	rootParent := r
	if r.parentRunner != nil {
		rootParent = r.parentRunner
	}
	cpVars := make(map[string]any, len(r.platformVars))
	for k, v := range r.platformVars {
		cpVars[k] = deepCloneValue(v)
	}
	var cpRed *Redactor
	if r.redactor != nil {
		cpRed = r.redactor.CloneWith("", nil)
		if len(cpVars) > 0 {
			cpRed.ObserveMap(cpVars)
		}
	}
	return &Runner{
		t:                  r.t,
		parentRunner:       rootParent,
		env:                r.env,
		confirmEnv:         r.confirmEnv,
		runID:              r.runID,
		workDir:            r.workDir,
		failurePolicy:      r.failurePolicy,
		platformVars:       cpVars,
		platformMode:       r.platformMode,
		allowAbsPaths:      r.allowAbsPaths,
		proxyURL:           r.proxyURL,
		redactor:           cpRed,
		limits:             r.limits,
		httpClient:         r.httpClient,
		reportDir:          r.reportDir,
		reportFormats:      append([]ReportFormat(nil), r.reportFormats...),
		reportFormatsSet:   r.reportFormatsSet,
		safeReportOut:      r.safeReportOut,
		junitReportOut:     r.junitReportOut,
		htmlReportOut:      r.htmlReportOut,
		safeReportOpts:     r.safeReportOpts,
		junitReportOpts:    r.junitReportOpts,
		output:             r.output,
		outMu:              sharedOutMu,
		allowWithoutEnv:    r.allowWithoutEnv,
		suppressReportHint: r.suppressReportHint,
		sinks:              newSinkManager(),
		schemaTracker:      newSchemaUpdateTracker(),
		envRedactErr:       r.envRedactErr,
		envReportFmtErr:    r.envReportFmtErr,
		concurrency:        r.concurrency,
		concurrencyErr:     r.concurrencyErr,
		updateSchemas:      r.updateSchemas,
		updateSchemasErr:   r.updateSchemasErr,
		onWorkerDone:       r.onWorkerDone,
		envJUnitDetailErr:  r.envJUnitDetailErr,
		junitDetailErr:     r.junitDetailErr,
	}
}

func (r *Runner) defaultContext() context.Context {
	if r.t != nil {
		return r.t.Context()
	}
	return context.Background()
}

func (r *Runner) workspaceBoundaryRoot() string {
	if !r.platformMode || r.allowAbsPaths {
		return ""
	}
	if r.workDir != "" {
		return r.workDir
	}
	if cwd, err := os.Getwd(); err == nil {
		return cwd
	}
	return "."
}

// RunFile loads a declarative YAML/JSON test case from path and runs it,
// defaulting WorkDir to filepath.Dir(path) when WithWorkDir was not set.
func (r *Runner) RunFile(path string) error {
	return r.RunFileContext(r.defaultContext(), path)
}

// RunFileContext loads a declarative YAML/JSON test case from path and runs it with ctx.
func (r *Runner) RunFileContext(ctx context.Context, path string) error {
	r.resetLastResults()
	if err := r.envConfigError(); err != nil {
		return err
	}
	tc, resolvedPath, err := loadTestCaseFileWithPath(path, r.workspaceBoundaryRoot())
	if err != nil {
		return err
	}
	runCopy := r.cloneForExecution()
	if runCopy.workDir == "" {
		runCopy.workDir = filepath.Dir(resolvedPath)
	}
	err = runCopy.RunContext(ctx, tc)
	r.setLastResults(runCopy.LastReport(), runCopy.LastHTMLReportPath(), runCopy.LastJUnitReportPath())
	return err
}

// Run executes all provided TestCases in order.
func (r *Runner) Run(cases ...ITestCase) error {
	return r.RunContext(r.defaultContext(), cases...)
}

// RunContext executes all provided TestCases in order under ctx.
func (r *Runner) RunContext(ctx context.Context, cases ...ITestCase) error {
	if ctx == nil {
		ctx = r.defaultContext()
	}
	r.resetLastResults()
	exec := r.cloneForExecution()
	env, skipDone, err := exec.checkEnvGuards()
	if skipDone || err != nil {
		return err
	}

	pool := newTransportPool()
	defer pool.closeIdle()
	defer func() { _ = exec.sinks.closeAll() }()
	if exec.updateSchemas {
		exec.schemaTracker.ensureSession()
	}
	defer exec.schemaTracker.closeSession()

	started := time.Now()
	complete := true
	report := &RunReport{
		RunID:      exec.allocateRunID(started),
		Env:        env,
		RedactMode: activeRedactModeLabel(exec.redactor),
		RedactPII:  exec.redactor != nil && exec.redactor.PII(),
		StartedAt:  started,
		Success:    true,
		Complete:   &complete,
	}
	journal, journalOpenErr := openReportJournal(exec.journalReportDir(), report)

	var firstErr error
	hasAbortErr := false
	for _, tc := range cases {
		if tc == nil {
			continue
		}
		if ctxErr := classifyContextErr(ctx); ctxErr != nil {
			markReportIncomplete(report, ctxErr)
			recordSuiteError(&firstErr, &hasAbortErr, ctxErr, true)
			break
		}
		cfg := tc.GetConfig()
		if ok, allowed := envAllowed(env, nil, cfg.Envs); !ok {
			nowMs := time.Now().UnixMilli()
			cRep := CaseReport{
				ID:          cfg.ID,
				Name:        cfg.Name,
				Tags:        append([]string(nil), cfg.Tags...),
				State:       "skipped",
				SkipReason:  fmt.Sprintf("env %q not in case envs %v", env, allowed),
				RedactMode:  string(exec.redactor.Mode()),
				RedactPII:   exec.redactor != nil && exec.redactor.PII(),
				StartedAtMs: nowMs,
				EndedAtMs:   nowMs,
			}
			exec.redactor.RedactCaseReport(&cRep)
			report.Cases = append(report.Cases, cRep)
			journal.writeCase(cRep)
			continue
		}
		baseDir := exec.workDir
		cErr, stop := exec.executeConfiguredCase(ctx, pool, report, journal, tc, cfg.ID, cfg.Name, cfg.Tags, baseDir, env, false)
		if cErr != nil {
			recordSuiteError(&firstErr, &hasAbortErr, cErr, isContextAbort(ctx, cErr))
			if stop {
				break
			}
		}
	}
	report.EndedAt = time.Now()
	report.DurationMs = report.EndedAt.Sub(report.StartedAt).Milliseconds()
	journal.closeWithFooter(report)
	exec.setLastReport(report)

	if sErr := exec.sinks.closeAll(); sErr != nil {
		firstErr = combineRunAndWriteErr(firstErr, sErr)
	}
	if jErr := firstNonNilErr(journalOpenErr, journal.Err()); jErr != nil {
		firstErr = combineRunAndWriteErr(firstErr, fmt.Errorf("report journal: %w", jErr))
	}
	if wErr := exec.writeReports(report, env); wErr != nil {
		firstErr = combineRunAndWriteErr(firstErr, wErr)
	}
	r.setLastResults(exec.LastReport(), exec.LastHTMLReportPath(), exec.LastJUnitReportPath())
	return scrubError(exec.redactor, firstErr)
}

func (r *Runner) executeConfiguredCase(
	ctx context.Context,
	pool *transportPool,
	report *RunReport,
	journal *reportJournal,
	tc ITestCase,
	entryID string,
	entryName string,
	entryTags []string,
	baseDir string,
	env string,
	wrapWithEntryID bool,
) (firstErr error, stopSuite bool) {
	cfg := tc.GetConfig()
	wrapCaseErr := func(err error) error {
		if err == nil || !wrapWithEntryID || entryID == "" {
			return err
		}
		return wrapFoxErr(KindOf(err), "", fmt.Errorf("case %q: %w", entryID, err))
	}

	if !cfg.hasEffectiveParameters() {
		scope := newVarScope(env, r.platformVars)
		scope.warnf = r.logf
		scope.runID = report.RunID
		scope.baseDir = baseDir
		scope.allowedRoot = r.workspaceBoundaryRoot()
		caseReport, usedRed, err := r.runCase(ctx, pool, r.redactor, r.limits, tc, env, scope, "", nil, nil)
		if report.RedactMode == "" && !usedRed.IsOff() {
			report.RedactMode = string(usedRed.Mode())
		}
		if entryID != "" {
			if caseReport.ID == "" {
				caseReport.ID = entryID
			}
			if caseReport.Name == "" {
				caseReport.Name = nonEmptyOr(entryName, entryID)
			}
		}
		if len(caseReport.Tags) == 0 && len(entryTags) > 0 {
			caseReport.Tags = append([]string(nil), entryTags...)
		}
		aborted := err != nil && isContextAbort(ctx, err)
		if aborted {
			caseReport.AbortedRun = true
		}
		report.Cases = append(report.Cases, caseReport)
		journal.writeCase(caseReport)
		if err != nil {
			report.Success = false
			if aborted {
				markReportIncomplete(report, err)
			}
			return wrapCaseErr(err), aborted || r.failurePolicy == FailurePolicyStopOnFail || ctx.Err() != nil
		}
		return nil, false
	}

	rawParams := cfg.Parameters
	if rawStr, ok := rawParams.(string); ok && env != "" && strings.Contains(rawStr, "{env}") {
		rawParams = strings.ReplaceAll(rawStr, "{env}", env)
	}
	paramScope := newVarScope(env, r.platformVars)
	paramScope.baseDir = baseDir
	paramScope.runID = report.RunID
	paramScope.allowedRoot = r.workspaceBoundaryRoot()
	var rows []ParameterRow
	var pErr error
	// runCase owns config errors and the safe row-N fallback for unreadable
	// config files. Load available inputs here for dynamic filters and limits.
	for _, cf := range cfg.ConfigFiles {
		if err := paramScope.loadJSONFile(cf); err != nil {
			break
		}
	}
	for _, file := range cfg.DataFiles {
		if lErr := paramScope.loadJSONFile(file); lErr != nil {
			pErr = wrapFoxErr(ErrConfig, "", lErr)
			break
		}
	}
	if pErr == nil {
		for k, defVal := range cfg.OptionalInputs {
			paramScope.config[k] = deepCloneValue(defVal)
		}
		if cErr := paramScope.setConfigVars(cfg.Variables); cErr != nil {
			pErr = wrapFoxErr(ErrConfig, "", cErr)
		} else {
			rows, _, pErr = resolveParametersSpecWithScope(rawParams, paramScope, "", baseDir, r.workspaceBoundaryRoot())
		}
	}
	if pErr != nil {
		nowMs := time.Now().UnixMilli()
		effRed, _ := r.effectiveCaseRedactor(cfg, baseDir, env)
		cRep := CaseReport{
			ID:              nonEmptyOr(entryID, cfg.ID),
			Name:            nonEmptyOr(cfg.Name, nonEmptyOr(entryName, entryID)),
			Tags:            append([]string(nil), nonEmptySliceOr(cfg.Tags, entryTags)...),
			State:           stateForError(pErr),
			DeclaredExports: append([]string(nil), cfg.Export...),
			SensitiveVars:   append([]string(nil), cfg.SensitiveNames...),
			RedactMode:      string(effRed.Mode()),
			RedactPII:       effRed.PII(),
			Error:           pErr.Error(),
			ErrorKind:       KindOf(pErr),
			StartedAtMs:     nowMs,
			EndedAtMs:       nowMs,
		}
		effRed.RedactCaseReport(&cRep)
		report.Cases = append(report.Cases, cRep)
		journal.writeCase(cRep)
		report.Success = false
		return wrapCaseErr(scrubError(effRed, pErr)), r.failurePolicy == FailurePolicyStopOnFail
	}

	for rowIdx, row := range rows {
		if ctxErr := classifyContextErr(ctx); ctxErr != nil {
			markReportIncomplete(report, ctxErr)
			if firstErr == nil || isContextAbort(ctx, ctxErr) {
				firstErr = ctxErr
			}
			return firstErr, true
		}
		rowCopy := row
		rowFallback := fmt.Sprintf("row-%d", rowIdx+1)
		publicRowName, cfgLoaded := r.resolvePublicRowName(cfg, baseDir, env, rowIdx, rowCopy)
		stopped := false
		execRow := func() {
			rowScope := newVarScope(env, r.platformVars)
			rowScope.warnf = r.logf
			rowScope.runID = report.RunID
			rowScope.baseDir = baseDir
			rowScope.allowedRoot = r.workspaceBoundaryRoot()
			rowScope.pendingRowVars = rowCopy.Vars
			rowScope.pendingRowVarsLiteral = rowCopy.Literal
			rowScope.activeRows = []ParameterRow{{Name: rowFallback, Vars: rowCopy.Vars, Literal: rowCopy.Literal}}
			caseReport, usedRed, err := r.runCase(ctx, pool, r.redactor, r.limits, tc, env, rowScope, "", nil, nil)
			if report.RedactMode == "" && !usedRed.IsOff() {
				report.RedactMode = string(usedRed.Mode())
			}
			if entryID != "" {
				if caseReport.ID == "" {
					caseReport.ID = entryID
				}
				if caseReport.Name == "" {
					caseReport.Name = nonEmptyOr(entryName, entryID)
				}
			}
			if len(caseReport.Tags) == 0 && len(entryTags) > 0 {
				caseReport.Tags = append([]string(nil), entryTags...)
			}
			safeRowName := publicRowName
			if cfgLoaded && !usedRed.IsOff() {
				safeRowName = nonEmptyOr(usedRed.RedactParamRowNameWithFallback(safeRowName, rowCopy.Vars, rowFallback), rowFallback)
			}
			if safeRowName != "" {
				caseReport.RowName = safeRowName
				caseReport.Name = fmt.Sprintf("%s[%s]", caseReport.Name, safeRowName)
			}
			aborted := err != nil && isContextAbort(ctx, err)
			if aborted {
				caseReport.AbortedRun = true
			}
			report.Cases = append(report.Cases, caseReport)
			journal.writeCase(caseReport)
			if err != nil {
				report.Success = false
				if aborted {
					markReportIncomplete(report, err)
				}
				if firstErr == nil || aborted {
					firstErr = wrapCaseErr(wrapFoxErr(KindOf(err), "", fmt.Errorf("row %q: %w", safeRowName, err)))
				}
				if aborted || r.failurePolicy == FailurePolicyStopOnFail || ctx.Err() != nil {
					stopped = true
				}
			}
		}
		if r.t != nil && !wrapWithEntryID {
			r.t.Run(publicRowName, func(subT *testing.T) {
				r.withSubTest(subT, execRow)
			})
		} else {
			execRow()
		}
		if stopped {
			return firstErr, true
		}
	}
	return firstErr, firstErr != nil && r.failurePolicy == FailurePolicyStopOnFail
}

// RunSuite executes a batch of registered CaseEntries, resolving each entry's
// WorkDir for relative config/data files and aggregating all results into a
// single unified RunReport (JSON + fox.safe-report/v1 + HTML + JUnit XML).
func (r *Runner) RunSuite(entries []CaseEntry) error {
	return r.RunSuiteContext(r.defaultContext(), entries)
}

// RunSuiteContext executes a batch of registered CaseEntries under ctx.
func (r *Runner) RunSuiteContext(ctx context.Context, entries []CaseEntry) error {
	if ctx == nil {
		ctx = r.defaultContext()
	}
	r.resetLastResults()
	if len(entries) == 0 {
		return newFoxErrf(ErrGate, "", "no test cases selected to run")
	}
	exec := r.cloneForExecution()
	env, skipDone, err := exec.checkEnvGuards()
	if skipDone || err != nil {
		return err
	}
	if skipEntries, gErr := exec.checkProtectedEnvForEntries(env, entries); skipEntries || gErr != nil {
		return gErr
	}
	concurrency, concErr := exec.effectiveConcurrencyForEntries(env, entries)
	if concErr != nil {
		return concErr
	}

	pool := newTransportPool()
	defer pool.closeIdle()
	defer func() { _ = exec.sinks.closeAll() }()
	if exec.updateSchemas {
		exec.schemaTracker.ensureSession()
	}
	defer exec.schemaTracker.closeSession()

	started := time.Now()
	complete := true
	report := &RunReport{
		RunID:      exec.allocateRunID(started),
		Env:        env,
		RedactMode: activeRedactModeLabel(exec.redactor),
		RedactPII:  exec.redactor != nil && exec.redactor.PII(),
		StartedAt:  started,
		Success:    true,
		Complete:   &complete,
	}
	if concurrency > 1 {
		report.Concurrency = concurrency
	}
	journal, journalOpenErr := openReportJournal(exec.journalReportDir(), report)

	var firstErr error
	if concurrency > 1 {
		firstErr = exec.runSuiteConcurrent(ctx, concurrency, pool, report, journal, entries, env)
	} else {
		firstErr = exec.runSuiteSerial(ctx, pool, report, journal, entries, env)
	}
	report.EndedAt = time.Now()
	report.DurationMs = report.EndedAt.Sub(report.StartedAt).Milliseconds()
	journal.closeWithFooter(report)
	exec.setLastReport(report)

	if sErr := exec.sinks.closeAll(); sErr != nil {
		firstErr = combineRunAndWriteErr(firstErr, sErr)
	}
	if jErr := firstNonNilErr(journalOpenErr, journal.Err()); jErr != nil {
		firstErr = combineRunAndWriteErr(firstErr, fmt.Errorf("report journal: %w", jErr))
	}
	if wErr := exec.writeReports(report, env); wErr != nil {
		firstErr = combineRunAndWriteErr(firstErr, wErr)
	}
	r.setLastResults(exec.LastReport(), exec.LastHTMLReportPath(), exec.LastJUnitReportPath())
	return scrubError(exec.redactor, firstErr)
}

var (
	runIDMu     sync.Mutex
	lastRunIDMs int64
)

func (r *Runner) allocateRunID(started time.Time) string {
	if r.runID != "" {
		return r.runID
	}
	ms := started.UnixMilli()
	runIDMu.Lock()
	if ms <= lastRunIDMs {
		ms = lastRunIDMs + 1
	}
	lastRunIDMs = ms
	runIDMu.Unlock()
	return time.UnixMilli(ms).In(started.Location()).Format("2006-01-02_15-04-05.000")
}

// RunWithParameters executes tc once for each ParameterRow, injecting row.Vars
// into that row's session scope and aggregating all rows into one RunReport.
func (r *Runner) RunWithParameters(tc ITestCase, rows []ParameterRow) error {
	return r.RunWithParametersContext(r.defaultContext(), tc, rows)
}

// RunWithParametersContext executes tc once for each ParameterRow under ctx.
func (r *Runner) RunWithParametersContext(ctx context.Context, tc ITestCase, rows []ParameterRow) error {
	if ctx == nil {
		ctx = r.defaultContext()
	}
	r.resetLastResults()
	if tc == nil {
		return newFoxErrf(ErrConfig, "", "nil testcase")
	}
	exec := r.cloneForExecution()
	env, skipDone, err := exec.checkEnvGuards()
	if skipDone || err != nil {
		return err
	}

	pool := newTransportPool()
	defer pool.closeIdle()
	defer func() { _ = exec.sinks.closeAll() }()
	if exec.updateSchemas {
		exec.schemaTracker.ensureSession()
	}
	defer exec.schemaTracker.closeSession()

	started := time.Now()
	complete := true
	report := &RunReport{
		RunID:      exec.allocateRunID(started),
		Env:        env,
		RedactMode: activeRedactModeLabel(exec.redactor),
		RedactPII:  exec.redactor != nil && exec.redactor.PII(),
		StartedAt:  started,
		Success:    true,
		Complete:   &complete,
	}
	cfg := tc.GetConfig()
	var rowParamErr error
	if len(rows) == 0 {
		rowParamErr = newFoxErrf(ErrConfig, "", "RunWithParameters requires at least one parameter row")
	} else {
		rowParamErr = validateUniqueParameterRows(rows)
	}
	if rowParamErr != nil {
		nowMs := time.Now().UnixMilli()
		report.Success = false
		effRed, _ := exec.effectiveCaseRedactor(cfg, exec.workDir, env)
		cRep := CaseReport{
			ID:              cfg.ID,
			Name:            cfg.Name,
			Tags:            append([]string(nil), cfg.Tags...),
			State:           "failed",
			DeclaredExports: append([]string(nil), cfg.Export...),
			SensitiveVars:   append([]string(nil), cfg.SensitiveNames...),
			RedactMode:      string(effRed.Mode()),
			RedactPII:       effRed.PII(),
			Error:           rowParamErr.Error(),
			ErrorKind:       KindOf(rowParamErr),
			StartedAtMs:     nowMs,
			EndedAtMs:       nowMs,
		}
		effRed.RedactCaseReport(&cRep)
		report.Cases = append(report.Cases, cRep)
		report.EndedAt = time.Now()
		report.DurationMs = report.EndedAt.Sub(report.StartedAt).Milliseconds()
		r.setLastReport(report)
		return scrubError(effRed, rowParamErr)
	}
	journal, journalOpenErr := openReportJournal(exec.journalReportDir(), report)
	if ok, allowed := envAllowed(env, nil, cfg.Envs); !ok {
		nowMs := time.Now().UnixMilli()
		cRep := CaseReport{
			ID:          cfg.ID,
			Name:        cfg.Name,
			Tags:        append([]string(nil), cfg.Tags...),
			State:       "skipped",
			SkipReason:  fmt.Sprintf("env %q not in case envs %v", env, allowed),
			RedactMode:  string(exec.redactor.Mode()),
			RedactPII:   exec.redactor != nil && exec.redactor.PII(),
			StartedAtMs: nowMs,
			EndedAtMs:   nowMs,
		}
		exec.redactor.RedactCaseReport(&cRep)
		report.Cases = append(report.Cases, cRep)
		journal.writeCase(cRep)
		report.EndedAt = time.Now()
		report.DurationMs = report.EndedAt.Sub(report.StartedAt).Milliseconds()
		journal.closeWithFooter(report)
		exec.setLastReport(report)
		if jErr := firstNonNilErr(journalOpenErr, journal.Err()); jErr != nil {
			r.setLastResults(exec.LastReport(), exec.LastHTMLReportPath(), exec.LastJUnitReportPath())
			return wrapFoxErr(ErrDelivery, "", fmt.Errorf("report journal: %w", jErr))
		}
		if err := exec.writeReports(report, env); err != nil {
			r.setLastResults(exec.LastReport(), exec.LastHTMLReportPath(), exec.LastJUnitReportPath())
			return wrapFoxErr(ErrDelivery, "", err)
		}
		r.setLastResults(exec.LastReport(), exec.LastHTMLReportPath(), exec.LastJUnitReportPath())
		return nil
	}

	var firstErr error
	for rowIdx, row := range rows {
		if ctxErr := classifyContextErr(ctx); ctxErr != nil {
			markReportIncomplete(report, ctxErr)
			if firstErr == nil || isContextAbort(ctx, ctxErr) {
				firstErr = ctxErr
			}
			break
		}
		rowCopy := row
		rowFallback := fmt.Sprintf("row-%d", rowIdx+1)
		publicRowName, cfgLoaded := exec.resolvePublicRowName(cfg, exec.workDir, env, rowIdx, rowCopy)
		stopped := false
		execRow := func() {
			rowScope := newVarScope(env, exec.platformVars)
			rowScope.warnf = exec.logf
			rowScope.runID = report.RunID
			rowScope.baseDir = exec.workDir
			rowScope.allowedRoot = exec.workspaceBoundaryRoot()
			rowScope.pendingRowVars = rowCopy.Vars
			rowScope.pendingRowVarsLiteral = rowCopy.Literal
			rowScope.activeRows = []ParameterRow{{Name: rowFallback, Vars: rowCopy.Vars, Literal: rowCopy.Literal}}
			caseReport, usedRed, err := exec.runCase(ctx, pool, exec.redactor, exec.limits, tc, env, rowScope, "", nil, nil)
			if report.RedactMode == "" && !usedRed.IsOff() {
				report.RedactMode = string(usedRed.Mode())
			}
			safeRowName := publicRowName
			if cfgLoaded && !usedRed.IsOff() {
				safeRowName = nonEmptyOr(usedRed.RedactParamRowNameWithFallback(safeRowName, rowCopy.Vars, rowFallback), rowFallback)
			}
			if safeRowName != "" {
				caseReport.RowName = safeRowName
				caseReport.Name = fmt.Sprintf("%s[%s]", caseReport.Name, safeRowName)
			}
			aborted := err != nil && isContextAbort(ctx, err)
			if aborted {
				caseReport.AbortedRun = true
			}
			report.Cases = append(report.Cases, caseReport)
			journal.writeCase(caseReport)
			if err != nil {
				report.Success = false
				if aborted {
					markReportIncomplete(report, err)
				}
				if firstErr == nil || aborted {
					firstErr = wrapFoxErr(KindOf(err), "", fmt.Errorf("row %q: %w", safeRowName, err))
				}
				if aborted || exec.failurePolicy == FailurePolicyStopOnFail || ctx.Err() != nil {
					stopped = true
				}
			}
		}
		if exec.t != nil {
			exec.t.Run(publicRowName, func(subT *testing.T) {
				exec.withSubTest(subT, execRow)
			})
		} else {
			execRow()
		}
		if stopped {
			break
		}
	}

	report.EndedAt = time.Now()
	report.DurationMs = report.EndedAt.Sub(report.StartedAt).Milliseconds()
	journal.closeWithFooter(report)
	exec.setLastReport(report)

	if sErr := exec.sinks.closeAll(); sErr != nil {
		firstErr = combineRunAndWriteErr(firstErr, sErr)
	}
	if jErr := firstNonNilErr(journalOpenErr, journal.Err()); jErr != nil {
		firstErr = combineRunAndWriteErr(firstErr, fmt.Errorf("report journal: %w", jErr))
	}
	if wErr := exec.writeReports(report, env); wErr != nil {
		firstErr = combineRunAndWriteErr(firstErr, wErr)
	}
	r.setLastResults(exec.LastReport(), exec.LastHTMLReportPath(), exec.LastJUnitReportPath())
	return scrubError(exec.redactor, firstErr)
}

func (r *Runner) withSubTest(subT *testing.T, fn func()) {
	origT := r.t
	r.t = subT
	var origParentT *testing.T
	if r.parentRunner != nil {
		origParentT = r.parentRunner.t
		r.parentRunner.t = subT
	}
	defer func() {
		r.t = origT
		if r.parentRunner != nil {
			r.parentRunner.t = origParentT
		}
	}()
	fn()
}

func activeRedactModeLabel(red *Redactor) string {
	if red == nil || red.IsOff() {
		return ""
	}
	return string(red.Mode())
}

func classifyContextErr(ctx context.Context) error {
	if ctx == nil || ctx.Err() == nil {
		return nil
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return newFoxErrf(ErrTimeout, "", "execution deadline exceeded: %w", ctx.Err())
	}
	return newFoxErrf(ErrCancelled, "", "execution cancelled: %w", ctx.Err())
}

func isContextAbort(ctx context.Context, err error) bool {
	return KindOf(err) == ErrCancelled || (KindOf(err) == ErrTimeout && ctx != nil && ctx.Err() != nil)
}

func preserveOrConfigErr(stepName string, err error) error {
	if err == nil {
		return nil
	}
	var fe *FoxError
	if errors.As(err, &fe) {
		return wrapFoxErr(fe.Kind, stepName, err)
	}
	return wrapFoxErr(ErrConfig, stepName, err)
}

func resolveSuiteEntryWorkDir(runnerWorkDir, entryWorkDir string) string {
	if entryWorkDir == "" {
		return runnerWorkDir
	}
	if filepath.IsAbs(entryWorkDir) {
		return entryWorkDir
	}
	if runnerWorkDir != "" {
		joined := filepath.Join(runnerWorkDir, entryWorkDir)
		if dirExists(joined) {
			return joined
		}
		if modRoot := findModuleRoot(runnerWorkDir); modRoot != "" {
			candidate := filepath.Join(modRoot, entryWorkDir)
			if dirExists(candidate) {
				return candidate
			}
		}
		return joined
	}
	if dirExists(entryWorkDir) {
		return entryWorkDir
	}
	if cwd, err := os.Getwd(); err == nil {
		if modRoot := findModuleRoot(cwd); modRoot != "" {
			candidate := filepath.Join(modRoot, entryWorkDir)
			if dirExists(candidate) {
				return candidate
			}
		}
	}
	return entryWorkDir
}

func markReportIncomplete(rep *RunReport, err error) {
	if rep == nil {
		return
	}
	comp := false
	rep.Complete = &comp
	rep.Success = false
	if rep.CancelledAtMs <= 0 {
		rep.CancelledAtMs = time.Now().UnixMilli()
	}
	if KindOf(err) == ErrTimeout {
		rep.IncompleteReason = "timeout"
	} else {
		rep.IncompleteReason = "cancelled"
	}
}

func nonEmptySliceOr(primary, fallback []string) []string {
	if len(primary) > 0 {
		return primary
	}
	return fallback
}

func (r *Runner) isDirFormatEnabled(fmtKind ReportFormat) bool {
	if !r.reportFormatsSet {
		return true
	}
	for _, f := range r.reportFormats {
		if f == fmtKind || f == ReportFormatAll {
			return true
		}
	}
	return false
}

func (r *Runner) journalReportDir() string {
	if r.reportDir == "" {
		return ""
	}
	if r.reportFormatsSet && len(r.reportFormats) == 0 {
		return ""
	}
	return r.reportDir
}

func (r *Runner) writeReports(report *RunReport, env string) error {
	safeOpts := r.safeReportOpts
	if safeOpts.EnvironmentID == "" {
		safeOpts.EnvironmentID = env
	}
	if safeOpts.WorkDir == "" {
		safeOpts.WorkDir = r.workDir
	}
	if safeOpts.Redactor == nil {
		safeOpts.Redactor = r.redactor
	}
	if safeOpts.FailurePolicy == "" {
		safeOpts.FailurePolicy = r.failurePolicy
	}
	if safeOpts.HTMLBodyMaxBytes <= 0 {
		safeOpts.HTMLBodyMaxBytes = r.limits.effectiveHTMLBodyBytes()
	}
	junitOpts := r.junitReportOpts
	if junitOpts.Redactor == nil {
		junitOpts.Redactor = safeOpts.Redactor
	}

	if r.safeReportOut != "" {
		if err := report.WriteSafeReportV1(r.safeReportOut, safeOpts); err != nil {
			return fmt.Errorf("write safe-report/v1: %w", err)
		}
	}
	if r.htmlReportOut != "" {
		if err := report.WriteHTMLWithOptions(r.htmlReportOut, safeOpts); err != nil {
			return fmt.Errorf("write html report: %w", err)
		}
		r.setLastHTMLPath(r.htmlReportOut)
	}
	if r.junitReportOut != "" {
		if err := report.WriteJUnitXMLWithOptions(r.junitReportOut, junitOpts); err != nil {
			return fmt.Errorf("write junit report: %w", err)
		}
		r.setLastJUnitPath(r.junitReportOut)
	}

	if r.reportDir == "" || (r.reportFormatsSet && len(r.reportFormats) == 0) {
		if r.htmlReportOut != "" && !r.suppressReportHint {
			absHTML, absErr := filepath.Abs(r.htmlReportOut)
			if absErr != nil {
				absHTML = r.htmlReportOut
			}
			r.logf("[FOX REPORT] HTML: %s (file://%s)\n", absHTML, filepath.ToSlash(absHTML))
		}
		return nil
	}

	if r.isDirFormatEnabled(ReportFormatJSON) {
		foxPath := report.ArtifactPath(r.reportDir, ".fox-report.json")
		if err := report.WriteJSON(foxPath); err != nil {
			return fmt.Errorf("write fox report: %w", err)
		}
	}
	if r.isDirFormatEnabled(ReportFormatSafe) {
		safePath := report.ArtifactPath(r.reportDir, ".safe-report.json")
		if err := report.WriteSafeReportV1(safePath, safeOpts); err != nil {
			return fmt.Errorf("write safe-report/v1: %w", err)
		}
	}
	if r.isDirFormatEnabled(ReportFormatHTML) {
		htmlPath := report.ArtifactPath(r.reportDir, ".html")
		if err := report.WriteHTMLWithOptions(htmlPath, safeOpts); err != nil {
			return fmt.Errorf("write html report: %w", err)
		}
		if r.htmlReportOut == "" {
			r.setLastHTMLPath(htmlPath)
		}
		if !r.suppressReportHint {
			hintPath := r.LastHTMLReportPath()
			absHTML, absErr := filepath.Abs(hintPath)
			if absErr != nil {
				absHTML = hintPath
			}
			r.logf("[FOX REPORT] HTML: %s (file://%s)\n", absHTML, filepath.ToSlash(absHTML))
		}
	} else if r.htmlReportOut != "" && !r.suppressReportHint {
		absHTML, absErr := filepath.Abs(r.htmlReportOut)
		if absErr != nil {
			absHTML = r.htmlReportOut
		}
		r.logf("[FOX REPORT] HTML: %s (file://%s)\n", absHTML, filepath.ToSlash(absHTML))
	}
	if r.isDirFormatEnabled(ReportFormatJUnit) {
		junitPath := report.ArtifactPath(r.reportDir, ".junit.xml")
		if err := report.WriteJUnitXMLWithOptions(junitPath, junitOpts); err != nil {
			return fmt.Errorf("write junit report: %w", err)
		}
		if r.junitReportOut == "" {
			r.setLastJUnitPath(junitPath)
		}
	}
	return nil
}

func (r *Runner) resolveEnv() string {
	if r.env != "" {
		return r.env
	}
	if v := strings.TrimSpace(os.Getenv("FOX_ENV")); v != "" {
		return v
	}
	return ""
}

func (r *Runner) checkEnvGuards() (env string, skipped bool, err error) {
	if err := r.envConfigError(); err != nil {
		return "", false, err
	}
	env = r.resolveEnv()
	if !r.allowWithoutEnv && env == "" {
		if r.t != nil {
			r.t.Skip("FOX_ENV 未设置，跳过真实接口执行（示例：FOX_ENV=sit go test ./... -v）")
			return "", true, nil
		}
		return "", false, newFoxErrf(ErrGate, "", "FOX_ENV is required to execute real API requests (set FOX_ENV=sit)")
	}
	if env != "" {
		env = strings.ToLower(strings.TrimSpace(env))
		prot, policyErr := checkProtectedEnvForDirBounded(env, r.workDir, r.workspaceBoundaryRoot())
		if policyErr != nil {
			return "", false, policyErr
		}
		if prot && !strings.EqualFold(strings.TrimSpace(r.confirmEnv), env) {
			if r.t != nil {
				r.t.Skipf("环境 %q 受保护（protectedEnvs），需显式确认 FOX_CONFIRM_ENV=%s", env, env)
				return "", true, nil
			}
			return "", false, newFoxErrf(ErrGate, "", "environment %q is protected; confirm execution with --confirm-env %s or FOX_CONFIRM_ENV=%s", env, env, env)
		}
	}
	return env, false, nil
}

func (r *Runner) checkProtectedEnvForEntries(env string, entries []CaseEntry) (skipped bool, err error) {
	if env == "" {
		return false, nil
	}
	allowedRoot := r.workspaceBoundaryRoot()
	seen := make(map[string]bool)
	for _, entry := range entries {
		d := resolveSuiteEntryWorkDir(r.workDir, entry.WorkDir)
		if d == "" {
			d = "."
		}
		abs, aErr := filepath.Abs(d)
		if aErr != nil {
			abs = filepath.Clean(d)
		}
		if seen[abs] {
			continue
		}
		seen[abs] = true
		prot, policyErr := checkProtectedEnvForDirBounded(env, d, allowedRoot)
		if policyErr != nil {
			return false, policyErr
		}
		if prot && !strings.EqualFold(strings.TrimSpace(r.confirmEnv), env) {
			if r.t != nil {
				r.t.Skipf("环境 %q 受保护（protectedEnvs），需显式确认 FOX_CONFIRM_ENV=%s", env, env)
				return true, nil
			}
			return false, newFoxErrf(ErrGate, "", "environment %q is protected; confirm execution with --confirm-env %s or FOX_CONFIRM_ENV=%s", env, env, env)
		}
	}
	return false, nil
}

func envAllowed(env string, entryEnvs, cfgEnvs []string) (bool, []string) {
	if env == "" {
		return true, nil
	}
	var allowed []string
	switch {
	case len(entryEnvs) > 0 && len(cfgEnvs) > 0:
		cfgSet := make(map[string]bool, len(cfgEnvs))
		for _, e := range cfgEnvs {
			if t := strings.ToLower(strings.TrimSpace(e)); t != "" {
				cfgSet[t] = true
			}
		}
		for _, e := range entryEnvs {
			if t := strings.ToLower(strings.TrimSpace(e)); t != "" && cfgSet[t] {
				allowed = append(allowed, strings.TrimSpace(e))
			}
		}
		if len(allowed) == 0 {
			return false, []string{}
		}
	case len(entryEnvs) > 0:
		allowed = entryEnvs
	case len(cfgEnvs) > 0:
		allowed = cfgEnvs
	default:
		return true, nil
	}
	for _, e := range allowed {
		if strings.EqualFold(strings.TrimSpace(e), env) {
			return true, allowed
		}
	}
	return false, allowed
}

func combineRunAndWriteErr(runErr, writeErr error) error {
	if writeErr == nil {
		return runErr
	}
	if runErr == nil {
		return wrapFoxErr(ErrDelivery, "", writeErr)
	}
	return wrapFoxErr(KindOf(runErr), "", errors.Join(runErr, fmt.Errorf("write reports: %w", writeErr)))
}

func stateForError(err error) string {
	switch KindOf(err) {
	case ErrInternal:
		return "internal_error"
	case ErrTimeout:
		return "timed_out"
	case ErrCancelled:
		return "cancelled"
	default:
		return "failed"
	}
}

func failCase(rep *CaseReport, started time.Time, err error) error {
	rep.State = stateForError(err)
	rep.Error = err.Error()
	rep.ErrorKind = KindOf(err)
	ended := time.Now()
	rep.EndedAtMs = ended.UnixMilli()
	rep.DurationMs = ended.Sub(started).Milliseconds()
	return err
}

func (r *Runner) runCase(
	ctx context.Context,
	pool *transportPool,
	baseRedactor *Redactor,
	baseLimits ReportLimits,
	tc ITestCase,
	env string,
	parentScope *varScope,
	parentBaseURL string,
	parentHeaders map[string]string,
	parentCookies map[string]string,
) (rep CaseReport, caseRed *Redactor, caseErr error) {
	started := time.Now()
	var scope *varScope
	caseRed = baseRedactor.CloneWith("", nil)
	caseLimits := baseLimits
	rep = CaseReport{
		State:       "passed",
		StartedAtMs: started.UnixMilli(),
		Exports:     make(map[string]any),
	}
	defer func() {
		if p := recover(); p != nil {
			pErr := newFoxErrf(ErrInternal, "", "panic in case %q: %v\n%s", rep.Name, p, truncateStackBytes(debug.Stack(), 2048))
			rep.State = "internal_error"
			rep.Error = pErr.Error()
			rep.ErrorKind = ErrInternal
			ended := time.Now()
			rep.EndedAtMs = ended.UnixMilli()
			rep.DurationMs = ended.Sub(started).Milliseconds()
			caseErr = pErr
		}
		if caseRed.IsOff() && scope != nil && len(scope.aiSecrets) > 0 {
			scrubAISecretsFromCaseReportIfRedactOff(scope.aiSecrets, &rep)
			caseErr = scrubAISecretsFromErrorIfRedactOff(caseRed, scope.aiSecrets, caseErr)
		}
		caseRed.redactCaseReport(&rep, false)
		rep.RedactMode = string(caseRed.Mode())
		rep.RedactPII = caseRed.PII()
		if caseErr != nil && !caseRed.IsOff() {
			caseErr = scrubError(caseRed, caseErr)
		}
	}()
	cfg := tc.GetConfig()
	rep.ID = cfg.ID
	rep.Name = cfg.Name
	if len(cfg.Tags) > 0 {
		rep.Tags = append([]string(nil), cfg.Tags...)
	}
	if len(cfg.Export) > 0 {
		rep.DeclaredExports = append([]string(nil), cfg.Export...)
	}
	if len(cfg.SensitiveNames) > 0 {
		rep.SensitiveVars = append([]string(nil), cfg.SensitiveNames...)
	}
	caseRed.AddSensitiveKeys(cfg.SensitiveNames...)

	if parentScope != nil {
		scope = parentScope
	} else {
		scope = newVarScope(env, r.platformVars)
		scope.warnf = r.logf
		scope.allowedRoot = r.workspaceBoundaryRoot()
	}
	caseRed.ObserveMap(scope.platform)
	caseRed.ObserveMap(scope.config)
	caseRed.ObserveMap(scope.session)
	for _, sf := range cfg.declarativeSupportFiles {
		if _, err := scope.checkPathBoundary(sf); err != nil {
			return rep, caseRed, failCase(&rep, started, wrapFoxErr(ErrConfig, "", err))
		}
	}
	scope.callChain = append(scope.callChain, nonEmptyOr(cfg.Name, cfg.ID))
	if len(scope.callChain) > 32 {
		return rep, caseRed, failCase(&rep, started, newFoxErrf(ErrConfig, "", "cyclic or excessively deep CallRefCase chain (%d > 32): %s", len(scope.callChain), strings.Join(scope.callChain, " -> ")))
	}
	scope.onReadKeyVal = func(k, v string) {
		if !caseRed.IsOff() && caseRed.IsSensitiveKey(k) {
			caseRed.TrackSecret(v)
		}
	}
	var (
		fileBaseURL string
		fileHeaders = make(map[string]string)
		fileCookies = make(map[string]string)
		fileTimeout time.Duration
	)
	for _, cf := range cfg.ConfigFiles {
		raw, err := scope.loadJSONFileBytes(cf)
		if err != nil {
			return rep, caseRed, failCase(&rep, started, wrapFoxErr(ErrConfig, "", err))
		}
		var parsed caseConfigFileDoc
		if err := json.Unmarshal(raw, &parsed); err != nil {
			return rep, caseRed, failCase(&rep, started, newFoxErrf(ErrConfig, "", "case %q: parse config file %q: %w", cfg.Name, cf, err))
		}
		if parsed.BaseURL != "" {
			fileBaseURL = parsed.BaseURL
		}
		for k, v := range parsed.Headers {
			fileHeaders[k] = v
		}
		for k, v := range parsed.Cookies {
			fileCookies[k] = v
		}
		if parsed.TimeoutMs < 0 || parsed.TimeoutMs > maxDurationMillis {
			return rep, caseRed, failCase(&rep, started, newFoxErrf(ErrConfig, "", "case %q: invalid timeout_ms in %q", cfg.Name, cf))
		}
		if parsed.TimeoutMs > 0 {
			fileTimeout = time.Duration(parsed.TimeoutMs) * time.Millisecond
		}
		if parsed.AIProviders != nil {
			scope.aiProviders = mergeAIProvidersConfig(scope.aiProviders, parsed.AIProviders)
		}
		if parsed.Report != nil {
			if strings.TrimSpace(parsed.Report.Redact) != "" {
				fMode, fPII, mErr := ParseRedactSpec(parsed.Report.Redact)
				if mErr != nil {
					return rep, caseRed, failCase(&rep, started, mErr)
				}
				var piiPtr *bool
				if fPII {
					piiPtr = &fPII
				}
				if r.platformMode {
					floor := clampRedactMode(baseRedactor.Mode(), RedactMask)
					fMode = clampRedactMode(fMode, floor)
				}
				caseRed = caseRed.CloneWith(fMode, piiPtr)
				caseRed.ObserveMap(r.platformVars)
			}
			if parsed.Report.RedactPII != nil {
				piiVal := *parsed.Report.RedactPII
				if r.platformMode && baseRedactor != nil && baseRedactor.pii && !piiVal {
					piiVal = true
				}
				caseRed = caseRed.CloneWith("", &piiVal)
			}
			if parsed.Report.MaxResponseKB > 0 {
				caseLimits.MaxResponseKB = parsed.Report.MaxResponseKB
			}
			if parsed.Report.BodyKB > 0 {
				caseLimits.BodyKB = parsed.Report.BodyKB
			}
			if parsed.Report.HTMLBodyKB > 0 {
				caseLimits.HTMLBodyKB = parsed.Report.HTMLBodyKB
			}
		}
	}
	caseRed.observeRowAliases(scope.activeRows)
	for _, df := range cfg.DataFiles {
		if err := scope.loadJSONFile(df); err != nil {
			return rep, caseRed, failCase(&rep, started, wrapFoxErr(ErrConfig, "", err))
		}
	}
	for k, defVal := range cfg.OptionalInputs {
		if _, inCfg := scope.config[k]; !inCfg {
			if _, inSess := scope.session[k]; !inSess {
				scope.config[k] = deepCloneValue(defVal)
			}
		}
	}
	if err := scope.setConfigVars(cfg.Variables); err != nil {
		return rep, caseRed, failCase(&rep, started, wrapFoxErr(ErrConfig, "", err))
	}
	if len(scope.pendingRowVars) > 0 {
		pending := scope.pendingRowVars
		isLit := scope.pendingRowVarsLiteral
		scope.pendingRowVars = nil
		scope.pendingRowVarsLiteral = false
		if isLit {
			for k, v := range pending {
				scope.setSessionVar(k, deepCloneValue(v))
			}
		} else if err := scope.evalMapMultiPass(pending, scope.session, "parameter variable"); err != nil {
			return rep, caseRed, failCase(&rep, started, wrapFoxErr(ErrConfig, "", err))
		}
	}
	for k, v := range scope.platform {
		if err := checkUnexportedMutableContainers(v); err != nil {
			return rep, caseRed, failCase(&rep, started, wrapFoxErr(ErrConfig, "", fmt.Errorf("platform variable %q: %w", k, err)))
		}
	}
	caseRed.ObserveMap(scope.platform)
	caseRed.ObserveMap(scope.config)
	caseRed.ObserveMap(scope.session)
	if !caseRed.IsOff() {
		for _, jf := range scope.jsonFiles {
			var parsed map[string]any
			if json.Unmarshal(jf.raw, &parsed) == nil && len(parsed) > 0 {
				caseRed.ObserveMap(parsed)
			}
		}
		for k, v := range scope.dotenv {
			if caseRed.IsSensitiveKey(k) {
				caseRed.TrackSecret(v)
			}
		}
	}

	effectiveCfg := *cfg
	if !cfg.hasExplicitTimeout() && fileTimeout > 0 {
		effectiveCfg.WithTimeout(fileTimeout)
	}

	baseURL := parentBaseURL
	rawBase := cfg.BaseURL
	if rawBase == "" {
		rawBase = fileBaseURL
	}
	if rawBase != "" {
		evBase, err := scope.evalString(rawBase)
		if err != nil {
			return rep, caseRed, failCase(&rep, started, newFoxErrf(ErrConfig, "", "case %q: resolve baseURL: %w", cfg.Name, err))
		}
		baseURL = evBase
	}
	rep.BaseURL = baseURL

	mergedHeaders := make(map[string]string, len(parentHeaders)+len(fileHeaders)+len(cfg.Headers))
	for k, v := range parentHeaders {
		setHeaderCI(mergedHeaders, k, v)
	}
	for k, v := range fileHeaders {
		ev, err := scope.evalString(v)
		if err != nil {
			return rep, caseRed, failCase(&rep, started, newFoxErrf(ErrConfig, "", "case %q: resolve config file header %q: %w", cfg.Name, k, err))
		}
		setHeaderCI(mergedHeaders, k, ev)
	}
	for k, v := range cfg.Headers {
		ev, err := scope.evalString(v)
		if err != nil {
			return rep, caseRed, failCase(&rep, started, newFoxErrf(ErrConfig, "", "case %q: resolve config header %q: %w", cfg.Name, k, err))
		}
		setHeaderCI(mergedHeaders, k, ev)
	}
	for k, v := range mergedHeaders {
		caseRed.trackHeaderSecret(k, v)
	}

	mergedCookies := make(map[string]string, len(parentCookies)+len(fileCookies)+len(cfg.Cookies))
	for k, v := range parentCookies {
		mergedCookies[k] = v
	}
	for k, v := range fileCookies {
		ev, err := scope.evalString(v)
		if err != nil {
			return rep, caseRed, failCase(&rep, started, newFoxErrf(ErrConfig, "", "case %q: resolve config file cookie %q: %w", cfg.Name, k, err))
		}
		mergedCookies[k] = ev
	}
	for k, v := range cfg.Cookies {
		ev, err := scope.evalString(v)
		if err != nil {
			return rep, caseRed, failCase(&rep, started, newFoxErrf(ErrConfig, "", "case %q: resolve config cookie %q: %w", cfg.Name, k, err))
		}
		mergedCookies[k] = ev
	}
	for _, v := range mergedCookies {
		caseRed.TrackSecret(v)
	}
	steps := tc.GetSteps()
	scope.aiProviders = effectiveCaseAIProviders(cfg, scope)
	if err := preflightValidateAISteps(steps, &effectiveCfg, scope, 0); err != nil {
		return rep, caseRed, failCase(&rep, started, err)
	}

	r.logRedactedf(caseRed, "=== CASE %s (env=%s baseURL=%s) ===\n", cfg.Name, env, caseRed.RedactURL(baseURL))

	// Share the safety stop with nested cases. A cleanup may hit a gate
	// after the primary error has already been chosen for reporting.
	stop, ok := ctx.Value(caseStopKey{}).(*bool)
	if !ok {
		stop = new(bool)
		ctx = context.WithValue(ctx, caseStopKey{}, stop)
	}
	if r.updateSchemas || stepsUseSchemaDrift(steps) {
		scope.hasSchemaDrift = true
	}
	executedSteps := 0
	cleanupOnly := false
	for idx, step := range steps {
		if step == nil || (cleanupOnly && !step.spec().alwaysRun) {
			continue
		}
		executedSteps++
		if ctxErr := classifyContextErr(ctx); ctxErr != nil {
			if cleanupOnly {
				break
			}
			rep.State = stateForError(ctxErr)
			rep.Error = ctxErr.Error()
			rep.ErrorKind = KindOf(ctxErr)
			caseErr = ctxErr
			break
		}
		stRep, err := r.runStep(ctx, pool, caseRed, caseLimits, idx+1, step.spec(), &effectiveCfg, scope, baseURL, mergedHeaders, mergedCookies, env)
		if !stRep.omitted || err != nil {
			rep.Steps = append(rep.Steps, stRep)
		}
		if err != nil {
			if caseErr == nil || !step.spec().alwaysRun {
				abort := isContextAbort(ctx, err)
				if rep.State == "passed" || abort {
					rep.State = stateForError(err)
				}
				if rep.Error == "" || abort {
					rep.Error = err.Error()
					rep.ErrorKind = KindOf(err)
				}
				if caseErr == nil || abort || KindOf(err) == ErrGate {
					caseErr = err
				}
			}
			if isNonContinuableErr(ctx, err) {
				*stop = true
				break
			}
			if !step.spec().continueOnError {
				cleanupOnly = true
			}
		}
	}
	if executedSteps == 0 && caseErr == nil {
		emptyErr := newFoxErrf(ErrConfig, "", "case %q has no executable steps", cfg.Name)
		return rep, caseRed, failCase(&rep, started, emptyErr)
	}

	for _, name := range cfg.Export {
		if v, ok := scope.lookupVar(name); ok {
			rep.Exports[name] = v
		}
	}

	ended := time.Now()
	rep.EndedAtMs = ended.UnixMilli()
	rep.DurationMs = ended.Sub(started).Milliseconds()
	return rep, caseRed, caseErr
}

func (r *Runner) runStep(
	ctx context.Context,
	pool *transportPool,
	red *Redactor,
	limits ReportLimits,
	index int,
	sp *stepSpec,
	cfg *Config,
	scope *varScope,
	baseURL string,
	caseHeaders map[string]string,
	caseCookies map[string]string,
	env string,
) (rep StepReport, stepErr error) {
	started := time.Now()
	rep = StepReport{
		StepID:      fmt.Sprintf("step-%d", index),
		Name:        sp.name,
		Type:        sp.stepType,
		State:       "passed",
		StartedAtMs: started.UnixMilli(),
	}
	defer func() {
		ended := time.Now()
		rep.EndedAtMs = ended.UnixMilli()
		rep.DurationMs = ended.Sub(started).Milliseconds()
	}()

	if sp.configErr != nil {
		cErr := wrapFoxErr(ErrConfig, sp.name, sp.configErr)
		rep.State = stateForError(cErr)
		rep.Error = cErr.Error()
		rep.ErrorKind = KindOf(cErr)
		return rep, cErr
	}

	// Resolve only the local toggle and its dependencies before touching the
	// parameter source, request inputs, hooks or display expressions.
	if sp.aiProvider != "" {
		enabled, enErr := aiStepEnabledBeforeInputs(sp, cfg, scope)
		if enErr != nil && !sp.hasParameters {
			rep.State = stateForError(enErr)
			rep.Error = enErr.Error()
			rep.ErrorKind = KindOf(enErr)
			return rep, enErr
		}
		if enErr == nil && !enabled {
			bindOmittedStepDefaults(sp, scope)
			rep.State = "skipped"
			rep.omitted = true
			return rep, nil
		}
		rep.AIJudge = true
	}

	if sp.hasParameters {
		rawStepParams := sp.rawParameters
		if rawStr, ok := rawStepParams.(string); ok {
			expanded, expErr := scope.expandPathExpr(rawStr)
			if expErr != nil {
				expErr = wrapFoxErr(ErrConfig, sp.name, expErr)
				rep.State = stateForError(expErr)
				rep.Error = expErr.Error()
				rep.ErrorKind = KindOf(expErr)
				return rep, expErr
			}
			rawStepParams = expanded
		}
		rows, _, pErr := resolveParametersSpecWithScope(rawStepParams, scope, "", scope.baseDir, scope.allowedRoot)
		if pErr != nil {
			pErr = wrapFoxErr(ErrConfig, sp.name, pErr)
			rep.State = stateForError(pErr)
			rep.Error = pErr.Error()
			rep.ErrorKind = KindOf(pErr)
			return rep, pErr
		}
		hasTemplateName := strings.Contains(sp.name, "$")
		subStart := time.Now()
		subRep := CaseReport{
			ID:          "parameters",
			Name:        sp.name,
			BaseURL:     baseURL,
			State:       "passed",
			RedactMode:  string(red.Mode()),
			RedactPII:   red.PII(),
			StartedAtMs: subStart.UnixMilli(),
			Exports:     make(map[string]any),
		}
		if hasTemplateName {
			subRep.Name = ""
		}
		baseSession, baseJar := scope.session, scope.cookieJar
		mergedSession := maps.Clone(baseSession)
		mergedWrites := scope.ownSessionWrites
		if mergedWrites == nil {
			mergedWrites = make(map[string]bool)
		}
		var firstRowErr error
		for ri, row := range rows {
			if ctxErr := classifyContextErr(ctx); ctxErr != nil {
				subRep.State = stateForError(ctxErr)
				subRep.Error = ctxErr.Error()
				if firstRowErr == nil || isContextAbort(ctx, ctxErr) {
					firstRowErr = ctxErr
				}
				break
			}
			scope.session = maps.Clone(baseSession)
			scope.ownSessionWrites = nil
			scope.lastFailedExtracts = nil
			scope.cookieJar = newRowCookieJar(baseJar)
			childSpec := sp.forParameterRow(row)
			if !hasTemplateName {
				stepFallback := fmt.Sprintf("row-%d", ri+1)
				childSpec.literalName = row.Literal
				childSpec.name = red.RedactParamRowNameWithFallback(nonEmptyOr(row.Name, stepFallback), row.Vars, stepFallback)
			}
			outerRows := scope.activeRows
			scope.activeRows = append(outerRows, ParameterRow{Name: fmt.Sprintf("row-%d", ri+1), Vars: row.Vars})
			red.observeRowAliases(scope.activeRows)
			cRep, cErr := r.runStep(ctx, pool, red, limits, ri+1, &childSpec, cfg, scope, baseURL, caseHeaders, caseCookies, env)
			scope.activeRows = outerRows
			if cErr == nil {
				for k := range scope.ownSessionWrites {
					mergedSession[k] = scope.session[k]
					mergedWrites[k] = true
				}
			}
			if !cRep.omitted || cErr != nil {
				subRep.Steps = append(subRep.Steps, cRep)
			}
			if cErr != nil {
				abort := isContextAbort(ctx, cErr)
				gate := KindOf(cErr) == ErrGate
				if subRep.State == "passed" || abort {
					subRep.State = stateForError(cErr)
				}
				if subRep.Error == "" || abort {
					subRep.Error = cErr.Error()
				}
				if firstRowErr == nil || abort || gate {
					firstRowErr = cErr
				}
				if !sp.continueOnError || isNonContinuableErr(ctx, cErr) {
					break
				}
			}
		}
		scope.session = mergedSession
		scope.ownSessionWrites = mergedWrites
		scope.cookieJar = baseJar
		subEnd := time.Now()
		subRep.EndedAtMs = subEnd.UnixMilli()
		subRep.DurationMs = subEnd.Sub(subStart).Milliseconds()
		if len(subRep.Steps) == 0 && len(rows) > 0 && firstRowErr == nil {
			rep.State = "skipped"
			rep.omitted = true
			return rep, nil
		}
		rep.SubCase = &subRep
		if hasTemplateName && len(subRep.Steps) > 0 {
			rep.Name = ""
		}
		if firstRowErr != nil {
			rep.State = stateForError(firstRowErr)
			rep.Error = firstRowErr.Error()
			rep.ErrorKind = KindOf(firstRowErr)
		}
		return rep, firstRowErr
	}

	if len(sp.sessionVars) > 0 {
		if err := scope.evalMapMultiPass(sp.sessionVars, scope.session, "parameter variable"); err != nil {
			err = wrapFoxErr(ErrConfig, "", err)
			rep.State = "failed"
			rep.Error = err.Error()
			rep.ErrorKind = KindOf(err)
			return rep, err
		}
	}

	if sp.stepType == StepTypeRequest {
		scope.guard = &requestGuard{}
		defer func() { scope.guard = nil }()
	}
	restoreStepVars, err := scope.pushStepVarsWithLiterals(sp.variables, sp.literalRowVars)
	if err != nil {
		err = wrapFoxErr(ErrConfig, "", err)
		rep.State = "failed"
		rep.Error = err.Error()
		rep.ErrorKind = KindOf(err)
		return rep, err
	}
	defer restoreStepVars()
	red.ObserveMap(scope.step)
	if !sp.literalName && strings.Contains(rep.Name, "$") {
		if ev, err := scope.evalDisplayString(rep.Name, red); err == nil && ev != "" {
			for _, row := range scope.activeRows {
				ev = red.RedactParamRowNameWithFallback(ev, row.Vars, row.Name)
			}
			rep.Name = ev
			cp := *sp
			cp.name = ev
			sp = &cp
		}
	}

	if sp.when != nil {
		whenOK, whenReason, wErr := evaluateWhenConditionSafe(sp.name, sp.when, scope, red)
		if wErr != nil {
			rep.State = stateForError(wErr)
			rep.Error = wErr.Error()
			rep.ErrorKind = KindOf(wErr)
			return rep, wErr
		}
		if !whenOK {
			bindOmittedStepDefaults(sp, scope)
			safeReason := red.redactKeyValLabels(red.scrubURLsInText(whenReason))
			rep.State = "skipped"
			rep.SkipReason = safeReason
			if sp.omitOnSkip {
				rep.omitted = true
				return rep, nil
			}
			r.logRedactedf(red, "  [SKIP] %s (%s)\n", sp.name, safeReason)
			return rep, nil
		}
	}

	for _, hook := range sp.setupHooks {
		hctx := &HookContext{StepName: sp.name, Vars: scope.step, scope: scope}
		if err := invokeHookSafe("setup", sp.name, hook, hctx); err != nil {
			rep.State = stateForError(err)
			rep.Error = err.Error()
			rep.ErrorKind = KindOf(err)
			return rep, err
		}
		for _, item := range hctx.stagedSession {
			scope.setSessionVar(item.name, item.val)
			if red.IsSensitiveKey(item.name) {
				red.TrackSecret(formatScalar(item.val))
			}
		}
	}

	var (
		resp                 *HTTPResponse
		pendingExtracts      []stagedExtract
		pendingSchemaUpdates []*stagedSchemaUpdate
		refExports           []string
	)
	switch sp.stepType {
	case StepTypeTestCase:
		if sp.refCase == nil {
			stepErr = newFoxErrf(ErrConfig, "", "step %q: nil CallRefCase", sp.name)
		} else {
			subTC := sp.refCase
			subCfg := subTC.GetConfig()
			refExports = sp.exportVars
			if len(refExports) == 0 {
				refExports = subCfg.Export
			}
			if subCfg.hasEffectiveParameters() {
				stepErr = newFoxErrf(ErrConfig, sp.name, "step %q: sub-case %q has Config.WithParameters set; attach .WithParameters(...) to the CallRefCase step instead", sp.name, nonEmptyOr(subCfg.Name, subCfg.ID))
			} else if ok, allowed := envAllowed(env, nil, subCfg.Envs); !ok {
				chain := append(append([]string(nil), scope.callChain...), nonEmptyOr(subCfg.Name, subCfg.ID))
				stepErr = newFoxErrf(ErrGate, sp.name, "step %q sub-case %q (call chain: %s): env %q not allowed by sub-case envs %v",
					sp.name, nonEmptyOr(subCfg.Name, subCfg.ID), strings.Join(chain, " -> "), env, allowed)
			} else {
				explicitVars := make(map[string]any, len(sp.literalRowVars)+len(sp.variables))
				for k := range sp.literalRowVars {
					explicitVars[k] = scope.step[k]
				}
				for k := range sp.variables {
					explicitVars[k] = scope.step[k]
				}
				childScope := scope.cloneForSubCase(explicitVars, subCfg)
				if subCfg.CookieJar == nil && cfg != nil && cfg.CookieJar != nil {
					if !*cfg.CookieJar {
						childScope.cookieJar = nil
					}
				}
				var missingReq []string
				for _, reqName := range subCfg.RequiredInputs {
					_, okScope := childScope.lookupVar(reqName)
					_, okSubCfg := subCfg.Variables[reqName]
					if !okScope && !okSubCfg {
						missingReq = append(missingReq, reqName)
					}
				}
				if len(missingReq) > 0 {
					chain := append(append([]string(nil), scope.callChain...), nonEmptyOr(subCfg.Name, subCfg.ID))
					stepErr = newFoxErrf(ErrConfig, "", "step %q sub-case %q (call chain: %s): missing required input variables: %s",
						sp.name, subCfg.Name, strings.Join(chain, " -> "), strings.Join(missingReq, ", "))
				} else {
					subRep, subRed, err := r.runCase(ctx, pool, red, limits, subTC, env, childScope, baseURL, caseHeaders, caseCookies)
					red.mergeTrackedSecretsFrom(subRed)
					propagateChildSchemaSecrets(scope, childScope, red)
					rep.SubCase = &subRep
					if len(childScope.warnings) > 0 {
						rep.Warnings = append(rep.Warnings, childScope.warnings...)
					}
					if err != nil {
						stepErr = wrapFoxErr(KindOf(err), "", fmt.Errorf("step %q refcase failed: %w", sp.name, err))
						// Stage any partial exports produced before the sub-case failed (including
						// extracted variables on a final step that failed an assertion) so `SinkAlways`
						// (and outer TeardownHooks) can record full diagnostics without polluting scope.session.
						for _, name := range refExports {
							if val, ok := childScope.lastFailedExtracts[name]; ok {
								pendingExtracts = append(pendingExtracts, stagedExtract{name: name, val: val})
							} else if childScope.ownSessionWrites[name] {
								pendingExtracts = append(pendingExtracts, stagedExtract{name: name, val: childScope.session[name]})
							}
						}
					} else {
						if len(subRep.Steps) == 0 && len(subTC.GetSteps()) > 0 {
							rep.State = "skipped"
							rep.omitted = true
						}
						for _, name := range refExports {
							val, ok := childScope.lookupVar(name)
							if !ok {
								stepErr = newFoxErrf(ErrExtract, "", "step %q: exported variable %q not found in sub-case", sp.name, name)
								pendingExtracts = nil
								rep.omitted = false
								break
							}
							pendingExtracts = append(pendingExtracts, stagedExtract{name: name, val: val})
						}
					}
				}
			}
		}
	case StepTypeRequest:
		resp, pendingExtracts, stepErr = r.runHTTPStep(ctx, pool, red, limits, sp, cfg, scope, baseURL, caseHeaders, caseCookies, &rep, &pendingSchemaUpdates)
	case StepTypeDynamic:
		if sp.dynamicFn == nil {
			stepErr = newFoxErrf(ErrConfig, "", "step %q: nil DynamicSteps callback", sp.name)
		} else {
			childSteps, err := invokeDynamicStepsSafe(sp.name, sp.dynamicFn, &DynamicContext{scope: scope})
			if err != nil {
				stepErr = err
			} else if pErr := preflightValidateAISteps(childSteps, cfg, scope, 0); pErr != nil {
				stepErr = pErr
			} else {
				subStart := time.Now()
				subRep := CaseReport{
					Name:        sp.name,
					BaseURL:     baseURL,
					State:       "passed",
					RedactMode:  string(red.Mode()),
					RedactPII:   red.PII(),
					StartedAtMs: subStart.UnixMilli(),
					Exports:     make(map[string]any),
				}
				var firstChildErr error
				for ci, cs := range childSteps {
					if cs == nil {
						continue
					}
					if ctxErr := classifyContextErr(ctx); ctxErr != nil {
						subRep.State = stateForError(ctxErr)
						subRep.Error = ctxErr.Error()
						if firstChildErr == nil || isContextAbort(ctx, ctxErr) {
							firstChildErr = ctxErr
						}
						break
					}
					childScope := scope
					if sp.isolateChildren {
						childScope = scope.cloneIsolatedRowScope()
					}
					cRep, cErr := r.runStep(ctx, pool, red, limits, ci+1, cs.spec(), cfg, childScope, baseURL, caseHeaders, caseCookies, env)
					if childScope != scope {
						propagateChildSchemaSecrets(scope, childScope, red)
					}
					if !cRep.omitted || cErr != nil {
						subRep.Steps = append(subRep.Steps, cRep)
					}
					if cErr != nil {
						abort := isContextAbort(ctx, cErr)
						gate := KindOf(cErr) == ErrGate
						if subRep.State == "passed" || abort {
							subRep.State = stateForError(cErr)
						}
						if subRep.Error == "" || abort {
							subRep.Error = cErr.Error()
						}
						if firstChildErr == nil || abort || gate {
							firstChildErr = cErr
						}
						if !sp.continueOnError || isNonContinuableErr(ctx, cErr) {
							break
						}
					}
				}
				subEnd := time.Now()
				subRep.EndedAtMs = subEnd.UnixMilli()
				subRep.DurationMs = subEnd.Sub(subStart).Milliseconds()
				if firstChildErr == nil && len(subRep.Steps) == 0 && (len(childSteps) > 0 || sp.omitOnSkip) {
					rep.State = "skipped"
					rep.omitted = true
				}
				rep.SubCase = &subRep
				stepErr = firstChildErr
			}
		}
	default:
		stepErr = newFoxErrf(ErrConfig, sp.name, "step %q: unsupported step type %q", sp.name, sp.stepType)
	}

	// Teardown can compute derived values even if required inputs are missing.
	// Only the actual extracts/exports qualify as partial failure evidence.
	diagnosticExtracts := pendingExtracts
	if len(sp.teardownHooks) > 0 {
		prevStaged := scope.stagedSession
		clonedStaged := make(map[string]any, len(scope.stagedSession)+len(pendingExtracts))
		for k, v := range scope.stagedSession {
			clonedStaged[k] = v
		}
		for _, item := range pendingExtracts {
			clonedStaged[item.name] = item.val
		}
		scope.stagedSession = clonedStaged
		defer func() { scope.stagedSession = prevStaged }()

		for _, hook := range sp.teardownHooks {
			hctx := &HookContext{StepName: sp.name, Vars: scope.step, Response: resp, scope: scope}
			if err := invokeHookSafe("teardown", sp.name, hook, hctx); err != nil && stepErr == nil {
				stepErr = err
			}
			for _, item := range hctx.stagedSession {
				clonedStaged[item.name] = item.val
				pendingExtracts = append(pendingExtracts, item)
			}
		}
	}

	var schemaTx *schemaStepCommitTx
	defer func() {
		if schemaTx != nil {
			schemaTx.Abort()
		}
	}()
	if len(pendingSchemaUpdates) > 0 {
		if stepErr != nil {
			markStagedSchemaUpdatesSkipped(&rep, pendingSchemaUpdates)
		} else {
			tx, cErr := r.prepareStagedSchemaCommit(ctx, sp.name, &rep, pendingSchemaUpdates)
			if cErr != nil {
				stepErr = cErr
			} else {
				schemaTx = tx
			}
		}
	}

	recordFailedStepState := func() {
		// Failed steps expose only this invocation's staged outputs to diagnostics.
		// They never commit these values to the business session.
		if len(diagnosticExtracts) > 0 {
			if scope.lastFailedExtracts == nil {
				scope.lastFailedExtracts = make(map[string]any, len(diagnosticExtracts))
			}
			for _, item := range diagnosticExtracts {
				scope.lastFailedExtracts[item.name] = deepCloneValue(item.val)
			}
		}
		rep.State = stateForError(stepErr)
		rep.Error = stepErr.Error()
		rep.ErrorKind = KindOf(stepErr)
	}
	if stepErr != nil {
		recordFailedStepState()
	}

	if len(sp.sinks) > 0 && (!rep.omitted || stepErr != nil) {
		sm := r.sinks
		if sm == nil {
			sm = newSinkManager()
			r.sinks = sm
		}
		sinkScope := scope
		if stepErr != nil && (len(pendingExtracts) > 0 || len(refExports) > 0 || len(sp.extractions) > 0) {
			cp := *scope
			cp.step = maps.Clone(scope.step)
			// Shadow missing outputs even when a parent or input row has a value
			// with the same name. SinkAlways must not report that stale value.
			for _, name := range refExports {
				cp.step[name] = nil
			}
			for _, rule := range sp.extractions {
				cp.step[rule.varName] = nil
			}
			for _, item := range pendingExtracts {
				cp.step[item.name] = item.val
			}
			sinkScope = &cp
		} else if stepErr == nil && len(pendingExtracts) > 0 {
			// Expose staged extractions to SinkOnPass / SinkAlways without committing
			// them to scope.session until all step side effects succeed.
			cp := *scope
			cp.stagedSession = maps.Clone(scope.stagedSession)
			if cp.stagedSession == nil {
				cp.stagedSession = make(map[string]any, len(pendingExtracts))
			}
			for _, item := range pendingExtracts {
				cp.stagedSession[item.name] = item.val
			}
			sinkScope = &cp
		}
		statusLabel := "passed"
		errText := ""
		if stepErr != nil {
			statusLabel = stateForError(stepErr)
			errText = red.scrubLogText(red.redactKeyValLabels(red.scrubURLsInText(stepErr.Error())))
		}
		durMs := nonNegMs(time.Since(started))
		meta := map[string]any{
			"_step_status":      statusLabel,
			"_step_error":       errText,
			"_step_duration_ms": durMs,
			"_step_name":        rep.Name,
		}
		for _, sk := range sp.sinks {
			if sErr := sm.writeRecord(sp.name, sk, sinkScope, r.workDir, scope.allowedRoot, r.platformMode, stepErr == nil, meta); sErr != nil {
				wasPassing := stepErr == nil
				if stepErr == nil || KindOf(sErr) == ErrGate {
					stepErr = sErr
				} else {
					stepErr = wrapFoxErr(KindOf(stepErr), sp.name, errors.Join(stepErr, sErr))
				}
				if schemaTx != nil {
					schemaTx.Abort()
					schemaTx = nil
					markStagedSchemaUpdatesSkipped(&rep, pendingSchemaUpdates)
				}
				if wasPassing {
					recordFailedStepState()
				} else {
					rep.State = stateForError(stepErr)
					rep.Error = stepErr.Error()
					rep.ErrorKind = KindOf(stepErr)
				}
				break
			}
		}
	}

	if stepErr == nil && schemaTx != nil {
		cErr := schemaTx.CommitAndFinalize(ctx, sp.name, pendingSchemaUpdates, r, red)
		schemaTx = nil
		if cErr != nil {
			stepErr = cErr
			recordFailedStepState()
		}
	}
	if stepErr == nil {
		for _, item := range pendingExtracts {
			scope.setSessionVar(item.name, item.val)
			if red.IsSensitiveKey(item.name) {
				red.TrackSecret(formatScalar(item.val))
			}
		}
	}
	return rep, stepErr
}

type stagedExtract struct {
	name string
	val  any
}

type caseConfigFileDoc struct {
	BaseURL     string             `json:"base_url"`
	Headers     map[string]string  `json:"headers"`
	Cookies     map[string]string  `json:"cookies"`
	TimeoutMs   int64              `json:"timeout_ms"`
	AIProviders *AIProvidersConfig `json:"ai_providers"`
	Report      *struct {
		Redact        string `json:"redact"`
		RedactPII     *bool  `json:"redact_pii"`
		MaxResponseKB int    `json:"max_response_kb"`
		BodyKB        int    `json:"body_kb"`
		HTMLBodyKB    int    `json:"html_body_kb"`
	} `json:"report"`
}

type caseStopKey struct{}

func isNonContinuableErr(ctx context.Context, err error) bool {
	if ctx != nil {
		stop, _ := ctx.Value(caseStopKey{}).(*bool)
		if ctx.Err() != nil || (stop != nil && *stop) {
			return true
		}
	}
	return KindOf(err) == ErrGate || isContextAbort(ctx, err)
}

func (r *Runner) effectiveCaseRedactor(cfg *Config, baseDir, env string) (*Redactor, bool) {
	baseRed := r.redactor
	if baseRed == nil {
		baseRed = NewRedactor(RedactOff, false)
	}
	var extra []string
	if cfg != nil {
		extra = cfg.SensitiveNames
	}
	caseRed := baseRed.CloneWith("", nil, extra...)
	if r.platformMode && caseRed.IsOff() {
		caseRed = caseRed.CloneWith(RedactMask, nil)
	}
	caseRed.ObserveMap(r.platformVars)
	if cfg == nil || len(cfg.ConfigFiles) == 0 {
		return caseRed, true
	}
	peekScope := newVarScope(env, r.platformVars)
	peekScope.baseDir = baseDir
	peekScope.allowedRoot = r.workspaceBoundaryRoot()
	for _, cf := range cfg.ConfigFiles {
		raw, err := peekScope.loadJSONFileBytes(cf)
		if err != nil {
			return caseRed, false
		}
		var parsed caseConfigFileDoc
		if err := json.Unmarshal(raw, &parsed); err != nil {
			return caseRed, false
		}
		if parsed.Report != nil {
			if strings.TrimSpace(parsed.Report.Redact) != "" {
				fMode, fPII, mErr := ParseRedactSpec(parsed.Report.Redact)
				if mErr != nil {
					return caseRed, false
				}
				var piiPtr *bool
				if fPII {
					piiPtr = &fPII
				}
				if r.platformMode {
					floor := clampRedactMode(baseRed.Mode(), RedactMask)
					fMode = clampRedactMode(fMode, floor)
				}
				caseRed = caseRed.CloneWith(fMode, piiPtr)
				caseRed.ObserveMap(r.platformVars)
			}
			if parsed.Report.RedactPII != nil {
				piiVal := *parsed.Report.RedactPII
				if r.platformMode && baseRed.PII() && !piiVal {
					piiVal = true
				}
				caseRed = caseRed.CloneWith("", &piiVal)
			}
		}
	}
	return caseRed, true
}

func (r *Runner) resolvePublicRowName(cfg *Config, baseDir, env string, rowIdx int, row ParameterRow) (string, bool) {
	fallback := fmt.Sprintf("row-%d", rowIdx+1)
	effRed, cfgLoaded := r.effectiveCaseRedactor(cfg, baseDir, env)
	if !cfgLoaded {
		return fallback, false
	}
	return nonEmptyOr(effRed.RedactParamRowNameWithFallback(row.Name, row.Vars, fallback), fallback), true
}

func invokeHookSafe(phase, stepName string, fn HookFunc, hctx *HookContext) (err error) {
	defer func() {
		if p := recover(); p != nil {
			err = newFoxErrf(ErrInternal, "", "step %q %s hook panic: %v\n%s", stepName, phase, p, truncateStackBytes(debug.Stack(), 2048))
		}
	}()
	if hookErr := fn(hctx); hookErr != nil {
		return wrapFoxErr(KindOf(hookErr), "", fmt.Errorf("step %q %s hook: %w", stepName, phase, hookErr))
	}
	return nil
}

func invokeDynamicStepsSafe(stepName string, fn DynamicStepsFunc, dctx *DynamicContext) (steps []IStep, err error) {
	defer func() {
		if p := recover(); p != nil {
			steps = nil
			err = newFoxErrf(ErrInternal, "", "step %q dynamic steps panic: %v\n%s", stepName, p, truncateStackBytes(debug.Stack(), 2048))
		}
	}()
	s, cbErr := fn(dctx)
	if cbErr != nil {
		return nil, wrapFoxErr(KindOf(cbErr), "", fmt.Errorf("step %q dynamic steps: %w", stepName, cbErr))
	}
	return s, nil
}

func invokeCustomAssertSafe(stepName string, fn CustomAssertFunc, resp *HTTPResponse) (recs []AssertionRecord, err error) {
	defer func() {
		if p := recover(); p != nil {
			recs = nil
			err = newFoxErrf(ErrInternal, "", "step %q custom assertion panic: %v\n%s", stepName, p, truncateStackBytes(debug.Stack(), 2048))
		}
	}()
	return fn(resp), nil
}

func (r *Runner) runHTTPStep(
	ctx context.Context,
	pool *transportPool,
	red *Redactor,
	limits ReportLimits,
	sp *stepSpec,
	cfg *Config,
	scope *varScope,
	baseURL string,
	caseHeaders map[string]string,
	caseCookies map[string]string,
	rep *StepReport,
	outSchemaUpdates *[]*stagedSchemaUpdate,
) (outResp *HTTPResponse, outExtracts []stagedExtract, outErr error) {
	if sp.configErr != nil {
		return nil, nil, sp.configErr
	}
	isAI := sp.aiProvider != ""
	if sp.aiJudge != nil && !isAI {
		return nil, nil, newFoxErrf(ErrConfig, sp.name, "step %q uses WithAIJSON without UseAI(<provider>)", sp.name)
	}

	guard := scope.guard

	var (
		aiProv              resolvedAIProvider
		fullURL             string
		headers             map[string]string
		explicitStepHeaders map[string]bool
		deletedStepHeaders  map[string]bool
		err                 error
	)
	if isAI {
		defer func() {
			if red == nil || red.IsOff() {
				scrubAIStepReportIfRedactOff(aiProv.APIKey, rep)
				outErr = scrubAISecretErrorIfRedactOff(red, aiProv.APIKey, outErr)
			}
		}()
	}
	if isAI {
		rep.AIJudge = true
		aiProv, err = resolveEffectiveAIProvider(sp.name, sp.aiProvider, cfg, scope)
		if err != nil {
			return nil, nil, err
		}
		red.TrackCredential(aiProv.APIKey)
		scope.noteAISecret(aiProv.APIKey)
		rawStepURL := strings.TrimSpace(sp.url)
		wantProviderPathExpr := "$.ai_providers." + aiProv.Name + ".path"
		if rawStepURL == "" || strings.EqualFold(rawStepURL, wantProviderPathExpr) {
			rawStepURL = aiProv.Path
		}
		fullURL, err = resolveRequestURL(aiProv.BaseURL, rawStepURL, sp.params, scope)
		if err != nil && strings.HasPrefix(rawStepURL, "$.ai_providers.") {
			fullURL, err = resolveRequestURL(aiProv.BaseURL, aiProv.Path, sp.params, scope)
		}
		if err != nil {
			return nil, nil, preserveOrConfigErr(sp.name, fmt.Errorf("step %q: %w", sp.name, err))
		}
		if err := validateAIStepTargetURL(sp.name, aiProv, fullURL); err != nil {
			return nil, nil, err
		}
		aiBaseHeaders := map[string]string{
			"Content-Type": "application/json",
		}
		for k, v := range aiProv.Headers {
			setHeaderCI(aiBaseHeaders, k, v)
		}
		if !hasHeaderCI(aiBaseHeaders, "Authorization") {
			setHeaderCI(aiBaseHeaders, "Authorization", "Bearer "+aiProv.APIKey)
		}
		headers, explicitStepHeaders, deletedStepHeaders, err = resolveStepHeaders(sp, aiBaseHeaders, scope)
		if err != nil {
			return nil, nil, preserveOrConfigErr(sp.name, err)
		}
	} else {
		fullURL, err = resolveRequestURL(baseURL, sp.url, sp.params, scope)
		if err != nil {
			return nil, nil, preserveOrConfigErr(sp.name, fmt.Errorf("step %q: %w", sp.name, err))
		}
		headers, explicitStepHeaders, deletedStepHeaders, err = resolveStepHeaders(sp, caseHeaders, scope)
		if err != nil {
			return nil, nil, preserveOrConfigErr(sp.name, err)
		}
	}

	var stepCookies map[string]string
	if len(sp.cookies) > 0 {
		stepCookies = make(map[string]string, len(sp.cookies))
		for k, v := range sp.cookies {
			ev, err := scope.evalString(v)
			if err != nil {
				return nil, nil, preserveOrConfigErr(sp.name, fmt.Errorf("step %q cookie %q: %w", sp.name, k, err))
			}
			stepCookies[k] = ev
		}
	}

	var (
		bodyBytes       []byte
		displayBody     string
		multipartCurl   []string
		multipartFields []MultipartFieldRecord
	)
	hasJSON := sp.jsonFile != "" || sp.hasJSONBody
	hasAIJSON := sp.aiJudge != nil
	if len(sp.jsonOverrides) > 0 && !hasJSON && !hasAIJSON {
		return nil, nil, newFoxErrf(ErrConfig, sp.name, "step %q uses WithJSONField/json_fields without WithJSON, WithJSONFile, or WithAIJSON", sp.name)
	}
	hasRaw := sp.hasRawBody || len(sp.rawBody) > 0 || sp.bodyFile != ""
	hasFormOrUpload := sp.hasForm || len(sp.uploadParts) > 0
	bodyModes := 0
	if hasJSON {
		bodyModes++
	}
	if hasAIJSON {
		bodyModes++
	}
	if hasRaw {
		bodyModes++
	}
	if hasFormOrUpload {
		bodyModes++
	}
	if bodyModes > 1 {
		return nil, nil, newFoxErrf(ErrConfig, sp.name, "step %q cannot combine JSON body, WithAIJSON, raw/file body, and form/upload body in one request", sp.name)
	}

	if hasAIJSON {
		bodyBytes, err = buildAIJudgeChatPayload(sp.name, sp.aiJudge, aiProv, scope)
		if err != nil {
			return nil, nil, err
		}
		if len(sp.jsonOverrides) > 0 {
			var bodyVal any
			dec := json.NewDecoder(bytes.NewReader(bodyBytes))
			dec.UseNumber()
			if err := dec.Decode(&bodyVal); err != nil {
				return nil, nil, preserveOrConfigErr(sp.name, fmt.Errorf("step %q decode WithAIJSON: %w", sp.name, err))
			}
			bodyVal, err = applyJSONOverrides(bodyVal, sp.jsonOverrides)
			if err != nil {
				return nil, nil, preserveOrConfigErr(sp.name, fmt.Errorf("step %q json override: %w", sp.name, err))
			}
			evaluated, err := scope.evalValue(bodyVal)
			if err != nil {
				return nil, nil, preserveOrConfigErr(sp.name, fmt.Errorf("step %q json override eval: %w", sp.name, err))
			}
			var buf bytes.Buffer
			enc := json.NewEncoder(&buf)
			enc.SetEscapeHTML(false)
			if err := enc.Encode(evaluated); err != nil {
				return nil, nil, preserveOrConfigErr(sp.name, fmt.Errorf("step %q marshal WithAIJSON: %w", sp.name, err))
			}
			bodyBytes = bytes.TrimRight(buf.Bytes(), "\n")
		}
		displayBody = string(bodyBytes)
		if !hasHeaderCI(headers, "Content-Type") && !deletedStepHeaders["content-type"] {
			headers["Content-Type"] = "application/json"
		}
	} else if hasJSON {
		var bodyVal any
		if sp.jsonFile != "" {
			resolvedPath, err := scope.resolveJSONTemplatePath(sp.jsonFile)
			if err != nil {
				return nil, nil, preserveOrConfigErr(sp.name, fmt.Errorf("step %q json file: %w", sp.name, err))
			}
			rawFile, err := readFileInWorkspace(scope.allowedRoot, resolvedPath)
			if err != nil {
				return nil, nil, preserveOrConfigErr(sp.name, fmt.Errorf("step %q read json file %q: %w", sp.name, resolvedPath, err))
			}
			dec := json.NewDecoder(bytes.NewReader(rawFile))
			dec.UseNumber()
			if err := dec.Decode(&bodyVal); err != nil {
				return nil, nil, preserveOrConfigErr(sp.name, fmt.Errorf("step %q parse json file %q: %w", sp.name, resolvedPath, err))
			}
		} else {
			bodyVal = cloneJSONValue(sp.jsonBody)
		}
		if len(sp.jsonOverrides) > 0 {
			bodyVal, err = applyJSONOverrides(bodyVal, sp.jsonOverrides)
			if err != nil {
				return nil, nil, preserveOrConfigErr(sp.name, fmt.Errorf("step %q json override: %w", sp.name, err))
			}
		}
		evaluated, err := scope.evalValue(bodyVal)
		if err != nil {
			return nil, nil, preserveOrConfigErr(sp.name, fmt.Errorf("step %q json body: %w", sp.name, err))
		}
		switch raw := evaluated.(type) {
		case []byte:
			bodyBytes = raw
		case json.RawMessage:
			bodyBytes = raw
		case string:
			bodyBytes = []byte(raw)
		default:
			var buf bytes.Buffer
			enc := json.NewEncoder(&buf)
			enc.SetEscapeHTML(false)
			if err := enc.Encode(evaluated); err != nil {
				return nil, nil, preserveOrConfigErr(sp.name, fmt.Errorf("step %q marshal json: %w", sp.name, err))
			}
			bodyBytes = bytes.TrimRight(buf.Bytes(), "\n")
		}
		displayBody = string(bodyBytes)
		if !hasHeaderCI(headers, "Content-Type") && !deletedStepHeaders["content-type"] {
			headers["Content-Type"] = "application/json"
		}
	} else if len(sp.uploadParts) > 0 {
		var contentType string
		bodyBytes, displayBody, contentType, multipartCurl, multipartFields, err = buildMultipartRequestBody(sp, scope)
		if err != nil {
			return nil, nil, preserveOrConfigErr(sp.name, fmt.Errorf("step %q multipart upload: %w", sp.name, err))
		}
		// Always override inherited case/config Content-Type (e.g. "application/json")
		// with the generated multipart/form-data; boundary=... header unless explicitly deleted.
		if !deletedStepHeaders["content-type"] {
			setHeaderCI(headers, "Content-Type", contentType)
		}
	} else if sp.hasForm {
		bodyBytes, err = buildFormURLEncodedBody(sp.formFields, scope)
		if err != nil {
			return nil, nil, preserveOrConfigErr(sp.name, fmt.Errorf("step %q form body: %w", sp.name, err))
		}
		displayBody = string(bodyBytes)
		if !explicitStepHeaders["content-type"] && !deletedStepHeaders["content-type"] {
			setHeaderCI(headers, "Content-Type", "application/x-www-form-urlencoded")
		}
	} else if sp.bodyFile != "" {
		expandedBodyPath, err := scope.expandPathExpr(sp.bodyFile)
		if err != nil {
			return nil, nil, preserveOrConfigErr(sp.name, fmt.Errorf("step %q body file path: %w", sp.name, err))
		}
		resolvedPath, err := scope.resolveAssetPath(expandedBodyPath)
		if err != nil {
			return nil, nil, preserveOrConfigErr(sp.name, fmt.Errorf("step %q body file: %w", sp.name, err))
		}
		rawFile, err := readFileWithLimitIn(scope.allowedRoot, resolvedPath, defaultMaxRequestFileBytes)
		if err != nil {
			return nil, nil, preserveOrConfigErr(sp.name, fmt.Errorf("step %q read body file %q: %w", sp.name, resolvedPath, err))
		}
		bodyBytes = rawFile
		ct := strings.TrimSpace(sp.contentType)
		if ct != "" && strings.Contains(ct, "$") {
			ct, err = scope.evalString(ct)
			if err != nil {
				return nil, nil, preserveOrConfigErr(sp.name, fmt.Errorf("step %q content-type: %w", sp.name, err))
			}
		}
		if ct == "" {
			ct = detectUploadMIME(filepath.Base(resolvedPath), bodyBytes)
		}
		if !explicitStepHeaders["content-type"] && !deletedStepHeaders["content-type"] {
			setHeaderCI(headers, "Content-Type", ct)
		}
		displayBody = summarizeRawBody(bodyBytes, ct, expandedBodyPath)
	} else if sp.hasRawBody || len(sp.rawBody) > 0 {
		bodyBytes = sp.rawBody
		ct := sp.contentType
		guard.check("request header.Content-Type", ct, false)
		if ct != "" {
			setHeaderCI(headers, "Content-Type", ct)
		}
		displayBody = summarizeRawBody(bodyBytes, ct, "")
	}

	scope.guard = nil
	if hasRaw {
		guard.rawBody(bodyBytes)
	}
	for k, v := range headers {
		guard.check("request header name", k, false)
		red.trackHeaderSecret(k, v)
	}
	for _, v := range stepCookies {
		red.TrackSecret(v)
	}
	parsedReqURL, _ := url.Parse(fullURL)
	var originScheme, originHost string
	if parsedReqURL != nil {
		originScheme = strings.ToLower(parsedReqURL.Scheme)
		originHost = normalizeOriginHost(originScheme, parsedReqURL.Host)
	}
	harvestStepSecrets := r.updateSchemas || !red.IsOff() || (scope != nil && scope.hasSchemaDrift)
	if harvestStepSecrets {
		if recordRequestSchemaSecrets(red, scope, parsedReqURL, headers, effectiveCaseCookiesForHarvest(caseCookies, deletedStepHeaders["cookie"] || isAI), stepCookies, bodyBytes, multipartFields) {
			rep.requestHarvestIncomplete = true
		}
	}
	guard.emit(r, red, rep)
	recHeaders := maps.Clone(headers)
	if recHeaders == nil {
		recHeaders = make(map[string]string)
	}
	if isAI && (red == nil || red.IsOff()) {
		tmpRep := StepReport{AIJudge: true, Request: &RequestRecord{Headers: recHeaders}}
		scrubAIStepReportIfRedactOff(aiProv.APIKey, &tmpRep)
	}
	var reqBodySHA256 string
	if len(bodyBytes) > 0 {
		sum := sha256.Sum256(bodyBytes)
		reqBodySHA256 = hex.EncodeToString(sum[:])
	}
	if red.harvestOutgoingRequestSecrets(fullURL, headers, multipartFields, bodyBytes) {
		rep.requestHarvestIncomplete = true
	}
	bodyForStore := displayBody
	if !red.IsOff() && bodyForStore != "" {
		bodyForStore = red.RedactBody(bodyForStore, headerValueCI(headers, "Content-Type"))
	}
	storedReqBody, reqBodyTrunc := truncateUTF8ReportBody(bodyForStore, len(bodyBytes), reqBodySHA256, limits.effectiveBodyBytes())
	rep.Request = &RequestRecord{
		ReqID:           newGUID32(),
		Method:          sp.method,
		URL:             fullURL,
		Headers:         recHeaders,
		Body:            storedReqBody,
		BodyBytes:       len(bodyBytes),
		BodySHA256:      reqBodySHA256,
		BodyTruncated:   reqBodyTrunc,
		MultipartCurl:   multipartCurl,
		MultipartFields: multipartFields,
	}

	timeout := cfg.requestTimeout()
	if sp.timeout > 0 {
		timeout = sp.timeout
	} else if isAI && !cfg.hasExplicitTimeout() && timeout < defaultAIStepTimeout {
		timeout = defaultAIStepTimeout
	}
	var sessionJar http.CookieJar
	var activeJar http.CookieJar
	suppressInheritedCookies := deletedStepHeaders["cookie"] || isAI
	effectiveCaseCookies := caseCookies
	if suppressInheritedCookies {
		effectiveCaseCookies = nil
	}
	if !isAI && cfg.cookieJarEnabled() && scope.cookieJar != nil {
		sessionJar = scope.cookieJar
		if suppressInheritedCookies && len(stepCookies) == 0 {
			activeJar = &suppressOutgoingCookiesJar{base: scope.cookieJar}
		} else if suppressInheritedCookies || len(effectiveCaseCookies) > 0 || len(stepCookies) > 0 {
			activeJar = &overlayCookieJar{
				base:         scope.cookieJar,
				suppressBase: suppressInheritedCookies,
				originScheme: originScheme,
				originHost:   originHost,
				defaults:     effectiveCaseCookies,
				overrides:    stepCookies,
			}
		} else {
			activeJar = scope.cookieJar
		}
	}
	followRedirects := !isAI
	if !isAI && cfg.FollowRedirects != nil {
		followRedirects = *cfg.FollowRedirects
	}
	if sp.followRedirects != nil {
		followRedirects = *sp.followRedirects
	}
	preserveRedirectHeaders := false
	if cfg.PreserveRedirectHeaders != nil {
		preserveRedirectHeaders = *cfg.PreserveRedirectHeaders
	}
	if sp.preserveRedirectHeaders != nil {
		preserveRedirectHeaders = *sp.preserveRedirectHeaders
	}
	effectiveProxy := r.proxyURL
	if strings.TrimSpace(cfg.ProxyURL) != "" {
		effectiveProxy = strings.TrimSpace(cfg.ProxyURL)
	}
	var staticCookies []*http.Cookie
	if activeJar == nil && (len(effectiveCaseCookies) > 0 || len(stepCookies) > 0) {
		staticCookies = mergeCookieMaps(effectiveCaseCookies, stepCookies)
	}
	hasExplicitHeaderCookie := len(staticCookies) > 0 || (hasHeaderCI(headers, "Cookie") && (activeJar == nil || explicitStepHeaders["cookie"] || hasHeaderCI(caseHeaders, "Cookie")))

	var (
		attemptRedirects    []RedirectHop
		attemptLandedMethod string
		attemptLandedURL    string
	)
	client, cleanupConn, cErr := r.buildStepHTTPClientWithHarvest(pool, timeout, cfg.verifySSL(), effectiveProxy, sp.freshConn, activeJar, isAI, followRedirects, preserveRedirectHeaders, red, scope, harvestStepSecrets, originScheme, originHost, hasExplicitHeaderCookie, &attemptRedirects, &attemptLandedMethod, &attemptLandedURL)
	if cErr != nil {
		return nil, nil, cErr
	}
	defer cleanupConn()

	baseRequestSnapshot := *rep.Request
	baseRequestHeaders := maps.Clone(rep.Request.Headers)

	doOnce := func(execCtx context.Context) (*HTTPResponse, error) {
		// Restore clean outgoing RequestRecord snapshot before each HTTP exchange.
		reqCopy := baseRequestSnapshot
		reqCopy.ReqID = newGUID32()
		reqCopy.Headers = maps.Clone(baseRequestHeaders)
		if reqCopy.Headers == nil {
			reqCopy.Headers = make(map[string]string)
		}
		rep.Request = &reqCopy
		rep.Response = nil
		rep.Attempts = nil
		rep.Redirects = nil

		var (
			httpResp       *http.Response
			reqErr         error
			t0             time.Time
			stages         StageDurationsRecord
			gotTTFB        time.Time
			attemptLogs    []AttemptRecord
			lastWrote      bool
			lastWriteState httpWriteState
			attemptStop    context.CancelFunc
			attemptCtx     context.Context
		)
		maxRetries := cfg.Retries
		if r.platformMode && maxRetries > 0 {
			r.logf("  [WARN] platform mode enforces automaticRetries=0 (ignoring configured retries=%d)\n", maxRetries)
			maxRetries = 0
		}
		attempts := maxRetries + 1
		baseBackoff := cfg.effectiveRetryBackoff()
		for attempt := 0; attempt < attempts; attempt++ {
			if attempt > 0 && baseBackoff > 0 {
				if err := sleepRetryBackoffCtx(execCtx, attempt-1, baseBackoff); err != nil {
					reqErr = err
					break
				}
			}
			if ctxErr := classifyContextErr(execCtx); ctxErr != nil {
				reqErr = ctxErr
				break
			}
			attemptRedirects = nil
			attemptLandedMethod = ""
			attemptLandedURL = ""
			var (
				traceMu        sync.Mutex
				dnsStart       time.Time
				connStart      time.Time
				tlsStart       time.Time
				writeStart     time.Time
				gotFirst       time.Time
				wrote          bool
				gotConn        bool
				preWriteFailed bool
				attemptStages  StageDurationsRecord
			)
			trace := &httptrace.ClientTrace{
				GotConn: func(info httptrace.GotConnInfo) {
					traceMu.Lock()
					gotConn = true
					preWriteFailed = false
					attemptStages.Reused = info.Reused
					traceMu.Unlock()
				},
				DNSStart: func(_ httptrace.DNSStartInfo) {
					traceMu.Lock()
					dnsStart = time.Now()
					traceMu.Unlock()
				},
				DNSDone: func(info httptrace.DNSDoneInfo) {
					traceMu.Lock()
					if !dnsStart.IsZero() {
						attemptStages.DNS = nonNegMs(time.Since(dnsStart))
					}
					if info.Err != nil {
						preWriteFailed = true
					}
					traceMu.Unlock()
				},
				ConnectStart: func(_, _ string) {
					traceMu.Lock()
					connStart = time.Now()
					traceMu.Unlock()
				},
				ConnectDone: func(_, _ string, err error) {
					traceMu.Lock()
					if !connStart.IsZero() {
						attemptStages.Connect = nonNegMs(time.Since(connStart))
					}
					if err != nil {
						preWriteFailed = true
					}
					traceMu.Unlock()
				},
				TLSHandshakeStart: func() {
					traceMu.Lock()
					tlsStart = time.Now()
					traceMu.Unlock()
				},
				TLSHandshakeDone: func(_ tls.ConnectionState, err error) {
					traceMu.Lock()
					if !tlsStart.IsZero() {
						attemptStages.TLS = nonNegMs(time.Since(tlsStart))
					}
					if err != nil {
						preWriteFailed = true
					}
					traceMu.Unlock()
				},
				WroteHeaders: func() {
					traceMu.Lock()
					wrote = true
					writeStart = time.Now()
					traceMu.Unlock()
				},
				WroteRequest: func(_ httptrace.WroteRequestInfo) {
					traceMu.Lock()
					wrote = true
					if !writeStart.IsZero() {
						attemptStages.Write = nonNegMs(time.Since(writeStart))
					}
					traceMu.Unlock()
				},
				GotFirstResponseByte: func() {
					traceMu.Lock()
					gotFirst = time.Now()
					traceMu.Unlock()
				},
			}
			reqCtx, cancelAttempt := context.WithTimeout(execCtx, timeout)
			var bodyRead atomic.Bool
			var reqBody io.Reader
			if len(bodyBytes) > 0 {
				reqBody = &observedBytesReader{r: bytes.NewReader(bodyBytes), read: &bodyRead}
			}
			req, err := http.NewRequestWithContext(httptrace.WithClientTrace(reqCtx, trace), sp.method, fullURL, reqBody)
			if err != nil {
				cancelAttempt()
				return nil, newFoxErrf(ErrConfig, sp.name, "step %q build request: %w", sp.name, err)
			}
			if len(bodyBytes) > 0 {
				req.ContentLength = int64(len(bodyBytes))
				req.GetBody = func() (io.ReadCloser, error) {
					return io.NopCloser(&observedBytesReader{r: bytes.NewReader(bodyBytes), read: &bodyRead}), nil
				}
			}
			for k, v := range headers {
				if activeJar != nil && strings.EqualFold(k, "Cookie") && !explicitStepHeaders["cookie"] && !hasHeaderCI(caseHeaders, "Cookie") {
					continue
				}
				req.Header.Set(k, v)
			}
			if len(staticCookies) > 0 {
				for _, c := range staticCookies {
					req.AddCookie(c)
				}
			}
			if cookieHdr := req.Header.Get("Cookie"); cookieHdr != "" {
				rep.Request.Headers["Cookie"] = cookieHdr
			} else if activeJar != nil && parsedReqURL != nil {
				delete(rep.Request.Headers, "Cookie")
				if outgoing := activeJar.Cookies(parsedReqURL); len(outgoing) > 0 {
					rep.Request.Headers["Cookie"] = formatCookieHeader(outgoing)
				}
			}
			t0 = time.Now()
			rep.Request.SubmittedAtMs = t0.UnixMilli()
			httpResp, reqErr = client.Do(req)
			attemptCtx = reqCtx
			if reqErr != nil && reqCtx.Err() != nil {
				reqErr = reqCtx.Err()
			}
			attemptDur := nonNegMs(time.Since(t0))
			traceMu.Lock()
			attemptWrote := wrote
			attemptGotConn := gotConn
			attemptPreWriteFailed := preWriteFailed
			gotTTFB = gotFirst
			stages = attemptStages
			traceMu.Unlock()
			if len(bodyBytes) > 0 && bodyRead.Load() {
				attemptWrote = true
			}
			attemptWriteState := httpWriteUnknown
			if attemptWrote {
				attemptWriteState = httpWriteSent
			} else if attemptPreWriteFailed && !attemptGotConn {
				attemptWriteState = httpWriteConfirmedNotSent
			}
			lastWrote = attemptWrote
			lastWriteState = attemptWriteState
			recAttempt := AttemptRecord{
				Attempt:    attempt + 1,
				Wrote:      attemptWrote,
				DurationMs: attemptDur,
			}
			if reqErr != nil {
				cancelAttempt()
				recAttempt.Error = sanitizeTransportError(red, reqErr).Error()
			} else {
				attemptStop = cancelAttempt
			}
			attemptLogs = append(attemptLogs, recAttempt)
			if reqErr == nil {
				break
			}
			if execCtx.Err() != nil {
				break
			}
			if attempt+1 < attempts && !canRetryHTTPRequest(sp.method, sp.idempotent, attemptWriteState) {
				reason := "request write state unknown"
				if attemptWriteState == httpWriteSent {
					reason = "request already written to wire"
				}
				reqErr = fmt.Errorf("结果未知，按规则不重放 (%s): %w", reason, sanitizeTransportError(red, reqErr))
				break
			}
		}
		if attemptStop != nil {
			defer attemptStop()
		}
		if len(attemptLogs) > 1 {
			rep.Attempts = attemptLogs
		}
		if len(attemptRedirects) > 0 {
			rep.Redirects = attemptRedirects
		}
		rep.Request.Wrote = lastWrote
		if reqErr != nil {
			if lastWriteState == httpWriteSent || (lastWriteState == httpWriteUnknown && !isSafeHTTPMethod(sp.method)) {
				rep.Request.WriteUncertain = true
			}
			if ctxErr := classifyLoopContextErr(execCtx, ctx, sp.name); ctxErr != nil {
				return nil, ctxErr
			}
			kind := classifyTransportOrContextKind(ctx, reqErr)
			return nil, newFoxErrf(kind, sp.name, "step %q http %s %s: %w", sp.name, sp.method, red.RedactURL(fullURL), sanitizeTransportError(red, reqErr))
		}
		rep.Request.Wrote = true
		defer httpResp.Body.Close()

		maxRespBytes := limits.effectiveMaxResponseBytes()
		limited := io.LimitReader(httpResp.Body, maxRespBytes+1)
		respBody, err := io.ReadAll(limited)
		if sp.loop != nil || err != nil {
			if ctxErr := classifyLoopContextErr(execCtx, ctx, sp.name); ctxErr != nil {
				return nil, ctxErr
			}
		}
		if errors.Is(attemptCtx.Err(), context.DeadlineExceeded) {
			err = attemptCtx.Err()
		}
		if err != nil {
			kind := classifyTransportOrContextKind(ctx, err)
			return nil, newFoxErrf(kind, sp.name, "step %q read response body: %w", sp.name, sanitizeTransportError(red, err))
		}
		respTruncated := false
		totalRespSize := len(respBody)
		if int64(len(respBody)) > maxRespBytes {
			respTruncated = true
			drained, _ := io.CopyN(io.Discard, httpResp.Body, 1<<20)
			totalRespSize = int(maxRespBytes + 1 + drained)
			respBody = respBody[:maxRespBytes]
		}
		respSum := sha256.Sum256(respBody)
		respSHA256 := hex.EncodeToString(respSum[:])

		reqDur := time.Since(t0)
		stages.Total = nonNegMs(reqDur)
		if !gotTTFB.IsZero() {
			stages.TTFB = nonNegMs(gotTTFB.Sub(t0))
			stages.Read = nonNegMs(time.Since(gotTTFB))
		} else {
			stages.TTFB = stages.Total
		}

		observedCookies := collectObservedCookies(httpResp, sessionJar)
		for _, cv := range observedCookies {
			red.TrackSecret(cv)
		}
		red.harvestHTTPResponseHeaderSecrets(httpResp)
		var aiThExpr any
		var hasAIThExpr bool
		for _, vRule := range sp.validators {
			if vRule.kind == assertAIScore {
				aiThExpr = vRule.expected
				hasAIThExpr = true
				break
			}
		}
		curResp := &HTTPResponse{
			StatusCode:         httpResp.StatusCode,
			Proto:              httpResp.Proto,
			Headers:            httpResp.Header.Clone(),
			Cookies:            observedCookies,
			Body:               respBody,
			DurationMs:         stages.Total,
			aiThresholdExpr:    aiThExpr,
			hasAIThresholdExpr: hasAIThExpr,
			scope:              scope,
		}
		if r.updateSchemas || !red.IsOff() || (scope != nil && scope.hasSchemaDrift) {
			recordResponseSchemaSecrets(red, scope, curResp)
		}
		rep.Request.Protocol = httpResp.Proto
		if len(attemptRedirects) > 0 {
			landedMethod := attemptLandedMethod
			landedURL := attemptLandedURL
			if httpResp.Request != nil {
				if httpResp.Request.Method != "" {
					landedMethod = httpResp.Request.Method
				}
				if httpResp.Request.URL != nil {
					landedURL = httpResp.Request.URL.String()
				}
				landedHeaders := make(map[string]string, len(httpResp.Request.Header))
				for hk, hvals := range httpResp.Request.Header {
					if strings.EqualFold(hk, "Cookie") {
						landedHeaders[hk] = strings.Join(hvals, "; ")
					} else {
						landedHeaders[hk] = strings.Join(hvals, ", ")
					}
				}
				rep.Request.Headers = landedHeaders
				if isAI && (red == nil || red.IsOff()) {
					tmpRep := StepReport{AIJudge: true, Request: &RequestRecord{Headers: rep.Request.Headers}}
					scrubAIStepReportIfRedactOff(aiProv.APIKey, &tmpRep)
				}
			}
			if landedMethod != "" {
				rep.Request.Method = landedMethod
			}
			if landedURL != "" {
				rep.Request.URL = landedURL
			}
			var bodyDropped bool
			if httpResp.Request != nil {
				bodyDropped = httpResp.Request.Body == nil || httpResp.Request.Body == http.NoBody
			} else {
				bodyDropped = !strings.EqualFold(sp.method, rep.Request.Method) &&
					(strings.EqualFold(rep.Request.Method, http.MethodGet) || strings.EqualFold(rep.Request.Method, http.MethodHead))
			}
			if bodyDropped {
				rep.Request.Body = ""
				rep.Request.BodyBytes = 0
				rep.Request.BodySHA256 = ""
				rep.Request.BodyTruncated = false
				rep.Request.MultipartCurl = nil
				rep.Request.MultipartFields = nil
				if httpResp.Request == nil {
					for hk := range rep.Request.Headers {
						if strings.EqualFold(hk, "Content-Type") || strings.EqualFold(hk, "Content-Length") {
							delete(rep.Request.Headers, hk)
						}
					}
				}
			}
		}
		storedRespBody, respEncoding, respDisplayTrunc := formatStoredResponseBody(respBody, totalRespSize, respTruncated, curResp.Headers.Get("Content-Type"), respSHA256, limits.effectiveBodyBytes(), red)
		rep.Response = &ResponseRecord{
			StatusCode:       curResp.StatusCode,
			Proto:            curResp.Proto,
			Headers:          curResp.Headers.Clone(),
			Body:             storedRespBody,
			Size:             totalRespSize,
			Truncated:        respTruncated,
			DisplayTruncated: respDisplayTrunc,
			SHA256:           respSHA256,
			Encoding:         respEncoding,
			DurationMs:       stages.Total,
			StageDurations:   &stages,
		}
		return curResp, nil
	}

	var resp *HTTPResponse
	if sp.loop == nil {
		resp, err = doOnce(ctx)
		if err != nil {
			return nil, nil, err
		}
	} else {
		lp := sp.loop
		if err := validateLoopPolicy(sp.name, lp); err != nil {
			rep.Request = nil
			return nil, nil, err
		}
		loopCtx := ctx
		var cancelLoop context.CancelFunc
		if lp.TotalTimeout > 0 {
			loopCtx, cancelLoop = context.WithTimeout(ctx, lp.TotalTimeout)
			defer cancelLoop()
		}
		nextWait := lp.resolveInitialWait(scope)
		for iter := 1; iter <= lp.MaxAttempts; iter++ {
			if nextWait > 0 {
				if err := sleepWithLoopContext(loopCtx, ctx, nextWait, sp.name); err != nil {
					if rep.LoopIterations == 0 {
						rep.Request = nil
					}
					return resp, nil, scrubError(red, err)
				}
			} else if err := classifyLoopContextErr(loopCtx, ctx, sp.name); err != nil {
				if rep.LoopIterations == 0 {
					rep.Request = nil
				}
				return resp, nil, scrubError(red, err)
			}

			if iter > 1 {
				rep.LoopExchanges = append(rep.LoopExchanges, LoopExchangeRecord{
					Iteration: iter - 1, Request: rep.Request, Response: rep.Response,
					Attempts: rep.Attempts, Redirects: rep.Redirects,
					requestHarvestIncomplete: rep.requestHarvestIncomplete,
				})
			}
			curResp, exErr := doOnce(loopCtx)
			rep.LoopIterations = iter
			if ctxErr := classifyLoopContextErr(loopCtx, ctx, sp.name); ctxErr != nil {
				return curResp, nil, ctxErr
			}
			if exErr != nil {
				return curResp, nil, exErr
			}
			resp = curResp

			// Evaluate explicit FailWhen before BreakWhen so failure redlines always take precedence.
			if lp.FailWhen != nil {
				matchedFail, failDetail, fErr := invokeLoopConditionSafe(sp.name, "fail", lp.FailWhen, resp)
				if ctxErr := classifyLoopContextErr(loopCtx, ctx, sp.name); ctxErr != nil {
					return resp, nil, ctxErr
				}
				if fErr != nil {
					return resp, nil, scrubError(red, fErr)
				}
				if matchedFail {
					safeFail := red.redactKeyValLabels(failDetail)
					r.logRedactedf(red, "    [LOOP %d/%d] %s -> fail (%s)\n", iter, lp.MaxAttempts, sp.name, safeFail)
					return resp, nil, scrubError(red, newFoxErrf(ErrAssertion, sp.name, "step %q loop aborted on iteration %d/%d: fail condition matched (%s)", sp.name, iter, lp.MaxAttempts, safeFail))
				}
			}

			matchedBreak, breakDetail, bErr := invokeLoopConditionSafe(sp.name, "break", lp.BreakWhen, resp)
			if ctxErr := classifyLoopContextErr(loopCtx, ctx, sp.name); ctxErr != nil {
				return resp, nil, ctxErr
			}
			if bErr != nil {
				return resp, nil, scrubError(red, bErr)
			}
			safeBreak := red.redactKeyValLabels(breakDetail)
			if matchedBreak {
				r.logRedactedf(red, "    [LOOP %d/%d] %s -> break (%s)\n", iter, lp.MaxAttempts, sp.name, safeBreak)
				break
			}

			if iter == lp.MaxAttempts {
				r.logRedactedf(red, "    [LOOP %d/%d] %s -> exhausted (%s)\n", iter, lp.MaxAttempts, sp.name, safeBreak)
				return resp, nil, scrubError(red, newFoxErrf(ErrTimeout, sp.name, "step %q loop exceeded %d attempts without matching break condition (%s)", sp.name, lp.MaxAttempts, safeBreak))
			}

			nextWait = lp.resolveNextWait(resp)
			r.logRedactedf(red, "    [LOOP %d/%d] %s -> continue (%s, wait=%s)\n", iter, lp.MaxAttempts, sp.name, safeBreak, nextWait)
		}
	}

	loggedStepURL := red.RedactURL(fullURL)
	if isAI && (red == nil || red.IsOff()) {
		loggedStepURL = scrubAISecretText(aiProv.APIKey, loggedStepURL)
	}
	r.logRedactedf(red, "  [STEP] %s -> %s %s (%d, %dms)\n", sp.name, sp.method, loggedStepURL, resp.StatusCode, resp.DurationMs)

	// Stage extracted variables in a dedicated stagedSession overlay (checked
	// AFTER scope.step and BEFORE scope.session) so:
	//  1. Step-local vars and step parameter rows keep higher precedence than
	//     extractions (preventing AssertEqual("$.id", "$id") tautologies).
	//  2. Same-step assertions on newly extracted vars can still read them.
	//  3. Failed rows under ContinueOnError never pollute scope.session.
	var extractErr error
	stagedExtracts := make([]stagedExtract, 0, len(sp.extractions))
	prevStaged := scope.stagedSession
	if len(sp.extractions) > 0 {
		scope.stagedSession = make(map[string]any, len(sp.extractions))
		defer func() { scope.stagedSession = prevStaged }()
	}
	rules := sp.extractions
	if isAI {
		rules = orderAIExtractions(rules)
	}
	for _, rule := range rules {
		val, typ, err := evaluateExtraction(rule, resp)
		if rule.optional && errors.Is(err, errExtractNotFound) && rule.varName != "" {
			def := any("")
			if rule.hasDefault {
				def = deepCloneValue(rule.defaultVal)
			}
			val = def
			typ = valueTypeName(def)
			err = nil
		}
		rec := ExtractionRecord{Name: rule.varName, Expr: rule.expr, Type: typ, Value: val}
		if err != nil {
			rec.Error = err.Error()
			if extractErr == nil {
				extractErr = newFoxErrf(ErrExtract, sp.name, "step %q extract %q (%s): %w", sp.name, rule.varName, rule.expr, err)
			}
		} else {
			stagedExtracts = append(stagedExtracts, stagedExtract{name: rule.varName, val: val})
			scope.stagedSession[rule.varName] = val
			isSensExtract := red.IsSensitiveKey(rule.varName) || red.isSensitiveExtraction(rule.expr, rule.kind)
			if isSensExtract {
				red.TrackSecret(formatScalar(val))
			}
			loggedVal := fmt.Sprint(val)
			if !red.IsOff() && isSensExtract {
				loggedVal = red.MaskValue(formatScalar(val))
			} else if isAI && (red == nil || red.IsOff()) {
				loggedVal = scrubAISecretText(aiProv.APIKey, loggedVal)
			}
			r.logRedactedf(red, "    [EXTRACT] %s (%s) = %s\n", rule.varName, typ, loggedVal)
		}
		rep.Extractions = append(rep.Extractions, rec)
	}

	if isAI {
		if ev, parseErr := resp.parsedAIJudge(); parseErr == nil {
			th, hasTh := resp.effectiveAIPassThreshold()
			rep.AIScorecard = ev.toScorecardSummary(th, hasTh)
		} else if hasAIJSON && extractErr == nil {
			extractErr = newFoxErrf(ErrExtract, sp.name, "step %q AI judge response: %w", sp.name, parseErr)
		}
	}

	// Evaluate ALL assertions (never skip remaining assertions on first failure)
	var assertErr error
	var stagedSchemaUpdates []*stagedSchemaUpdate
	primaryAIAssertion := true
	for _, rule := range sp.validators {
		if rule.kind == assertAIScore && primaryAIAssertion {
			primaryAIAssertion = false
			// The first threshold drives both the extracted decision and the
			// report. Reuse that evaluation for the corresponding assertion.
			if th, ok := resp.effectiveAIPassThreshold(); ok {
				rule.expected = th
			}
		}
		var rec AssertionRecord
		if rule.kind == assertSchemaDrift {
			var driftWarns []string
			var stagedUpd *stagedSchemaUpdate
			rec, driftWarns, stagedUpd = r.evaluateSchemaDriftAssertion(rule, resp, scope, red)
			for _, w := range driftWarns {
				rep.Warnings = append(rep.Warnings, w)
				r.logRedactedf(red, "    [WARN] %s\n", w)
			}
			if stagedUpd != nil {
				stagedUpd.assertIdx = len(rep.Assertions)
				stagedSchemaUpdates = append(stagedSchemaUpdates, stagedUpd)
			}
		} else {
			rec = evaluateAssertion(rule, resp, scope)
		}
		loggedRec := rec
		red.RedactAssertionRecord(&loggedRec)
		if !red.IsOff() {
			rep.Assertions = append(rep.Assertions, loggedRec)
		} else {
			rep.Assertions = append(rep.Assertions, rec)
		}
		loggedActual := formatLogValue(loggedRec.Actual)
		loggedExpected := formatLogValue(loggedRec.Expected)
		if isAI && (red == nil || red.IsOff()) {
			loggedRec.Message = scrubAISecretText(aiProv.APIKey, loggedRec.Message)
			loggedActual = scrubAISecretText(aiProv.APIKey, loggedActual)
			loggedExpected = scrubAISecretText(aiProv.APIKey, loggedExpected)
		}
		status := "PASS"
		if !rec.Passed {
			status = "FAIL"
			if assertErr == nil {
				assertErr = newFoxErrf(ErrAssertion, "", "step %q assertion %q (%s) failed: %s", sp.name, loggedRec.Description, loggedRec.Field, loggedRec.Message)
			}
		}
		r.logRedactedf(red, "    [ASSERT %s] %s (%s): actual=%s expected=%s\n", status, loggedRec.Description, loggedRec.Field, loggedActual, loggedExpected)
	}
	for _, fn := range sp.customAsserts {
		recs, cErr := invokeCustomAssertSafe(sp.name, fn, resp)
		if cErr != nil {
			markStagedSchemaUpdatesSkipped(rep, stagedSchemaUpdates)
			return resp, stagedExtracts, scrubError(red, cErr)
		}
		for _, rec := range recs {
			if rec.Kind == "" {
				rec.Kind = "custom"
			}
			loggedRec := rec
			red.RedactAssertionRecord(&loggedRec)
			if !red.IsOff() {
				rep.Assertions = append(rep.Assertions, loggedRec)
			} else {
				rep.Assertions = append(rep.Assertions, rec)
			}
			cLoggedActual := formatLogValue(loggedRec.Actual)
			cLoggedExpected := formatLogValue(loggedRec.Expected)
			if isAI && (red == nil || red.IsOff()) {
				loggedRec.Message = scrubAISecretText(aiProv.APIKey, loggedRec.Message)
				cLoggedActual = scrubAISecretText(aiProv.APIKey, cLoggedActual)
				cLoggedExpected = scrubAISecretText(aiProv.APIKey, cLoggedExpected)
			}
			status := "PASS"
			if !rec.Passed {
				status = "FAIL"
				if assertErr == nil {
					assertErr = newFoxErrf(ErrAssertion, "", "step %q assertion %q (%s) failed: %s", sp.name, loggedRec.Description, loggedRec.Field, loggedRec.Message)
				}
			}
			r.logRedactedf(red, "    [ASSERT %s] %s (%s): actual=%s expected=%s\n", status, loggedRec.Description, loggedRec.Field, cLoggedActual, cLoggedExpected)
		}
	}

	if extractErr != nil {
		markStagedSchemaUpdatesSkipped(rep, stagedSchemaUpdates)
		return resp, stagedExtracts, scrubError(red, extractErr)
	}
	if assertErr != nil {
		markStagedSchemaUpdatesSkipped(rep, stagedSchemaUpdates)
		return resp, stagedExtracts, scrubError(red, assertErr)
	}
	if outSchemaUpdates != nil && len(stagedSchemaUpdates) > 0 {
		*outSchemaUpdates = append(*outSchemaUpdates, stagedSchemaUpdates...)
	}
	return resp, stagedExtracts, nil
}

func (r *Runner) buildStepHTTPClient(
	pool *transportPool,
	timeout time.Duration,
	verifySSL bool,
	proxyURL string,
	fresh bool,
	jar http.CookieJar,
	isAI bool,
	followRedirects bool,
	preserveRedirectHeaders bool,
	red *Redactor,
	originScheme string,
	originHost string,
	hasExplicitHeaderCookie bool,
	redirects *[]RedirectHop,
	landedMethod *string,
	landedURL *string,
) (*http.Client, func(), error) {
	return r.buildStepHTTPClientWithHarvest(pool, timeout, verifySSL, proxyURL, fresh, jar, isAI, followRedirects, preserveRedirectHeaders, red, nil, false, originScheme, originHost, hasExplicitHeaderCookie, redirects, landedMethod, landedURL)
}

func (r *Runner) buildStepHTTPClientWithHarvest(
	pool *transportPool,
	timeout time.Duration,
	verifySSL bool,
	proxyURL string,
	fresh bool,
	jar http.CookieJar,
	isAI bool,
	followRedirects bool,
	preserveRedirectHeaders bool,
	red *Redactor,
	scope *varScope,
	harvestSecrets bool,
	originScheme string,
	originHost string,
	hasExplicitHeaderCookie bool,
	redirects *[]RedirectHop,
	landedMethod *string,
	landedURL *string,
) (*http.Client, func(), error) {
	if isAI {
		verifySSL, proxyURL, preserveRedirectHeaders = true, "", false
	}
	makeCheckRedirect := func(origCheck func(*http.Request, []*http.Request) error) func(*http.Request, []*http.Request) error {
		return func(req *http.Request, via []*http.Request) error {
			// Always harvest secrets from the intermediate 3xx response (Set-Cookie,
			// Location query/userinfo/fragment, custom sensitive headers) BEFORE any
			// FollowRedirects(false), ErrUseLastResponse, max-hop, or AI guard return.
			if harvestSecrets {
				recordRedirectHopSchemaSecrets(red, scope, req.Response, nil)
			}
			if isAI && (!isSameOriginURL(req.URL, originScheme, originHost) || req.URL.User != nil) {
				return errors.New("blocked cross-origin or userinfo AI redirect")
			}
			if !followRedirects {
				return http.ErrUseLastResponse
			}
			if origCheck != nil {
				if err := origCheck(req, via); err != nil {
					return err
				}
			}
			if len(via) >= 10 {
				return errors.New("stopped after 10 redirects")
			}
			// 301/302/303 turned the request into a body-less GET/HEAD: drop the
			// body headers (fetch spec; net/http only does this itself from Go 1.25).
			stripDowngradedBodyHeaders(req, via)
			crossOrigin := !isSameOriginURL(req.URL, originScheme, originHost)
			if !crossOrigin {
				for _, hop := range via {
					if hop != nil && !isSameOriginURL(hop.URL, originScheme, originHost) {
						crossOrigin = true
						break
					}
				}
			}
			// A caller-provided CheckRedirect can also change the target.
			if isAI && (crossOrigin || req.URL.User != nil) {
				return errors.New("blocked cross-origin or userinfo AI redirect")
			}
			if crossOrigin {
				req.Header.Del("Referer")
				if !preserveRedirectHeaders {
					// Allowlist, not denylist: any custom header (X-Ticket,
					// X-Session, ...) may carry credentials, and extracted
					// values are only tracked for sensitive names or when
					// redaction is on. Jar cookies for the new host are
					// re-attached by net/http after CheckRedirect.
					for k := range req.Header {
						if !crossOriginRedirectSafeHeaders[http.CanonicalHeaderKey(k)] {
							delete(req.Header, k)
						}
					}
				} else if len(via) > 0 && via[0] != nil {
					// Go stdlib strips Authorization, Proxy-Authorization, and Cookie before
					// calling CheckRedirect on cross-host hops; restore them when explicitly opted in.
					for _, hKey := range []string{"Authorization", "Proxy-Authorization"} {
						if len(req.Header.Values(hKey)) == 0 {
							if origVals := via[0].Header.Values(hKey); len(origVals) > 0 {
								req.Header[hKey] = append([]string(nil), origVals...)
							}
						}
					}
					if hasExplicitHeaderCookie && len(req.Header.Values("Cookie")) == 0 {
						if origCookies := via[0].Header.Values("Cookie"); len(origCookies) > 0 {
							req.Header["Cookie"] = append([]string(nil), origCookies...)
						}
					}
				}
			}
			if harvestSecrets {
				recordRedirectHopSchemaSecrets(red, scope, req.Response, req)
			}
			if len(via) > 0 && req.Response != nil && redirects != nil {
				prev := via[len(via)-1]
				*redirects = append(*redirects, RedirectHop{
					StatusCode: req.Response.StatusCode,
					Method:     prev.Method,
					FromURL:    prev.URL.String(),
					ToURL:      req.URL.String(),
					ReqID:      newGUID32(),
				})
			}
			if landedMethod != nil && req.Method != "" {
				*landedMethod = req.Method
			}
			if landedURL != nil && req.URL != nil {
				*landedURL = req.URL.String()
			}
			return nil
		}
	}

	if r.httpClient != nil {
		cp := *r.httpClient
		if cp.Timeout == 0 {
			cp.Timeout = timeout
		}
		cp.Jar = jar
		cp.CheckRedirect = makeCheckRedirect(cp.CheckRedirect)
		return &cp, func() {}, nil
	}
	if pool == nil {
		pool = newTransportPool()
	}
	tr, cleanup, err := pool.get(verifySSL, proxyURL, fresh)
	if err != nil {
		return nil, func() {}, err
	}
	return &http.Client{
		Timeout:       timeout,
		Transport:     tr,
		Jar:           jar,
		CheckRedirect: makeCheckRedirect(nil),
	}, cleanup, nil
}

func classifyTransportOrContextKind(parentCtx context.Context, err error) ErrKind {
	if parentCtx != nil && errors.Is(parentCtx.Err(), context.Canceled) {
		return ErrCancelled
	}
	if errors.Is(err, context.Canceled) {
		return ErrCancelled
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return ErrTimeout
	}
	var netErr interface{ Timeout() bool }
	if errors.As(err, &netErr) && netErr.Timeout() {
		return ErrTimeout
	}
	return ErrTransport
}

func isBinaryContentType(contentType string) bool {
	ct := strings.ToLower(strings.TrimSpace(contentType))
	if idx := strings.IndexByte(ct, ';'); idx >= 0 {
		ct = strings.TrimSpace(ct[:idx])
	}
	switch {
	case strings.HasPrefix(ct, "image/") && ct != "image/svg+xml":
		return true
	case strings.HasPrefix(ct, "audio/"), strings.HasPrefix(ct, "video/"):
		return true
	case ct == "application/octet-stream", ct == "application/pdf", ct == "application/zip", ct == "application/gzip":
		return true
	default:
		return false
	}
}

func truncateUTF8ReportBody(body string, totalBytes int, shaHex string, maxBytes int) (string, bool) {
	if maxBytes <= 0 || len(body) <= maxBytes {
		return body, false
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(body[cut]) {
		cut--
	}
	return fmt.Sprintf("%s\n...[truncated, stored %d of %d bytes, sha256=%s]", body[:cut], cut, totalBytes, shaHex), true
}

func formatStoredResponseBody(raw []byte, totalSize int, captureTruncated bool, contentType, shaHex string, maxBytes int, red *Redactor) (body string, encoding string, displayTruncated bool) {
	if len(raw) == 0 {
		return "", "utf8", false
	}
	if totalSize < len(raw) {
		totalSize = len(raw)
	}
	safeCT := contentType
	if !red.IsOff() {
		safeCT = sanitizePlaceholderMediaType(contentType)
	}
	if isBinaryContentType(contentType) || !utf8.Valid(raw) {
		return fmt.Sprintf("[binary body: content-type=%q size=%d bytes sha256=%s]", safeCT, totalSize, shaHex), "binary_summary", false
	}
	text := string(raw)
	if !red.IsOff() {
		if captureTruncated {
			trimmed := strings.TrimSpace(text)
			ctLower := strings.ToLower(contentType)
			looksStructured := strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") ||
				strings.Contains(ctLower, "json") || strings.Contains(ctLower, "application/x-www-form-urlencoded")
			if looksStructured && !json.Valid([]byte(trimmed)) {
				return fmt.Sprintf("[redacted truncated body: content-type=%q captured=%d total=%d bytes sha256=%s]", safeCT, len(raw), totalSize, shaHex), "redacted_truncated", true
			}
		}
		text = red.RedactBody(text, contentType)
	}
	s, trunc := truncateUTF8ReportBody(text, totalSize, shaHex, maxBytes)
	return s, "utf8", trunc
}

func (r *Runner) clientFor(timeout time.Duration, verifySSL bool) *http.Client {
	if r.httpClient != nil {
		cp := *r.httpClient
		if cp.Timeout == 0 {
			cp.Timeout = timeout
		}
		return &cp
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if os.Getenv("FOX_USE_PROXY") != "1" {
		tr.Proxy = nil
	}
	tr.ForceAttemptHTTP2 = true
	tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: !verifySSL}
	return &http.Client{Timeout: timeout, Transport: tr}
}

type suppressOutgoingCookiesJar struct {
	base http.CookieJar
}

func (j *suppressOutgoingCookiesJar) SetCookies(u *url.URL, cookies []*http.Cookie) {
	if j.base != nil {
		j.base.SetCookies(u, cookies)
	}
}

func (j *suppressOutgoingCookiesJar) Cookies(_ *url.URL) []*http.Cookie {
	return nil
}

type observedBytesReader struct {
	r    *bytes.Reader
	read *atomic.Bool
}

func (o *observedBytesReader) Read(p []byte) (int, error) {
	n, err := o.r.Read(p)
	if n > 0 && o.read != nil {
		o.read.Store(true)
	}
	return n, err
}

// rowCookieJar reads the login baseline without writing back to it. The
// shadow jar uses the standard domain/path matching rules even for deletions
// and expired replacements, so a deleted login cookie cannot reappear.
type rowCookieJar struct {
	base          http.CookieJar
	local, shadow *cookiejar.Jar
}

func newRowCookieJar(base http.CookieJar) http.CookieJar {
	if base == nil {
		return nil
	}
	local, _ := cookiejar.New(nil)
	shadow, _ := cookiejar.New(nil)
	return &rowCookieJar{base: base, local: local, shadow: shadow}
}

func (j *rowCookieJar) SetCookies(u *url.URL, cookies []*http.Cookie) {
	j.local.SetCookies(u, cookies)
	markers := make([]*http.Cookie, 0, len(cookies))
	for _, c := range cookies {
		markers = append(markers, &http.Cookie{Name: c.Name, Domain: c.Domain, Path: c.Path})
	}
	j.shadow.SetCookies(u, markers)
}

func (j *rowCookieJar) Cookies(u *url.URL) []*http.Cookie {
	out := j.local.Cookies(u)
	shadowed := make(map[string]bool)
	for _, c := range j.shadow.Cookies(u) {
		shadowed[c.Name] = true
	}
	for _, c := range j.base.Cookies(u) {
		if !shadowed[c.Name] {
			out = append(out, c)
		}
	}
	return out
}

type overlayCookieJar struct {
	base         http.CookieJar
	suppressBase bool
	originScheme string
	originHost   string
	defaults     map[string]string
	overrides    map[string]string
}

func normalizeOriginHost(scheme, host string) string {
	h := strings.ToLower(strings.TrimSpace(host))
	switch strings.ToLower(scheme) {
	case "http":
		h = strings.TrimSuffix(h, ":80")
	case "https":
		h = strings.TrimSuffix(h, ":443")
	}
	return h
}

func isSameOriginURL(u *url.URL, originScheme, originHost string) bool {
	if u == nil || originHost == "" || originScheme == "" {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	return scheme == originScheme && normalizeOriginHost(scheme, u.Host) == originHost
}

func (j *overlayCookieJar) isSameOrigin(u *url.URL) bool {
	return isSameOriginURL(u, j.originScheme, j.originHost)
}

func (j *overlayCookieJar) SetCookies(u *url.URL, cookies []*http.Cookie) {
	if j.base != nil {
		j.base.SetCookies(u, cookies)
	}
}

func (j *overlayCookieJar) Cookies(u *url.URL) []*http.Cookie {
	var baseCookies []*http.Cookie
	if j.base != nil && !j.suppressBase {
		baseCookies = j.base.Cookies(u)
	}
	if !j.isSameOrigin(u) {
		return baseCookies
	}
	seen := make(map[string]bool, len(baseCookies)+len(j.defaults)+len(j.overrides))
	out := make([]*http.Cookie, 0, len(baseCookies)+len(j.defaults)+len(j.overrides))
	for _, c := range baseCookies {
		seen[c.Name] = true
		if ov, hasOv := j.overrides[c.Name]; hasOv {
			out = append(out, &http.Cookie{Name: c.Name, Value: ov})
		} else {
			out = append(out, c)
		}
	}
	if len(j.defaults) > 0 {
		defKeys := make([]string, 0, len(j.defaults))
		for k := range j.defaults {
			if !seen[k] {
				if _, hasOv := j.overrides[k]; !hasOv {
					defKeys = append(defKeys, k)
				}
			}
		}
		sort.Strings(defKeys)
		for _, k := range defKeys {
			seen[k] = true
			out = append(out, &http.Cookie{Name: k, Value: j.defaults[k]})
		}
	}
	if len(j.overrides) > 0 {
		ovKeys := make([]string, 0, len(j.overrides))
		for k := range j.overrides {
			if !seen[k] {
				ovKeys = append(ovKeys, k)
			}
		}
		sort.Strings(ovKeys)
		for _, k := range ovKeys {
			seen[k] = true
			out = append(out, &http.Cookie{Name: k, Value: j.overrides[k]})
		}
	}
	return out
}

func mergeCookieMaps(defaults, overrides map[string]string) []*http.Cookie {
	merged := make(map[string]string, len(defaults)+len(overrides))
	for k, v := range defaults {
		merged[k] = v
	}
	for k, v := range overrides {
		merged[k] = v
	}
	keys := make([]string, 0, len(merged))
	for k := range merged {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]*http.Cookie, 0, len(keys))
	for _, k := range keys {
		out = append(out, &http.Cookie{Name: k, Value: merged[k]})
	}
	return out
}

func formatCookieHeader(cookies []*http.Cookie) string {
	parts := make([]string, 0, len(cookies))
	for _, c := range cookies {
		parts = append(parts, c.Name+"="+c.Value)
	}
	return strings.Join(parts, "; ")
}

func collectObservedCookies(httpResp *http.Response, jar http.CookieJar) map[string]string {
	out := make(map[string]string)
	if jar != nil && httpResp != nil && httpResp.Request != nil && httpResp.Request.URL != nil {
		for _, c := range jar.Cookies(httpResp.Request.URL) {
			out[c.Name] = c.Value
		}
	}
	if httpResp != nil {
		for _, c := range httpResp.Cookies() {
			if c.MaxAge < 0 || (!c.Expires.IsZero() && c.Expires.Before(time.Now().Add(-time.Second))) {
				delete(out, c.Name)
				continue
			}
			out[c.Name] = c.Value
		}
	}
	return out
}

func resolveRequestURL(baseURL, rawPath string, params map[string]any, scope *varScope) (string, error) {
	scope.guard.url(rawPath)
	evPath, err := scope.evalString(rawPath)
	if err != nil {
		return "", fmt.Errorf("resolve url %q: %w", rawPath, err)
	}
	var target string
	lower := strings.ToLower(evPath)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		target = evPath
	} else {
		if baseURL == "" {
			return "", fmt.Errorf("relative url %q requires Config.SetBaseURL", evPath)
		}
		target = strings.TrimRight(baseURL, "/") + "/" + strings.TrimLeft(evPath, "/")
	}
	u, err := url.Parse(target)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", fmt.Errorf("invalid target url %q", target)
	}
	if len(params) > 0 {
		pKeys := make([]string, 0, len(params))
		for k := range params {
			pKeys = append(pKeys, k)
		}
		sort.Strings(pKeys)
		overrideVals := make(map[string][]string, len(params))
		for _, k := range pKeys {
			scope.guard.check("request query key", k, false)
			ev, err := scope.evalValueVisited(params[k], nil, "request query."+k)
			if err != nil {
				return "", fmt.Errorf("query param %q: %w", k, err)
			}
			switch list := ev.(type) {
			case []any:
				items := make([]string, 0, len(list))
				for _, item := range list {
					items = append(items, formatScalar(item))
				}
				overrideVals[k] = items
			case []string:
				overrideVals[k] = append([]string(nil), list...)
			default:
				overrideVals[k] = []string{formatScalar(ev)}
			}
		}

		// Preserve original query parameter order and raw percent-encoding (e.g. %20)
		// for untouched keys so order/encoding-sensitive signed URLs remain valid.
		var outSegs []string
		handled := make(map[string]bool, len(params))
		if u.RawQuery != "" {
			for _, rawSeg := range strings.Split(u.RawQuery, "&") {
				if rawSeg == "" {
					continue
				}
				rawK, _, _ := strings.Cut(rawSeg, "=")
				key, uErr := url.QueryUnescape(rawK)
				if uErr != nil {
					key = rawK
				}
				newVals, overridden := overrideVals[key]
				if !overridden {
					outSegs = append(outSegs, rawSeg)
					continue
				}
				if handled[key] {
					continue
				}
				handled[key] = true
				encKey := url.QueryEscape(key)
				for _, v := range newVals {
					outSegs = append(outSegs, encKey+"="+url.QueryEscape(v))
				}
			}
		}
		for _, k := range pKeys {
			if handled[k] {
				continue
			}
			encKey := url.QueryEscape(k)
			for _, v := range overrideVals[k] {
				outSegs = append(outSegs, encKey+"="+url.QueryEscape(v))
			}
		}
		u.RawQuery = strings.Join(outSegs, "&")
	}
	return u.String(), nil
}

func (r *Runner) logRedactedf(red *Redactor, format string, args ...any) {
	r.logf("%s", red.scrubLogText(fmt.Sprintf(format, args...)))
}

func (r *Runner) logf(format string, args ...any) {
	if r.t != nil && r.output == os.Stdout {
		r.t.Logf(strings.TrimRight(format, "\n"), args...)
		return
	}
	if r.output != nil {
		if r.outMu != nil {
			r.outMu.Lock()
			defer r.outMu.Unlock()
		}
		fmt.Fprintf(r.output, format, args...)
	}
}

func cloneJSONValue(v any) any {
	return deepCloneValue(v)
}

func hasHeaderCI(headers map[string]string, target string) bool {
	for k := range headers {
		if strings.EqualFold(k, target) {
			return true
		}
	}
	return false
}

func setHeaderCI(headers map[string]string, canonicalKey, val string) {
	for k := range headers {
		if strings.EqualFold(k, canonicalKey) && k != canonicalKey {
			delete(headers, k)
		}
	}
	headers[canonicalKey] = val
}

func deleteHeaderCI(headers map[string]string, target string) {
	for k := range headers {
		if strings.EqualFold(k, target) {
			delete(headers, k)
		}
	}
}

func isScalarHeaderVal(v any) bool {
	switch v.(type) {
	case string, bool,
		int, int8, int16, int32, int64,
		uint, uint8, uint16, uint32, uint64,
		float32, float64, json.Number:
		return true
	default:
		return false
	}
}

func isRawJSONLookupExpr(expr string) bool {
	t := strings.TrimSpace(expr)
	return strings.HasPrefix(t, "$.") || strings.HasPrefix(t, "$[") ||
		strings.HasPrefix(t, "${JSON(") || strings.HasPrefix(t, "${DATA(")
}

func resolveStepHeaders(sp *stepSpec, caseHeaders map[string]string, scope *varScope) (map[string]string, map[string]bool, map[string]bool, error) {
	headers := make(map[string]string, len(caseHeaders)+len(sp.headerOps))
	caseKeys := make([]string, 0, len(caseHeaders))
	for k := range caseHeaders {
		caseKeys = append(caseKeys, k)
	}
	sort.Strings(caseKeys)
	for _, k := range caseKeys {
		setHeaderCI(headers, k, caseHeaders[k])
	}

	explicitStepHeaders := make(map[string]bool)
	deletedStepHeaders := make(map[string]bool)

	applyHeaderValue := func(k string, rawVal any, evalStrings bool) error {
		k = strings.TrimSpace(k)
		if k == "" {
			return newFoxErrf(ErrConfig, sp.name, "step %q: header name must not be empty", sp.name)
		}
		lk := strings.ToLower(k)
		if rawVal == nil {
			deleteHeaderCI(headers, k)
			delete(explicitStepHeaders, lk)
			deletedStepHeaders[lk] = true
			return nil
		}
		var resolved string
		switch v := rawVal.(type) {
		case string:
			if evalStrings {
				scope.guard.check("request header."+k, v, true)
				ev, err := scope.evalString(v)
				if err != nil {
					return fmt.Errorf("step %q header %q: %w", sp.name, k, err)
				}
				resolved = ev
			} else {
				resolved = v
			}
		default:
			if !isScalarHeaderVal(rawVal) {
				return newFoxErrf(ErrConfig, sp.name, "step %q header %q: unsupported value type %T (want string, scalar, or nil)", sp.name, k, rawVal)
			}
			resolved = formatScalar(rawVal)
		}
		setHeaderCI(headers, k, resolved)
		explicitStepHeaders[lk] = true
		delete(deletedStepHeaders, lk)
		return nil
	}

	applyHeaderMap := func(raw any, evalStrings bool) error {
		switch m := raw.(type) {
		case nil:
			return nil
		case map[string]string:
			keys := make([]string, 0, len(m))
			for k := range m {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				if err := applyHeaderValue(k, m[k], evalStrings); err != nil {
					return err
				}
			}
			return nil
		case map[string]any:
			keys := make([]string, 0, len(m))
			for k := range m {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				if err := applyHeaderValue(k, m[k], evalStrings); err != nil {
					return err
				}
			}
			return nil
		default:
			return newFoxErrf(ErrConfig, sp.name, "step %q WithHeaders: expected map[string]string, map[string]any, or variable resolving to map, got %T", sp.name, raw)
		}
	}

	for _, op := range sp.headerOps {
		switch op.kind {
		case headerOpSet:
			if err := applyHeaderValue(op.key, op.value, true); err != nil {
				return nil, nil, nil, err
			}
		case headerOpDelete:
			trimmedKey := strings.TrimSpace(op.key)
			lk := strings.ToLower(trimmedKey)
			if lk != "" {
				deleteHeaderCI(headers, trimmedKey)
				delete(explicitStepHeaders, lk)
				deletedStepHeaders[lk] = true
			}
		case headerOpPatch:
			raw := op.raw
			evalStrings := true
			if expr, isStr := raw.(string); isStr {
				trimmed := strings.TrimSpace(expr)
				if trimmed == "" {
					return nil, nil, nil, newFoxErrf(ErrConfig, sp.name, "step %q WithHeaders: header expression must not be empty", sp.name)
				}
				evaluated, err := scope.evalStringTyped(trimmed)
				if err != nil {
					return nil, nil, nil, fmt.Errorf("step %q headers expression %q: %w", sp.name, expr, err)
				}
				raw = evaluated
				// Avoid double-evaluating already-resolved variable values (which could
				// corrupt tokens containing `$` or allow template injection), while still
				// evaluating templates loaded from static JSON data files.
				evalStrings = isRawJSONLookupExpr(trimmed)
			}
			if err := applyHeaderMap(raw, evalStrings); err != nil {
				return nil, nil, nil, err
			}
		}
	}
	return headers, explicitStepHeaders, deletedStepHeaders, nil
}

func buildFormURLEncodedBody(fields map[string]any, scope *varScope) ([]byte, error) {
	if len(fields) == 0 {
		return nil, nil
	}
	vals := url.Values{}
	keys := make([]string, 0, len(fields))
	for k := range fields {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		scope.guard.check("request form key", k, false)
		ev, err := scope.evalValueVisited(fields[k], nil, "request form."+k)
		if err != nil {
			return nil, fmt.Errorf("field %q: %w", k, err)
		}
		switch list := ev.(type) {
		case []any:
			for _, item := range list {
				vals.Add(k, formatScalar(item))
			}
		case []string:
			for _, item := range list {
				vals.Add(k, item)
			}
		default:
			vals.Set(k, formatScalar(ev))
		}
	}
	return []byte(vals.Encode()), nil
}

var multipartQuoteReplacer = strings.NewReplacer("\\", "\\\\", `"`, "\\\"")

func escapeMultipartQuote(s string) string {
	return multipartQuoteReplacer.Replace(s)
}

func detectUploadMIME(fileName string, data []byte) string {
	switch strings.ToLower(filepath.Ext(fileName)) {
	case ".png":
		return "image/png"
	case ".jpg", ".jpeg":
		return "image/jpeg"
	case ".gif":
		return "image/gif"
	case ".webp":
		return "image/webp"
	case ".bmp":
		return "image/bmp"
	case ".svg":
		return "image/svg+xml"
	case ".pdf":
		return "application/pdf"
	case ".json":
		return "application/json"
	case ".csv":
		return "text/csv"
	case ".txt":
		return "text/plain; charset=utf-8"
	case ".zip":
		return "application/zip"
	}
	if ext := filepath.Ext(fileName); ext != "" {
		if byExt := mime.TypeByExtension(ext); byExt != "" {
			return byExt
		}
	}
	if len(data) > 0 {
		return http.DetectContentType(data)
	}
	return "application/octet-stream"
}

func summarizeRawBody(raw []byte, contentType, sourcePath string) string {
	if len(raw) == 0 {
		return ""
	}
	if utf8.Valid(raw) {
		return string(raw)
	}
	sum := sha256.Sum256(raw)
	if sourcePath != "" {
		return fmt.Sprintf("[binary body: source=%q content-type=%q size=%d bytes sha256=%s]", sourcePath, contentType, len(raw), hex.EncodeToString(sum[:]))
	}
	return fmt.Sprintf("[binary body: content-type=%q size=%d bytes sha256=%s]", contentType, len(raw), hex.EncodeToString(sum[:]))
}

const defaultMaxRequestFileBytes int64 = 64 * 1024 * 1024 // 64 MiB

func firstNonNilErr(errs ...error) error {
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}

func readFileWithLimit(path string, maxBytes int64) ([]byte, error) {
	return readFileWithLimitIn("", path, maxBytes)
}

// readFileWithLimitIn reads path through the workspace root (when allowedRoot is
// set) so the boundary check and the open happen atomically.
func readFileWithLimitIn(allowedRoot, path string, maxBytes int64) ([]byte, error) {
	if maxBytes < 0 {
		return nil, newFoxErrf(ErrConfig, "", "file %q exceeds remaining request body size limit", filepath.Base(path))
	}
	f, err := openInWorkspace(allowedRoot, path, os.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if info, statErr := f.Stat(); statErr == nil && info.Size() > maxBytes {
		return nil, newFoxErrf(ErrConfig, "", "file %q size %d bytes exceeds max allowed %d bytes", filepath.Base(path), info.Size(), maxBytes)
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > maxBytes {
		return nil, newFoxErrf(ErrConfig, "", "file %q exceeds max allowed %d bytes", filepath.Base(path), maxBytes)
	}
	return raw, nil
}

func buildMultipartRequestBody(sp *stepSpec, scope *varScope) (wireBytes []byte, summary string, contentType string, curlForms []string, fields []MultipartFieldRecord, err error) {
	var wireBuf bytes.Buffer
	mw := multipart.NewWriter(&wireBuf)
	var summaryLines []string
	var totalUploadBytes int64

	if len(sp.formFields) > 0 {
		keys := make([]string, 0, len(sp.formFields))
		for k := range sp.formFields {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			scope.guard.check("multipart field", k, true)
			evKey, err := scope.evalString(k)
			if err != nil {
				return nil, "", "", nil, nil, fmt.Errorf("form field key %q: %w", k, err)
			}
			evVal, err := scope.evalValueVisited(sp.formFields[k], nil, "multipart field."+k)
			if err != nil {
				return nil, "", "", nil, nil, fmt.Errorf("form field %q: %w", evKey, err)
			}
			writeTextField := func(valStr string) error {
				if err := mw.WriteField(evKey, valStr); err != nil {
					return err
				}
				summaryLines = append(summaryLines, fmt.Sprintf("-- field %q: %q", evKey, valStr))
				curlForms = append(curlForms, fmt.Sprintf("%s=%s", evKey, valStr))
				fields = append(fields, MultipartFieldRecord{
					Name:   evKey,
					Value:  valStr,
					IsFile: false,
				})
				return nil
			}
			switch list := evVal.(type) {
			case []any:
				for _, item := range list {
					if err := writeTextField(formatScalar(item)); err != nil {
						return nil, "", "", nil, nil, err
					}
				}
			case []string:
				for _, item := range list {
					if err := writeTextField(item); err != nil {
						return nil, "", "", nil, nil, err
					}
				}
			default:
				if err := writeTextField(formatScalar(evVal)); err != nil {
					return nil, "", "", nil, nil, err
				}
			}
		}
	}

	for idx, part := range sp.uploadParts {
		scope.guard.check("multipart field", part.Field, true)
		scope.guard.check("multipart filename", part.FileName, true)
		field, err := scope.evalString(strings.TrimSpace(part.Field))
		if err != nil {
			return nil, "", "", nil, nil, fmt.Errorf("upload part #%d field: %w", idx+1, err)
		}
		if field == "" {
			return nil, "", "", nil, nil, fmt.Errorf("upload part #%d requires non-empty field name", idx+1)
		}

		var (
			fileBytes       []byte
			wireFileName    string
			displayFileName string
			sourceLabel     string
			curlTarget      string
			relFilePath     string
		)
		if part.UseData {
			fileBytes = part.Data
			totalUploadBytes += int64(len(fileBytes))
			if totalUploadBytes > defaultMaxRequestFileBytes {
				return nil, "", "", nil, nil, newFoxErrf(ErrConfig, "", "upload part %q exceeds total max allowed %d bytes", field, defaultMaxRequestFileBytes)
			}
			wireFileName = strings.TrimSpace(part.FileName)
			if strings.Contains(wireFileName, "$") {
				wireFileName, err = scope.evalString(wireFileName)
				if err != nil {
					return nil, "", "", nil, nil, fmt.Errorf("upload part %q filename: %w", field, err)
				}
			}
			if wireFileName == "" {
				wireFileName = "upload.bin"
			}
			displayFileName = extractSafeBaseFileName(wireFileName)
			if displayFileName == "" {
				displayFileName = "upload.bin"
			}
			sourceLabel = "in-memory"
			relFilePath = displayFileName
			curlTarget = "@" + displayFileName
		} else {
			rawPath := strings.TrimSpace(part.FilePath)
			if rawPath == "" {
				return nil, "", "", nil, nil, fmt.Errorf("upload part %q requires file path or bytes", field)
			}
			expandedPath, err := scope.expandPathExpr(rawPath)
			if err != nil {
				return nil, "", "", nil, nil, fmt.Errorf("upload part %q expand path %q: %w", field, rawPath, err)
			}
			resolvedPath, err := scope.resolveAssetPath(expandedPath)
			if err != nil {
				return nil, "", "", nil, nil, fmt.Errorf("upload part %q resolve %q: %w", field, rawPath, err)
			}
			remaining := defaultMaxRequestFileBytes - totalUploadBytes
			if remaining < 0 {
				return nil, "", "", nil, nil, newFoxErrf(ErrConfig, "", "upload part %q exceeds total max allowed %d bytes", field, defaultMaxRequestFileBytes)
			}
			fileBytes, err = readFileWithLimitIn(scope.allowedRoot, resolvedPath, remaining)
			if err != nil {
				return nil, "", "", nil, nil, fmt.Errorf("upload part %q read %q: %w", field, resolvedPath, err)
			}
			totalUploadBytes += int64(len(fileBytes))
			wireFileName = strings.TrimSpace(part.FileName)
			if strings.Contains(wireFileName, "$") {
				wireFileName, err = scope.evalString(wireFileName)
				if err != nil {
					return nil, "", "", nil, nil, fmt.Errorf("upload part %q filename: %w", field, err)
				}
			}
			if wireFileName == "" {
				wireFileName = filepath.Base(resolvedPath)
			}
			displayFileName = safeReportUploadFileName(wireFileName, resolvedPath)
			// Never expose host absolute paths (Unix, Windows drive, or UNC) in reports / cURL commands.
			if filepath.IsAbs(expandedPath) || isCrossPlatformAbsPath(expandedPath) {
				relFilePath = safeReportUploadFileName("", expandedPath)
			} else {
				relFilePath = filepath.ToSlash(expandedPath)
			}
			sourceLabel = relFilePath
			curlTarget = "@" + relFilePath
		}

		partCT := strings.TrimSpace(part.ContentType)
		if strings.Contains(partCT, "$") {
			partCT, err = scope.evalString(partCT)
			if err != nil {
				return nil, "", "", nil, nil, fmt.Errorf("upload part %q content-type: %w", field, err)
			}
		}
		if partCT == "" {
			partCT = detectUploadMIME(wireFileName, fileBytes)
		}

		hdr := make(textproto.MIMEHeader)
		hdr.Set("Content-Disposition", fmt.Sprintf(`form-data; name="%s"; filename="%s"`, escapeMultipartQuote(field), escapeMultipartQuote(wireFileName)))
		hdr.Set("Content-Type", partCT)
		pw, err := mw.CreatePart(hdr)
		if err != nil {
			return nil, "", "", nil, nil, fmt.Errorf("upload part %q create part: %w", field, err)
		}
		if _, err := pw.Write(fileBytes); err != nil {
			return nil, "", "", nil, nil, fmt.Errorf("upload part %q write bytes: %w", field, err)
		}
		sum := sha256.Sum256(fileBytes)
		summaryLines = append(summaryLines, fmt.Sprintf(
			"-- file  %q: filename=%q content-type=%q size=%d bytes sha256=%s (source=%s)",
			field, displayFileName, partCT, len(fileBytes), hex.EncodeToString(sum[:]), sourceLabel,
		))
		curlForms = append(curlForms, fmt.Sprintf("%s=%s;type=%s", field, curlTarget, partCT))
		fields = append(fields, MultipartFieldRecord{
			Name:        field,
			FilePath:    relFilePath,
			FileName:    displayFileName,
			ContentType: partCT,
			IsFile:      true,
		})
	}

	if err := mw.Close(); err != nil {
		return nil, "", "", nil, nil, fmt.Errorf("close multipart writer: %w", err)
	}
	wireBytes = wireBuf.Bytes()
	contentType = mw.FormDataContentType()
	headerLine := fmt.Sprintf("[%s; wireBytes=%d]", contentType, len(wireBytes))
	summary = headerLine + "\n" + strings.Join(summaryLines, "\n")
	return wireBytes, summary, contentType, curlForms, fields, nil
}

type jsonPathSegment struct {
	key     string
	index   int
	isIndex bool
}

func parseJSONOverridePath(rawPath string) ([]jsonPathSegment, error) {
	p := strings.TrimSpace(rawPath)
	p = strings.TrimPrefix(p, "$.")
	p = strings.TrimPrefix(p, "$")
	p = strings.TrimPrefix(p, ".")
	if p == "" {
		return nil, fmt.Errorf("empty JSON field path")
	}
	var segs []jsonPathSegment
	for _, dotPart := range strings.Split(p, ".") {
		if dotPart == "" {
			continue
		}
		rem := dotPart
		for len(rem) > 0 {
			openIdx := strings.IndexByte(rem, '[')
			if openIdx < 0 {
				segs = append(segs, jsonPathSegment{key: rem})
				break
			}
			if openIdx > 0 {
				segs = append(segs, jsonPathSegment{key: rem[:openIdx]})
			}
			closeIdx := strings.IndexByte(rem[openIdx:], ']')
			if closeIdx < 0 {
				return nil, fmt.Errorf("unclosed bracket in JSON field path %q", rawPath)
			}
			idxStr := strings.TrimSpace(rem[openIdx+1 : openIdx+closeIdx])
			idx, err := strconv.Atoi(idxStr)
			if err != nil || idx < 0 || idx > 1024 {
				return nil, newFoxErrf(ErrConfig, "", "invalid or out-of-bounds array index [%s] (allowed 0..1024) in JSON field path %q", idxStr, rawPath)
			}
			segs = append(segs, jsonPathSegment{index: idx, isIndex: true})
			rem = rem[openIdx+closeIdx+1:]
		}
	}
	if len(segs) == 0 {
		return nil, fmt.Errorf("empty JSON field path %q", rawPath)
	}
	return segs, nil
}

func setJSONPathSegments(curr any, segs []jsonPathSegment, val any) (any, error) {
	if len(segs) == 0 {
		return val, nil
	}
	seg := segs[0]
	// Also treat numeric dot-segment (e.g. "detail_list.0.id") as index when curr is already an array.
	if !seg.isIndex {
		if _, isArr := curr.([]any); isArr {
			if idx, err := strconv.Atoi(seg.key); err == nil && idx >= 0 {
				if idx > 1024 {
					return nil, newFoxErrf(ErrConfig, "", "array index [%d] exceeds max allowed 1024", idx)
				}
				seg.isIndex = true
				seg.index = idx
			}
		}
	}
	if seg.isIndex {
		var arr []any
		if curr == nil {
			arr = make([]any, seg.index+1)
		} else {
			var ok bool
			arr, ok = curr.([]any)
			if !ok {
				return nil, fmt.Errorf("cannot index [%d] on non-array JSON value (%T)", seg.index, curr)
			}
		}
		if seg.index >= len(arr) {
			grown := make([]any, seg.index+1)
			copy(grown, arr)
			arr = grown
		}
		updated, err := setJSONPathSegments(arr[seg.index], segs[1:], val)
		if err != nil {
			return nil, err
		}
		arr[seg.index] = updated
		return arr, nil
	}
	var obj map[string]any
	if curr == nil {
		obj = make(map[string]any)
	} else {
		var ok bool
		obj, ok = curr.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("cannot set field %q on non-object JSON value (%T)", seg.key, curr)
		}
	}
	updated, err := setJSONPathSegments(obj[seg.key], segs[1:], val)
	if err != nil {
		return nil, err
	}
	obj[seg.key] = updated
	return obj, nil
}

func applyJSONOverrides(base any, overrides map[string]any) (any, error) {
	if _, ok := base.(map[string]any); !ok {
		return nil, fmt.Errorf("WithJSONField requires JSON object body")
	}
	keys := make([]string, 0, len(overrides))
	for k := range overrides {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	curr := base
	for _, dotPath := range keys {
		segs, err := parseJSONOverridePath(dotPath)
		if err != nil {
			return nil, err
		}
		rawVal := cloneJSONValue(overrides[dotPath])
		curr, err = setJSONPathSegments(curr, segs, rawVal)
		if err != nil {
			return nil, fmt.Errorf("path %q: %w", dotPath, err)
		}
	}
	return curr, nil
}

func formatLogValue(v any) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return fmt.Sprint(v)
	}
	return string(bytes.TrimRight(buf.Bytes(), "\n"))
}

func nonNegMs(d time.Duration) int64 {
	if ms := d.Milliseconds(); ms > 0 {
		return ms
	}
	return 0
}

type httpWriteState int

const (
	httpWriteUnknown httpWriteState = iota
	httpWriteConfirmedNotSent
	httpWriteSent
)

func isSafeHTTPMethod(method string) bool {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	default:
		return false
	}
}

func canRetryHTTPRequest(method string, idempotent bool, state httpWriteState) bool {
	if idempotent || isSafeHTTPMethod(method) {
		return true
	}
	return state == httpWriteConfirmedNotSent
}

func sleepRetryBackoffCtx(ctx context.Context, retryIdx int, base time.Duration) error {
	if base <= 0 {
		return nil
	}
	shift := retryIdx
	if shift > 6 {
		shift = 6
	}
	d := base * time.Duration(1<<shift)
	if d > 5*time.Second {
		d = 5 * time.Second
	}
	if jitterMax := int64(d / 5); jitterMax > 0 {
		if n, err := rand.Int(rand.Reader, big.NewInt(jitterMax+1)); err == nil {
			d += time.Duration(n.Int64())
		}
	}
	if ctx == nil {
		time.Sleep(d)
		return nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return classifyContextErr(ctx)
	case <-timer.C:
		return nil
	}
}

func newGUID32() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%032x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}

func effectiveCaseCookiesForHarvest(caseCookies map[string]string, suppress bool) map[string]string {
	if suppress {
		return nil
	}
	return caseCookies
}

// envConfigError reports invalid FOX_* environment configuration captured by
// NewRunner. Runs fail closed instead of silently disabling redaction.
func (r *Runner) envConfigError() error {
	if r.envRedactErr != nil {
		return newFoxErrf(ErrConfig, "", "invalid FOX_REDACT: %v", r.envRedactErr)
	}
	if r.envReportFmtErr != nil {
		return newFoxErrf(ErrConfig, "", "invalid FOX_REPORT_FORMAT: %v", r.envReportFmtErr)
	}
	if r.concurrencyErr != nil {
		return r.concurrencyErr
	}
	if r.updateSchemasErr != nil {
		return r.updateSchemasErr
	}
	if r.platformMode && r.updateSchemas {
		return newFoxErrf(ErrConfig, "", "platform mode does not allow --update-schemas")
	}
	if r.updateSchemas {
		if supErr := checkSchemaUpdateSupported(); supErr != nil {
			return supErr
		}
	}
	if r.envJUnitDetailErr != nil {
		return newFoxErrf(ErrConfig, "", "invalid FOX_JUNIT_HTTP_DETAIL: %v", r.envJUnitDetailErr)
	}
	if r.junitDetailErr != nil {
		return r.junitDetailErr
	}
	return nil
}
