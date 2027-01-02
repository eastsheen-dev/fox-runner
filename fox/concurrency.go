package fox

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"
)

// maxConcurrency caps case-level workers so a typo cannot flood a test environment.
const maxConcurrency = 64

// maxWorkerLogBytes caps buffered per-case console output during concurrent runs
// so a chatty or looping case cannot exhaust memory while waiting to finish.
const maxWorkerLogBytes = 4 << 20

// SerialTag marks a case that must run alone during a concurrent suite run.
// When declared on CaseEntry.Tags (recommended for cases whose Factory has
// side effects; automatic for YAML/foxcatalog cases), the scheduler drains all
// in-flight workers BEFORE instantiating the entry. When declared only inside
// a programmatic Go Factory's Config.Tags, the scheduler drains all in-flight
// workers immediately after instantiation and before executing the case's steps.
// Matching is case-insensitive.
const SerialTag = "serial"

var strictDecimalIntRe = regexp.MustCompile(`^[+-]?[0-9]+$`)

type cappedLogBuffer struct {
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func newCappedLogBuffer(limit int) *cappedLogBuffer {
	return &cappedLogBuffer{limit: limit}
}

func (c *cappedLogBuffer) Write(p []byte) (int, error) {
	origLen := len(p)
	if c.truncated {
		return origLen, nil
	}
	rem := c.limit - c.buf.Len()
	if len(p) <= rem {
		_, _ = c.buf.Write(p)
		return origLen, nil
	}
	if rem > 0 {
		// Avoid splitting a multi-byte UTF-8 rune at the truncation boundary.
		cut := rem
		for cut > 0 && cut < len(p) && (p[cut]&0xC0) == 0x80 {
			cut--
		}
		if cut > 0 {
			_, _ = c.buf.Write(p[:cut])
		}
	}
	c.truncated = true
	_, _ = c.buf.WriteString("\n... [case console log truncated]\n")
	return origLen, nil
}

func (c *cappedLogBuffer) Len() int {
	if c == nil {
		return 0
	}
	return c.buf.Len()
}

func (c *cappedLogBuffer) String() string {
	if c == nil {
		return ""
	}
	return c.buf.String()
}

// ParseConcurrencySpec parses a strict base-10 concurrency count in [1, 64]
// (rejecting hex, octal prefixes with non-digits, floats, and out-of-range values).
// Used uniformly by CLI --concurrency, FOX_CONCURRENCY, and envs.json.
func ParseConcurrencySpec(raw string) (int, error) {
	return parseConcurrencyValue(raw)
}

func parseConcurrencyValue(raw string) (int, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0, fmt.Errorf("empty concurrency value")
	}
	if !strictDecimalIntRe.MatchString(trimmed) {
		return 0, fmt.Errorf("%q is not a base-10 integer", raw)
	}
	// Reject leading-zero octal-style literals like "010" so CLI and env behave identically.
	digits := strings.TrimLeft(trimmed, "+-")
	if len(digits) > 1 && digits[0] == '0' {
		return 0, fmt.Errorf("%q must not use leading zeros", raw)
	}
	n, err := strconv.Atoi(trimmed)
	if err != nil {
		return 0, fmt.Errorf("%q is not an integer", raw)
	}
	if n < 1 || n > maxConcurrency {
		return 0, fmt.Errorf("%d must be between 1 and %d", n, maxConcurrency)
	}
	return n, nil
}

// effectiveConcurrency resolves the worker count using r.workDir.
func (r *Runner) effectiveConcurrency(env string) (int, error) {
	return r.effectiveConcurrencyForEntries(env, nil)
}

// effectiveConcurrencyForEntries resolves the worker count for a suite run.
// Precedence: WithConcurrency / FOX_CONCURRENCY, then envs.json across the
// effective entry workDirs (taking the minimum configured bound when a batch
// spans multiple module directories), then 1 (serial).
func (r *Runner) effectiveConcurrencyForEntries(env string, entries []CaseEntry) (int, error) {
	if r.concurrency > 0 {
		return r.concurrency, nil
	}
	allowedRoot := r.workspaceBoundaryRoot()
	var dirs []string
	seen := make(map[string]bool)
	addDir := func(d string) {
		if d == "" {
			d = "."
		}
		abs, err := filepath.Abs(d)
		if err != nil {
			abs = filepath.Clean(d)
		}
		if !seen[abs] {
			seen[abs] = true
			dirs = append(dirs, d)
		}
	}
	for _, entry := range entries {
		addDir(resolveSuiteEntryWorkDir(r.workDir, entry.WorkDir))
	}
	if len(dirs) == 0 {
		addDir(r.workDir)
	}

	minEffective := 0
	for i, d := range dirs {
		n, found, err := envsConcurrencyForDirBounded(env, d, allowedRoot)
		if err != nil {
			return 0, err
		}
		dirConc := 1
		if found {
			dirConc = n
		}
		if i == 0 || dirConc < minEffective {
			minEffective = dirConc
		}
	}
	if minEffective > 0 {
		return minEffective, nil
	}
	return 1, nil
}

// envsConcurrencyForDir reads the "concurrency" object from envs.json files
// without a workspace boundary restriction (local mode helper).
func envsConcurrencyForDir(env, baseDir string) (int, bool, error) {
	return envsConcurrencyForDirBounded(env, baseDir, "")
}

// envsConcurrencyForDirBounded reads the "concurrency" object from envs.json
// files while strictly staying inside allowedRoot (when non-empty).
//
//	{"concurrency": {"default": 4, "pro": 1}}
//
// Duplicate top-level "concurrency" keys, explicit null, non-object types,
// duplicate case-insensitive env keys, and invalid values on any env key fail
// closed with ErrConfig.
func envsConcurrencyForDirBounded(env, baseDir, allowedRoot string) (int, bool, error) {
	if baseDir == "" {
		baseDir = "."
	}
	cur, err := filepath.Abs(baseDir)
	if err != nil {
		return 0, false, newFoxErrf(ErrConfig, "", "resolve envs.json directory: %w", err)
	}
	var absAllowed string
	if strings.TrimSpace(allowedRoot) != "" {
		absAllowed, err = filepath.Abs(allowedRoot)
		if err != nil {
			return 0, false, newFoxErrf(ErrConfig, "", "resolve workspace boundary: %w", err)
		}
		if bErr := enforceWorkspaceBoundary(absAllowed, cur); bErr != nil {
			return 0, false, bErr
		}
	}
	env = strings.ToLower(strings.TrimSpace(env))

	read := func(path string) (int, bool, error) {
		if absAllowed != "" {
			if bErr := enforceWorkspaceBoundary(absAllowed, path); bErr != nil {
				return 0, false, bErr
			}
		}
		raw, readErr := readFileInWorkspace(absAllowed, path)
		if readErr != nil {
			if os.IsNotExist(readErr) {
				return 0, false, nil
			}
			return 0, false, newFoxErrf(ErrConfig, "", "read %q: %w", path, readErr)
		}
		rawConc, hasConc, topErr := extractTopLevelConcurrencyField(raw, path)
		if topErr != nil {
			return 0, false, topErr
		}
		if !hasConc {
			return 0, false, nil
		}
		values, parseErr := parseStrictConcurrencyMap(rawConc, path)
		if parseErr != nil {
			return 0, false, parseErr
		}
		if env != "" {
			if n, ok := values[env]; ok {
				return n, true, nil
			}
		}
		if n, ok := values["default"]; ok {
			return n, true, nil
		}
		return 1, true, nil
	}

	for {
		if absAllowed != "" && enforceWorkspaceBoundary(absAllowed, cur) != nil {
			return 0, false, nil
		}
		if n, found, rErr := read(filepath.Join(cur, "envs.json")); rErr != nil || found {
			return n, found, rErr
		}
		if fileExistsBounded(filepath.Join(cur, "go.mod"), absAllowed) {
			tcEnvs := filepath.Join(cur, "testcase", "envs.json")
			if absAllowed != "" && enforceWorkspaceBoundary(absAllowed, tcEnvs) != nil {
				return 0, false, nil
			}
			return read(tcEnvs)
		}
		if absAllowed != "" && filepath.Clean(cur) == filepath.Clean(absAllowed) {
			return 0, false, nil
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return 0, false, nil
		}
		cur = parent
	}
}

func extractTopLevelConcurrencyField(raw []byte, path string) (json.RawMessage, bool, error) {
	dec := json.NewDecoder(bytes.NewReader(bytes.TrimSpace(raw)))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return nil, false, newFoxErrf(ErrConfig, "", "parse %q: expected top-level JSON object", path)
	}
	var found bool
	var concRaw json.RawMessage
	for dec.More() {
		kTok, kErr := dec.Token()
		keyStr, ok := kTok.(string)
		if kErr != nil || !ok {
			return nil, false, newFoxErrf(ErrConfig, "", "parse %q: invalid top-level property key", path)
		}
		var valRaw json.RawMessage
		if vErr := dec.Decode(&valRaw); vErr != nil {
			return nil, false, newFoxErrf(ErrConfig, "", "parse %q: property %q: %v", path, keyStr, vErr)
		}
		if keyStr == "concurrency" {
			if found {
				return nil, false, newFoxErrf(ErrConfig, "", "duplicate top-level \"concurrency\" key in %q", path)
			}
			found = true
			concRaw = valRaw
		}
	}
	endTok, endErr := dec.Token()
	if endErr != nil || endTok != json.Delim('}') {
		return nil, false, newFoxErrf(ErrConfig, "", "parse %q: invalid top-level object end", path)
	}
	if _, extraErr := dec.Token(); extraErr != io.EOF {
		return nil, false, newFoxErrf(ErrConfig, "", "parse %q: unexpected trailing data", path)
	}
	return concRaw, found, nil
}

func parseStrictConcurrencyMap(raw json.RawMessage, path string) (map[string]int, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) || trimmed[0] != '{' {
		return nil, newFoxErrf(ErrConfig, "", "invalid concurrency in %q: expected JSON object", path)
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return nil, newFoxErrf(ErrConfig, "", "invalid concurrency in %q: expected JSON object", path)
	}
	values := make(map[string]int)
	for dec.More() {
		kTok, kErr := dec.Token()
		keyStr, ok := kTok.(string)
		if kErr != nil || !ok {
			return nil, newFoxErrf(ErrConfig, "", "invalid concurrency key in %q", path)
		}
		normKey := strings.ToLower(strings.TrimSpace(keyStr))
		if normKey == "" || (normKey != "default" && !envIDPattern.MatchString(normKey)) {
			return nil, newFoxErrf(ErrConfig, "", "invalid concurrency environment key %q in %q", keyStr, path)
		}
		if _, dup := values[normKey]; dup {
			return nil, newFoxErrf(ErrConfig, "", "duplicate concurrency environment key %q in %q", normKey, path)
		}
		var rawVal json.RawMessage
		if vErr := dec.Decode(&rawVal); vErr != nil {
			return nil, newFoxErrf(ErrConfig, "", "invalid concurrency.%s in %q: %v", normKey, path, vErr)
		}
		valTrim := bytes.TrimSpace(rawVal)
		if len(valTrim) == 0 || valTrim[0] == '"' || bytes.Equal(valTrim, []byte("null")) {
			return nil, newFoxErrf(ErrConfig, "", "invalid concurrency.%s in %q: must be an integer between 1 and %d", normKey, path, maxConcurrency)
		}
		n, convErr := parseConcurrencyValue(string(valTrim))
		if convErr != nil {
			return nil, newFoxErrf(ErrConfig, "", "invalid concurrency.%s in %q: %v", normKey, path, convErr)
		}
		values[normKey] = n
	}
	endTok, endErr := dec.Token()
	if endErr != nil || endTok != json.Delim('}') {
		return nil, newFoxErrf(ErrConfig, "", "invalid concurrency object end in %q", path)
	}
	if _, extraErr := dec.Token(); extraErr != io.EOF {
		return nil, newFoxErrf(ErrConfig, "", "unexpected trailing data in concurrency of %q", path)
	}
	return values, nil
}

type cachedConfigTestCase struct {
	ITestCase
	cfg *Config
}

func (c cachedConfigTestCase) GetConfig() *Config {
	return c.cfg
}

type preparedSuiteEntry struct {
	tc        ITestCase
	isSerial  bool
	immediate *CaseReport
	immErr    error
}

// recordSuiteError applies uniform first-error precedence across serial,
// concurrent, single-case, and parameterized runs: the earliest business error
// in input order wins unless a context abort (ErrCancelled / suite ErrTimeout)
// occurs, in which case the earliest abort error takes precedence.
func recordSuiteError(firstErr *error, hasAbortErr *bool, err error, aborted bool) {
	if err == nil {
		return
	}
	if *firstErr == nil {
		*firstErr = err
		*hasAbortErr = aborted
		return
	}
	if aborted && !*hasAbortErr {
		*firstErr = err
		*hasAbortErr = true
	}
}

// prepareSuiteEntry instantiates one suite entry, applies the env filter
// without prematurely traversing steps of skipped cases, and determines whether
// it carries the serial tag. Preparation runs in an isolated goroutine with a
// guaranteed-delivery channel and selects on both ctx cancellation and haltCh
// (closed on stop-on-fail) so neither panic, runtime.Goexit(), nor a blocking
// Factory/GetConfig() can wedge or kill the scheduler.
//
// Cooperative cancellation contract: long-running factories should implement
// CaseEntry.FactoryCtx, and custom HTTP transports / hooks must remain bounded
// or honor HookContext / Request.Context() cancellation, as Go cannot forcibly
// preempt an arbitrary uncooperative user goroutine.
func (r *Runner) prepareSuiteEntry(ctx context.Context, haltCh <-chan struct{}, entry CaseEntry, env string) (tc ITestCase, isSerial bool, immediate *CaseReport, immErr error) {
	if ctxErr := classifyContextErr(ctx); ctxErr != nil {
		return nil, false, nil, ctxErr
	}
	if haltCh != nil {
		select {
		case <-haltCh:
			return nil, false, nil, nil
		default:
		}
	}
	resCh := make(chan preparedSuiteEntry, 1)
	boundaryRoot := r.workspaceBoundaryRoot()
	prepCtx, cancelPrep := context.WithCancel(nonNilContext(ctx))
	defer cancelPrep()
	if haltCh != nil {
		go func() {
			select {
			case <-haltCh:
				cancelPrep()
			case <-prepCtx.Done():
			}
		}()
	}
	go func() {
		var out preparedSuiteEntry
		normalReturn := false
		defer func() {
			if p := recover(); p != nil {
				pErr := newFoxErrf(ErrInternal, "", "panic preparing case %q: %v\n%s", entry.ID, p, truncateStackBytes(debug.Stack(), 2048))
				nowMs := time.Now().UnixMilli()
				cRep := CaseReport{
					ID:          entry.ID,
					Name:        nonEmptyOr(entry.Name, entry.ID),
					Tags:        append([]string(nil), entry.Tags...),
					State:       "internal_error",
					RedactMode:  string(r.redactor.Mode()),
					RedactPII:   r.redactor != nil && r.redactor.PII(),
					Error:       pErr.Error(),
					ErrorKind:   ErrInternal,
					StartedAtMs: nowMs,
					EndedAtMs:   nowMs,
				}
				r.redactor.RedactCaseReport(&cRep)
				out = preparedSuiteEntry{
					immediate: &cRep,
					immErr:    scrubError(r.redactor, wrapFoxErr(ErrInternal, "", fmt.Errorf("case %q: %w", entry.ID, pErr))),
				}
			} else if !normalReturn {
				gErr := newFoxErrf(ErrInternal, "", "case %q preparation exited abnormally (runtime.Goexit)", entry.ID)
				nowMs := time.Now().UnixMilli()
				cRep := CaseReport{
					ID:          entry.ID,
					Name:        nonEmptyOr(entry.Name, entry.ID),
					Tags:        append([]string(nil), entry.Tags...),
					State:       "internal_error",
					RedactMode:  string(r.redactor.Mode()),
					RedactPII:   r.redactor != nil && r.redactor.PII(),
					Error:       gErr.Error(),
					ErrorKind:   ErrInternal,
					StartedAtMs: nowMs,
					EndedAtMs:   nowMs,
				}
				r.redactor.RedactCaseReport(&cRep)
				out = preparedSuiteEntry{
					immediate: &cRep,
					immErr:    scrubError(r.redactor, wrapFoxErr(ErrInternal, "", fmt.Errorf("case %q: %w", entry.ID, gErr))),
				}
			}
			resCh <- out
		}()

		if haltCh != nil {
			select {
			case <-haltCh:
				normalReturn = true
				return
			default:
			}
		}
		instTC, instErr := entry.InstantiateContextWithBoundary(prepCtx, boundaryRoot)
		if instErr != nil {
			nowMs := time.Now().UnixMilli()
			cRep := CaseReport{
				ID:          entry.ID,
				Name:        nonEmptyOr(entry.Name, entry.ID),
				Tags:        append([]string(nil), entry.Tags...),
				State:       stateForError(instErr),
				RedactMode:  string(r.redactor.Mode()),
				RedactPII:   r.redactor != nil && r.redactor.PII(),
				Error:       instErr.Error(),
				ErrorKind:   KindOf(instErr),
				StartedAtMs: nowMs,
				EndedAtMs:   nowMs,
			}
			r.redactor.RedactCaseReport(&cRep)
			out = preparedSuiteEntry{
				immediate: &cRep,
				immErr:    scrubError(r.redactor, wrapFoxErr(KindOf(instErr), "", fmt.Errorf("case %q: %w", entry.ID, instErr))),
			}
			normalReturn = true
			return
		}
		if instTC == nil {
			normalReturn = true
			return
		}
		if prepCtx.Err() != nil {
			normalReturn = true
			return
		}
		if haltCh != nil {
			select {
			case <-haltCh:
				normalReturn = true
				return
			default:
			}
		}
		cfg := instTC.GetConfig()
		if cfg == nil {
			cfg = NewConfig("")
		}
		if ok, allowed := envAllowed(env, entry.Envs, cfg.Envs); !ok {
			nowMs := time.Now().UnixMilli()
			cName := cfg.Name
			if cName == "" {
				cName = nonEmptyOr(entry.Name, entry.ID)
			}
			cRep := CaseReport{
				ID:          nonEmptyOr(entry.ID, cfg.ID),
				Name:        cName,
				Tags:        append([]string(nil), nonEmptySliceOr(cfg.Tags, entry.Tags)...),
				State:       "skipped",
				SkipReason:  fmt.Sprintf("env %q not in case envs %v", env, allowed),
				RedactMode:  string(r.redactor.Mode()),
				RedactPII:   r.redactor != nil && r.redactor.PII(),
				StartedAtMs: nowMs,
				EndedAtMs:   nowMs,
			}
			r.redactor.RedactCaseReport(&cRep)
			out = preparedSuiteEntry{immediate: &cRep}
			normalReturn = true
			return
		}
		out = preparedSuiteEntry{
			tc:       cachedConfigTestCase{ITestCase: instTC, cfg: cfg},
			isSerial: hasSerialTag(entry.Tags) || hasSerialTag(cfg.Tags),
		}
		normalReturn = true
	}()

	select {
	case got := <-resCh:
		return got.tc, got.isSerial, got.immediate, got.immErr
	case <-haltCh:
		return nil, false, nil, nil
	case <-ctxDoneChan(ctx):
		return nil, false, nil, classifyContextErr(ctx)
	}
}

func nonNilContext(ctx context.Context) context.Context {
	if ctx == nil {
		return context.Background()
	}
	return ctx
}

func ctxDoneChan(ctx context.Context) <-chan struct{} {
	if ctx == nil {
		return nil
	}
	return ctx.Done()
}

func (r *Runner) executeSerialCaseIsolated(ctx context.Context, pool *transportPool, report *RunReport, journal *reportJournal, entry CaseEntry, tc ITestCase, env string) (err error, stop bool) {
	slot := &RunReport{RunID: report.RunID, Env: report.Env, Success: true}
	res := &suiteCaseResult{slot: slot}
	done := make(chan struct{}, 1)

	worker := r.cloneForExecution()
	bufferForTestingT := r.t != nil && (r.output == nil || r.output == os.Stdout)
	if bufferForTestingT {
		res.logs = newCappedLogBuffer(maxWorkerLogBytes)
		worker.output = res.logs
		worker.outMu = &sync.Mutex{}
	} else {
		worker.output = r.output
		worker.outMu = r.outMu
	}
	worker.t = nil
	worker.parentRunner = nil
	worker.sinks = r.sinks
	worker.schemaTracker = r.schemaTracker

	go func() {
		normalReturn := false
		defer func() {
			if p := recover(); p != nil {
				pErr := newFoxErrf(ErrInternal, "", "panic in case %q: %v\n%s", entry.ID, p, truncateStackBytes(debug.Stack(), 2048))
				nowMs := time.Now().UnixMilli()
				cRep := CaseReport{
					ID:          entry.ID,
					Name:        nonEmptyOr(entry.Name, entry.ID),
					Tags:        append([]string(nil), entry.Tags...),
					State:       "internal_error",
					Error:       pErr.Error(),
					ErrorKind:   ErrInternal,
					StartedAtMs: nowMs,
					EndedAtMs:   nowMs,
				}
				worker.redactor.RedactCaseReport(&cRep)
				res.slot.Cases = append(res.slot.Cases, cRep)
				journal.writeCase(cRep)
				res.slot.Success = false
				res.err = scrubError(worker.redactor, wrapFoxErr(ErrInternal, "", fmt.Errorf("case %q: %w", entry.ID, pErr)))
				res.stop = r.failurePolicy == FailurePolicyStopOnFail
			} else if !normalReturn {
				gErr := newFoxErrf(ErrInternal, "", "case %q worker exited abnormally (runtime.Goexit)", entry.ID)
				nowMs := time.Now().UnixMilli()
				cRep := CaseReport{
					ID:          entry.ID,
					Name:        nonEmptyOr(entry.Name, entry.ID),
					Tags:        append([]string(nil), entry.Tags...),
					State:       "internal_error",
					Error:       gErr.Error(),
					ErrorKind:   ErrInternal,
					StartedAtMs: nowMs,
					EndedAtMs:   nowMs,
				}
				worker.redactor.RedactCaseReport(&cRep)
				res.slot.Cases = append(res.slot.Cases, cRep)
				journal.writeCase(cRep)
				res.slot.Success = false
				res.err = scrubError(worker.redactor, wrapFoxErr(ErrInternal, "", fmt.Errorf("case %q: %w", entry.ID, gErr)))
				res.stop = r.failurePolicy == FailurePolicyStopOnFail
			}
			done <- struct{}{}
		}()
		baseDir := resolveSuiteEntryWorkDir(r.workDir, entry.WorkDir)
		// Pass journal directly in serial mode so multi-row parameterized cases
		// retain per-row incremental journal checkpointing.
		res.err, res.stop = worker.executeConfiguredCase(ctx, pool, res.slot, journal, tc, entry.ID, entry.Name, entry.Tags, baseDir, env, true)
		res.aborted = res.err != nil && isContextAbort(ctx, res.err)
		normalReturn = true
	}()
	<-done

	if res.logs != nil && res.logs.Len() > 0 {
		r.logf("%s", res.logs.String())
	}
	report.Cases = append(report.Cases, slot.Cases...)
	if !slot.Success {
		report.Success = false
	}
	if !slot.IsComplete() && report.IsComplete() {
		report.Complete = slot.Complete
		report.IncompleteReason = slot.IncompleteReason
		report.CancelledAtMs = slot.CancelledAtMs
	}
	if report.RedactMode == "" && slot.RedactMode != "" {
		report.RedactMode = slot.RedactMode
	}
	return res.err, res.stop
}

// runSuiteSerial is the one-case-at-a-time suite loop with full panic/Goexit isolation.
func (r *Runner) runSuiteSerial(ctx context.Context, pool *transportPool, report *RunReport, journal *reportJournal, entries []CaseEntry, env string) error {
	var firstErr error
	hasAbortErr := false
	for _, entry := range entries {
		if ctxErr := classifyContextErr(ctx); ctxErr != nil {
			markReportIncomplete(report, ctxErr)
			recordSuiteError(&firstErr, &hasAbortErr, ctxErr, true)
			break
		}
		tc, _, immediate, immErr := r.prepareSuiteEntry(ctx, nil, entry, env)
		if ctxErr := classifyContextErr(ctx); ctxErr != nil {
			markReportIncomplete(report, ctxErr)
			recordSuiteError(&firstErr, &hasAbortErr, ctxErr, true)
			break
		}
		if immediate != nil {
			report.Cases = append(report.Cases, *immediate)
			journal.writeCase(*immediate)
			if immErr != nil {
				report.Success = false
				recordSuiteError(&firstErr, &hasAbortErr, immErr, isContextAbort(ctx, immErr))
				if r.failurePolicy == FailurePolicyStopOnFail {
					break
				}
			}
			continue
		}
		if tc == nil {
			continue
		}
		cErr, stop := r.executeSerialCaseIsolated(ctx, pool, report, journal, entry, tc, env)
		if cErr != nil {
			recordSuiteError(&firstErr, &hasAbortErr, cErr, isContextAbort(ctx, cErr))
			if stop {
				break
			}
		}
	}
	if ctxErr := classifyContextErr(ctx); ctxErr != nil {
		markReportIncomplete(report, ctxErr)
		recordSuiteError(&firstErr, &hasAbortErr, ctxErr, true)
	}
	return firstErr
}

func hasSerialTag(tags []string) bool {
	for _, t := range tags {
		if strings.EqualFold(strings.TrimSpace(t), SerialTag) {
			return true
		}
	}
	return false
}

// suiteCaseResult carries one case's outcome from a worker to the scheduler.
type suiteCaseResult struct {
	seq     int
	slot    *RunReport
	err     error
	aborted bool
	stop    bool
	logs    *cappedLogBuffer
}

// runSuiteConcurrent runs up to n cases at once. Steps within a case stay
// sequential. The calling goroutine is the only writer of report and journal:
// workers fill private result slots that are merged back in input order, so
// report order, journal order and the selected first error match a serial run.
func (r *Runner) runSuiteConcurrent(ctx context.Context, n int, pool *transportPool, report *RunReport, journal *reportJournal, entries []CaseEntry, env string) error {
	maxPending := max(n*4, 16)
	var (
		firstErr    error
		hasAbortErr bool
		ctxStop     error
		stopping    bool
		admissionMu sync.Mutex
		admitHalted bool
		haltCh      = make(chan struct{})
		haltOnce    sync.Once
		inflight    int
		seq         int
		next        int
		pending     = make(map[int]*suiteCaseResult)
		// Unbounded buffering is avoided while ensuring a worker never blocks
		// sending to `done`: inflight never exceeds `n`, so capacity `n` suffices.
		done = make(chan *suiteCaseResult, n)
	)
	haltAdmission := func() {
		admissionMu.Lock()
		admitHalted = true
		haltOnce.Do(func() { close(haltCh) })
		admissionMu.Unlock()
	}
	isAdmissionHalted := func() bool {
		admissionMu.Lock()
		h := admitHalted
		admissionMu.Unlock()
		return h
	}
	newSlot := func() *RunReport {
		return &RunReport{RunID: report.RunID, Env: report.Env, Success: true}
	}
	merge := func(res *suiteCaseResult) {
		pending[res.seq] = res
		for {
			cur, ok := pending[next]
			if !ok {
				return
			}
			delete(pending, next)
			next++
			for _, c := range cur.slot.Cases {
				report.Cases = append(report.Cases, c)
				journal.writeCase(c)
			}
			if !cur.slot.Success {
				report.Success = false
			}
			if !cur.slot.IsComplete() && report.IsComplete() {
				report.Complete = cur.slot.Complete
				report.IncompleteReason = cur.slot.IncompleteReason
				report.CancelledAtMs = cur.slot.CancelledAtMs
			}
			if report.RedactMode == "" && cur.slot.RedactMode != "" {
				report.RedactMode = cur.slot.RedactMode
			}
			if cur.err != nil {
				recordSuiteError(&firstErr, &hasAbortErr, cur.err, cur.aborted)
			}
		}
	}
	consume := func(res *suiteCaseResult) {
		inflight--
		if res.logs != nil && res.logs.Len() > 0 {
			r.logf("%s", res.logs.String())
		}
		res.logs = nil
		if res.stop {
			stopping = true
			haltAdmission()
		}
		merge(res)
	}
	drainReady := func() {
		for {
			select {
			case res := <-done:
				consume(res)
			default:
				return
			}
		}
	}
	drain := func() {
		for inflight > 0 {
			if ctxStop == nil && ctx.Err() != nil {
				if cErr := classifyContextErr(ctx); cErr != nil {
					ctxStop = cErr
					markReportIncomplete(report, cErr)
					haltAdmission()
				}
			}
			select {
			case res := <-done:
				consume(res)
			case <-ctx.Done():
				if ctxStop == nil {
					if cErr := classifyContextErr(ctx); cErr != nil {
						ctxStop = cErr
						markReportIncomplete(report, cErr)
						haltAdmission()
					}
				}
				consume(<-done)
			}
		}
	}
	// waitForSlot drains any completed results first and ONLY blocks on `done`
	// when inflight > 0 and capacity/backpressure still requires waiting.
	// If ctx expires while waiting, it halts new dispatch immediately so the
	// outer loop breaks to drain() without deadlocking.
	waitForSlot := func() {
		for {
			drainReady()
			if stopping || isAdmissionHalted() {
				stopping = true
				return
			}
			if ctxErr := classifyContextErr(ctx); ctxErr != nil {
				markReportIncomplete(report, ctxErr)
				ctxStop = ctxErr
				stopping = true
				haltAdmission()
				return
			}
			if inflight < n && len(pending) < maxPending {
				return
			}
			if inflight <= 0 {
				return
			}
			select {
			case res := <-done:
				consume(res)
			case <-ctx.Done():
				if ctxErr := classifyContextErr(ctx); ctxErr != nil {
					markReportIncomplete(report, ctxErr)
					ctxStop = ctxErr
				}
				stopping = true
				haltAdmission()
				return
			}
		}
	}

	// tryAdmitAndLaunch serializes worker admission against worker failure stop
	// signals under admissionMu so no new case can be launched after stop-on-fail
	// or context cancellation is observed.
	tryAdmitAndLaunch := func(entry CaseEntry, tc ITestCase) bool {
		admissionMu.Lock()
		if admitHalted {
			admissionMu.Unlock()
			stopping = true
			return false
		}
		if ctxErr := classifyContextErr(ctx); ctxErr != nil {
			admitHalted = true
			haltOnce.Do(func() { close(haltCh) })
			admissionMu.Unlock()
			markReportIncomplete(report, ctxErr)
			ctxStop = ctxErr
			stopping = true
			return false
		}

		res := &suiteCaseResult{seq: seq, slot: newSlot(), logs: newCappedLogBuffer(maxWorkerLogBytes)}
		seq++
		inflight++
		worker := r.cloneForExecution()
		worker.t = nil
		worker.parentRunner = nil
		worker.output = res.logs
		worker.outMu = &sync.Mutex{}
		worker.sinks = r.sinks
		worker.schemaTracker = r.schemaTracker

		go func() {
			normalReturn := false
			defer func() {
				if p := recover(); p != nil {
					pErr := newFoxErrf(ErrInternal, "", "panic in case %q: %v\n%s", entry.ID, p, truncateStackBytes(debug.Stack(), 2048))
					nowMs := time.Now().UnixMilli()
					cRep := CaseReport{
						ID:          entry.ID,
						Name:        nonEmptyOr(entry.Name, entry.ID),
						Tags:        append([]string(nil), entry.Tags...),
						State:       "internal_error",
						Error:       pErr.Error(),
						ErrorKind:   ErrInternal,
						StartedAtMs: nowMs,
						EndedAtMs:   nowMs,
					}
					worker.redactor.RedactCaseReport(&cRep)
					res.slot.Cases = append(res.slot.Cases, cRep)
					res.slot.Success = false
					res.err = scrubError(worker.redactor, wrapFoxErr(ErrInternal, "", fmt.Errorf("case %q: %w", entry.ID, pErr)))
					res.stop = r.failurePolicy == FailurePolicyStopOnFail
				} else if !normalReturn {
					// Guard against runtime.Goexit() / unexpected goroutine termination
					// inside user callbacks so a case never vanishes silently as passed.
					gErr := newFoxErrf(ErrInternal, "", "case %q worker exited abnormally (runtime.Goexit)", entry.ID)
					nowMs := time.Now().UnixMilli()
					cRep := CaseReport{
						ID:          entry.ID,
						Name:        nonEmptyOr(entry.Name, entry.ID),
						Tags:        append([]string(nil), entry.Tags...),
						State:       "internal_error",
						Error:       gErr.Error(),
						ErrorKind:   ErrInternal,
						StartedAtMs: nowMs,
						EndedAtMs:   nowMs,
					}
					worker.redactor.RedactCaseReport(&cRep)
					res.slot.Cases = append(res.slot.Cases, cRep)
					res.slot.Success = false
					res.err = scrubError(worker.redactor, wrapFoxErr(ErrInternal, "", fmt.Errorf("case %q: %w", entry.ID, gErr)))
					res.stop = r.failurePolicy == FailurePolicyStopOnFail
				}
				if res.stop {
					haltAdmission()
				}
				done <- res
				if r.onWorkerDone != nil {
					r.onWorkerDone(entry.ID)
				}
			}()
			baseDir := resolveSuiteEntryWorkDir(r.workDir, entry.WorkDir)
			res.err, res.stop = worker.executeConfiguredCase(ctx, pool, res.slot, nil, tc, entry.ID, entry.Name, entry.Tags, baseDir, env, true)
			res.aborted = res.err != nil && isContextAbort(ctx, res.err)
			normalReturn = true
		}()
		admissionMu.Unlock()
		return true
	}

	for _, entry := range entries {
		waitForSlot()
		if stopping || isAdmissionHalted() {
			break
		}

		// If entry.Tags already declares `serial`, drain before instantiating so
		// side-effecting factories never overlap with earlier workers.
		preDrained := false
		if hasSerialTag(entry.Tags) {
			drain()
			preDrained = true
			if stopping || isAdmissionHalted() {
				break
			}
			if ctxErr := classifyContextErr(ctx); ctxErr != nil {
				markReportIncomplete(report, ctxErr)
				ctxStop = ctxErr
				haltAdmission()
				break
			}
		}

		admissionMu.Lock()
		if admitHalted {
			admissionMu.Unlock()
			stopping = true
			break
		}
		if ctxErr := classifyContextErr(ctx); ctxErr != nil {
			admitHalted = true
			haltOnce.Do(func() { close(haltCh) })
			admissionMu.Unlock()
			markReportIncomplete(report, ctxErr)
			ctxStop = ctxErr
			stopping = true
			break
		}
		admissionMu.Unlock()

		tc, serial, immediate, immErr := r.prepareSuiteEntry(ctx, haltCh, entry, env)
		drainReady()
		if stopping || isAdmissionHalted() {
			break
		}
		if ctxErr := classifyContextErr(ctx); ctxErr != nil {
			markReportIncomplete(report, ctxErr)
			ctxStop = ctxErr
			haltAdmission()
			break
		}
		if immediate != nil {
			slot := newSlot()
			slot.Cases = []CaseReport{*immediate}
			res := &suiteCaseResult{seq: seq, slot: slot, err: immErr}
			seq++
			if immErr != nil {
				slot.Success = false
				res.stop = r.failurePolicy == FailurePolicyStopOnFail
				if res.stop {
					stopping = true
					haltAdmission()
				}
			}
			merge(res)
			continue
		}
		if tc == nil {
			continue
		}
		if serial && !preDrained {
			drain()
			if stopping || isAdmissionHalted() {
				break
			}
			if ctxErr := classifyContextErr(ctx); ctxErr != nil {
				markReportIncomplete(report, ctxErr)
				ctxStop = ctxErr
				haltAdmission()
				break
			}
		}
		if !tryAdmitAndLaunch(entry, tc) {
			break
		}
		if serial {
			drain()
		}
	}
	drain()
	if ctxStop != nil {
		markReportIncomplete(report, ctxStop)
		recordSuiteError(&firstErr, &hasAbortErr, ctxStop, isContextAbort(ctx, ctxStop))
	}
	if ctxErr := classifyContextErr(ctx); ctxErr != nil {
		markReportIncomplete(report, ctxErr)
		recordSuiteError(&firstErr, &hasAbortErr, ctxErr, true)
	}
	return firstErr
}
