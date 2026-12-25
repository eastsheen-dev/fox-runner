package fox

import (
	"bufio"
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"unicode"

	"github.com/eastsheen-dev/fox-runner/fox/internal/catalogbridge"
)

// SinkTrigger controls when a FileSink writes a record at the end of a step.
type SinkTrigger int

const (
	// SinkOnPass writes a record only when the step succeeds (default; ideal for
	// load-test data seeding where failed logins/tokens must never enter the output file).
	SinkOnPass SinkTrigger = iota

	// SinkAlways writes a record regardless of whether the step passed or failed
	// (ideal for batch data collection paired with `$_step_status` and `$_step_error`).
	SinkAlways
)

// FileSink persists extracted/session variables from a step or data-driven row
// to an external file (`CSV`, `JSONL`, or `Line/TXT`), modeled after JMeter's
// `Flexible File Writer`. All FileSink implementations are safe for concurrent use.
type FileSink interface {
	sinkPath() string
	sinkTrigger() SinkTrigger
	sinkAppend() bool
	sinkConfigSignature() string
	sinkValidate(stepName string) error
	sinkFormatHeader() ([]byte, error)
	sinkFormatRow(scope *varScope, tolerateMissing bool) ([]byte, error)
}

type sinkColumn struct {
	header string
	expr   string
}

// CSVFileSink writes extracted or row variables as CSV rows (with optional header,
// optional UTF-8 BOM, and optional Excel formula-injection neutralization).
type CSVFileSink struct {
	path            string
	columns         []sinkColumn
	noHeader        bool
	appendMode      bool
	withBOM         bool
	sanitizeFormula bool
	trigger         SinkTrigger
	configErr       error
}

// NewCSVFileSink creates a CSV file sink targeting path.
// By default: writes a header row, overwrites path on the first write of a run,
// triggers only on step pass (`SinkOnPass`), omits UTF-8 BOM, and preserves raw
// token/deviceId characters without formula quoting (call ForExcel() for Excel tables).
func NewCSVFileSink(path string) *CSVFileSink {
	return &CSVFileSink{path: path, trigger: SinkOnPass}
}

// Columns defines alternating (header, valueExpr) pairs, e.g.:
//
//	Columns("phone", "$tel", "deviceId", "$deviceId", "token", "$token")
func (s *CSVFileSink) Columns(headerAndExprPairs ...string) *CSVFileSink {
	if len(headerAndExprPairs) == 0 || len(headerAndExprPairs)%2 != 0 {
		s.configErr = errors.New("CSVFileSink.Columns requires a non-empty even number of (header, expr) arguments")
		return s
	}
	s.columns = make([]sinkColumn, 0, len(headerAndExprPairs)/2)
	for i := 0; i < len(headerAndExprPairs); i += 2 {
		s.columns = append(s.columns, sinkColumn{
			header: headerAndExprPairs[i],
			expr:   headerAndExprPairs[i+1],
		})
	}
	return s
}

// Fields defines value expressions without column headers (automatically enabling NoHeader),
// e.g. `Fields("$deviceId", "$token")` -> `dev1,tok1`.
func (s *CSVFileSink) Fields(exprs ...string) *CSVFileSink {
	if len(exprs) == 0 {
		s.configErr = errors.New("CSVFileSink.Fields requires at least one expression")
		return s
	}
	s.noHeader = true
	s.columns = make([]sinkColumn, len(exprs))
	for i, e := range exprs {
		s.columns[i] = sinkColumn{expr: e}
	}
	return s
}

// NoHeader suppresses writing a CSV header line (useful for JMeter headerless data files).
func (s *CSVFileSink) NoHeader() *CSVFileSink {
	s.noHeader = true
	return s
}

// Append opens the file in append mode across runs instead of truncating on first write.
func (s *CSVFileSink) Append() *CSVFileSink {
	s.appendMode = true
	return s
}

// WithBOM prepends a UTF-8 BOM (`\xEF\xBB\xBF`) at offset 0 so Microsoft Excel opens UTF-8 Chinese text cleanly.
func (s *CSVFileSink) WithBOM() *CSVFileSink {
	s.withBOM = true
	return s
}

// ForExcel enables both UTF-8 BOM and spreadsheet formula-injection neutralization (CWE-1236).
func (s *CSVFileSink) ForExcel() *CSVFileSink {
	s.withBOM = true
	s.sanitizeFormula = true
	return s
}

// When sets whether rows are written only on step pass (`SinkOnPass`, default) or always (`SinkAlways`).
func (s *CSVFileSink) When(trigger SinkTrigger) *CSVFileSink {
	s.trigger = trigger
	return s
}

func (s *CSVFileSink) sinkPath() string         { return s.path }
func (s *CSVFileSink) sinkTrigger() SinkTrigger { return s.trigger }
func (s *CSVFileSink) sinkAppend() bool         { return s.appendMode }
func (s *CSVFileSink) sinkConfigSignature() string {
	var b strings.Builder
	fmt.Fprintf(&b, "csv|append=%t|nohdr=%t|bom=%t|excel=%t|cols=%d", s.appendMode, s.noHeader, s.withBOM, s.sanitizeFormula, len(s.columns))
	if !s.noHeader {
		for _, col := range s.columns {
			b.WriteString("|")
			b.WriteString(strconv.Quote(col.header))
		}
	}
	return b.String()
}

func (s *CSVFileSink) sinkValidate(stepName string) error {
	if s == nil {
		return newFoxErrf(ErrConfig, stepName, "step %q: nil CSVFileSink", stepName)
	}
	if s.configErr != nil {
		return newFoxErrf(ErrConfig, stepName, "step %q: %v", stepName, s.configErr)
	}
	if strings.TrimSpace(s.path) == "" {
		return newFoxErrf(ErrConfig, stepName, "step %q: CSVFileSink path must not be empty", stepName)
	}
	if len(s.columns) == 0 {
		return newFoxErrf(ErrConfig, stepName, "step %q: CSVFileSink(%q) requires Columns(...) or Fields(...)", stepName, s.path)
	}
	return nil
}

func (s *CSVFileSink) sinkFormatHeader() ([]byte, error) {
	var buf bytes.Buffer
	if s.withBOM {
		buf.WriteString("\xEF\xBB\xBF")
	}
	if !s.noHeader {
		hdr := make([]string, len(s.columns))
		for i, c := range s.columns {
			cell := c.header
			if s.sanitizeFormula {
				cell = sanitizeSinkFormulaCell(cell)
			}
			hdr[i] = cell
		}
		w := csv.NewWriter(&buf)
		if err := w.Write(hdr); err != nil {
			return nil, err
		}
		w.Flush()
		if err := w.Error(); err != nil {
			return nil, err
		}
	}
	return buf.Bytes(), nil
}

func (s *CSVFileSink) sinkFormatRow(scope *varScope, tolerateMissing bool) ([]byte, error) {
	cells := make([]string, len(s.columns))
	for i, c := range s.columns {
		val, err := evalSinkExprString(scope, c.expr, tolerateMissing)
		if err != nil {
			return nil, err
		}
		if s.sanitizeFormula {
			val = sanitizeSinkFormulaCell(val)
		}
		cells[i] = val
	}
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	if err := w.Write(cells); err != nil {
		return nil, err
	}
	w.Flush()
	if err := w.Error(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// JSONLFileSink writes one JSON object line per executed step/row.
type JSONLFileSink struct {
	path       string
	fields     []sinkColumn
	appendMode bool
	trigger    SinkTrigger
	configErr  error
}

// NewJSONLFileSink creates a JSON Lines (`.jsonl`) file sink targeting path.
func NewJSONLFileSink(path string) *JSONLFileSink {
	return &JSONLFileSink{path: path, trigger: SinkOnPass}
}

// Fields defines alternating (jsonKey, valueExpr) pairs. Whole-value `$var` references preserve native JSON types.
func (s *JSONLFileSink) Fields(keyAndExprPairs ...string) *JSONLFileSink {
	if len(keyAndExprPairs) == 0 || len(keyAndExprPairs)%2 != 0 {
		s.configErr = errors.New("JSONLFileSink.Fields requires a non-empty even number of (key, expr) arguments")
		return s
	}
	s.fields = make([]sinkColumn, 0, len(keyAndExprPairs)/2)
	for i := 0; i < len(keyAndExprPairs); i += 2 {
		s.fields = append(s.fields, sinkColumn{header: keyAndExprPairs[i], expr: keyAndExprPairs[i+1]})
	}
	return s
}

// Append opens the JSONL file in append mode across runs.
func (s *JSONLFileSink) Append() *JSONLFileSink {
	s.appendMode = true
	return s
}

// When sets the write trigger (`SinkOnPass` or `SinkAlways`).
func (s *JSONLFileSink) When(trigger SinkTrigger) *JSONLFileSink {
	s.trigger = trigger
	return s
}

func (s *JSONLFileSink) sinkPath() string         { return s.path }
func (s *JSONLFileSink) sinkTrigger() SinkTrigger { return s.trigger }
func (s *JSONLFileSink) sinkAppend() bool         { return s.appendMode }
func (s *JSONLFileSink) sinkConfigSignature() string {
	var b strings.Builder
	fmt.Fprintf(&b, "jsonl|append=%t|fields=%d", s.appendMode, len(s.fields))
	for _, f := range s.fields {
		b.WriteString("|")
		b.WriteString(strconv.Quote(f.header))
	}
	return b.String()
}
func (s *JSONLFileSink) sinkFormatHeader() ([]byte, error) {
	return nil, nil
}

func (s *JSONLFileSink) sinkValidate(stepName string) error {
	if s == nil {
		return newFoxErrf(ErrConfig, stepName, "step %q: nil JSONLFileSink", stepName)
	}
	if s.configErr != nil {
		return newFoxErrf(ErrConfig, stepName, "step %q: %v", stepName, s.configErr)
	}
	if strings.TrimSpace(s.path) == "" {
		return newFoxErrf(ErrConfig, stepName, "step %q: JSONLFileSink path must not be empty", stepName)
	}
	if len(s.fields) == 0 {
		return newFoxErrf(ErrConfig, stepName, "step %q: JSONLFileSink(%q) requires Fields(...)", stepName, s.path)
	}
	return nil
}

func (s *JSONLFileSink) sinkFormatRow(scope *varScope, tolerateMissing bool) ([]byte, error) {
	obj := make(map[string]any, len(s.fields))
	for _, f := range s.fields {
		val, err := evalSinkExprValue(scope, f.expr, tolerateMissing)
		if err != nil {
			return nil, err
		}
		obj[f.header] = val
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(obj); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// LineFileSink writes one formatted plain-text line per executed step/row.
type LineFileSink struct {
	path       string
	template   string
	appendMode bool
	trigger    SinkTrigger
}

// NewLineFileSink creates a plain-text line sink targeting path (e.g. `.Format("$deviceId,$token")`).
func NewLineFileSink(path string) *LineFileSink {
	return &LineFileSink{path: path, trigger: SinkOnPass}
}

// Format sets the line template (a trailing `\n` is appended automatically).
func (s *LineFileSink) Format(template string) *LineFileSink {
	s.template = template
	return s
}

// Append opens the text file in append mode across runs.
func (s *LineFileSink) Append() *LineFileSink {
	s.appendMode = true
	return s
}

// When sets the write trigger (`SinkOnPass` or `SinkAlways`).
func (s *LineFileSink) When(trigger SinkTrigger) *LineFileSink {
	s.trigger = trigger
	return s
}

func (s *LineFileSink) sinkPath() string         { return s.path }
func (s *LineFileSink) sinkTrigger() SinkTrigger { return s.trigger }
func (s *LineFileSink) sinkAppend() bool         { return s.appendMode }
func (s *LineFileSink) sinkConfigSignature() string {
	return fmt.Sprintf("line|append=%t", s.appendMode)
}
func (s *LineFileSink) sinkFormatHeader() ([]byte, error) {
	return nil, nil
}

func (s *LineFileSink) sinkValidate(stepName string) error {
	if s == nil {
		return newFoxErrf(ErrConfig, stepName, "step %q: nil LineFileSink", stepName)
	}
	if strings.TrimSpace(s.path) == "" {
		return newFoxErrf(ErrConfig, stepName, "step %q: LineFileSink path must not be empty", stepName)
	}
	if s.template == "" {
		return newFoxErrf(ErrConfig, stepName, "step %q: LineFileSink(%q) requires Format(...)", stepName, s.path)
	}
	return nil
}

func (s *LineFileSink) sinkFormatRow(scope *varScope, tolerateMissing bool) ([]byte, error) {
	line, err := evalSinkExprString(scope, s.template, tolerateMissing)
	if err != nil {
		return nil, err
	}
	line = strings.TrimRight(line, "\r\n")
	return []byte(line + "\n"), nil
}

func evalSinkExprValue(scope *varScope, expr string, tolerateMissing bool) (any, error) {
	if scope == nil || !strings.Contains(expr, "$") {
		return expr, nil
	}
	val, err := scope.evalValue(expr)
	if err != nil {
		if tolerateMissing {
			return "", nil
		}
		return nil, err
	}
	return val, nil
}

func evalSinkExprString(scope *varScope, expr string, tolerateMissing bool) (string, error) {
	if scope == nil || !strings.Contains(expr, "$") {
		return expr, nil
	}
	val, err := scope.evalValue(expr)
	if err != nil {
		if tolerateMissing {
			return evalSinkStringTolerateMissing(scope, expr), nil
		}
		return "", err
	}
	return formatSinkScalarOrJSON(val), nil
}

func formatSinkScalarOrJSON(val any) string {
	if val == nil {
		return ""
	}
	if str, ok := val.(string); ok {
		return str
	}
	if num, ok := val.(json.Number); ok {
		return num.String()
	}
	switch val.(type) {
	case map[string]any, []any:
		if b, mErr := json.Marshal(val); mErr == nil {
			return string(b)
		}
	}
	return formatScalar(val)
}

func evalSinkStringTolerateMissing(scope *varScope, expr string) string {
	tokens := scanExprTokens(expr)
	if len(tokens) <= 1 {
		return ""
	}
	var b strings.Builder
	last := 0
	for _, tok := range tokens {
		b.WriteString(expr[last:tok.start])
		if tok.isLiteral {
			b.WriteString(tok.literal)
		} else {
			piece := expr[tok.start:tok.end]
			if v, err := scope.evalValue(piece); err == nil {
				b.WriteString(formatSinkScalarOrJSON(v))
			}
		}
		last = tok.end
	}
	b.WriteString(expr[last:])
	return b.String()
}

func sanitizeSinkFormulaCell(s string) string {
	if s == "" {
		return s
	}
	if s[0] == '\t' || s[0] == '\r' || s[0] == '\v' || s[0] == '\f' {
		return "'" + s
	}
	trimmedLeft := strings.TrimLeftFunc(s, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r) || r == '\uFEFF'
	})
	if trimmedLeft == "" {
		return s
	}
	switch trimmedLeft[0] {
	case '=', '+', '@', '|', '\t', '\r':
		return "'" + s
	case '-':
		if f, err := strconv.ParseFloat(strings.TrimSpace(s), 64); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) && trimmedLeft == strings.TrimSpace(s) && s == trimmedLeft {
			return s
		}
		return "'" + s
	default:
		return s
	}
}

const maxOpenSinkHandles = 256

type sinkFileHandle struct {
	mu        sync.Mutex
	signature string
	opened    bool
	file      *os.File
	bw        *bufio.Writer
}

type sinkManager struct {
	mu      sync.Mutex
	handles map[string]*sinkFileHandle
}

func newSinkManager() *sinkManager {
	return &sinkManager{handles: make(map[string]*sinkFileHandle)}
}

func resolveSinkFilePath(rawPath string, scope *varScope, workDir, allowedRoot string) (string, error) {
	p := strings.TrimSpace(rawPath)
	if p == "" {
		return "", newFoxErrf(ErrConfig, "", "FileSink path must not be empty")
	}
	if scope != nil {
		expanded, err := scope.expandPathExpr(p)
		if err != nil {
			return "", wrapFoxErr(ErrConfig, "", err)
		}
		p = strings.TrimSpace(expanded)
	}
	var absPath string
	if filepath.IsAbs(p) {
		if allowedRoot != "" {
			if err := enforceWorkspaceBoundary(allowedRoot, p); err != nil {
				return "", newFoxErrf(ErrGate, "", "FileSink blocked access to path %q outside workspace boundary %q", p, allowedRoot)
			}
		}
		absPath = filepath.Clean(p)
	} else {
		cleaned := filepath.Clean(p)
		if cleaned == ".." || strings.HasPrefix(cleaned, ".."+string(filepath.Separator)) {
			return "", newFoxErrf(ErrGate, "", "FileSink relative path %q must not traverse outside workspace (`..`)", rawPath)
		}
		base := workDir
		if base == "" {
			slashRel := filepath.ToSlash(cleaned)
			cwd, _ := os.Getwd()
			if strings.HasPrefix(slashRel, "reports/") || strings.HasPrefix(slashRel, "fox-reports/") {
				if modRoot := findModuleRoot(cwd); modRoot != "" {
					base = modRoot
				} else {
					base = cwd
				}
			} else if scope != nil && scope.baseDir != "" {
				base = scope.baseDir
			} else {
				base = cwd
			}
		}
		if base == "" {
			base = "."
		}
		absBase, err := filepath.Abs(base)
		if err != nil {
			return "", wrapFoxErr(ErrDelivery, "", err)
		}
		absPath = filepath.Join(absBase, cleaned)
		if err := enforceWorkspaceBoundary(absBase, absPath); err != nil {
			return "", newFoxErrf(ErrGate, "", "FileSink blocked access to path %q outside workspace boundary %q", rawPath, absBase)
		}
		if allowedRoot != "" {
			if err := enforceWorkspaceBoundary(allowedRoot, absPath); err != nil {
				return "", newFoxErrf(ErrGate, "", "FileSink blocked access to path %q outside workspace boundary %q", rawPath, allowedRoot)
			}
		}
	}
	return absPath, nil
}

// writeRecord formats a single row before acquiring the file lock and atomically writes + flushes it.
func (m *sinkManager) writeRecord(stepName string, sink FileSink, scope *varScope, workDir, allowedRoot string, platformMode bool, stepPassed bool, metaVars map[string]any) error {
	if sink == nil {
		return nil
	}
	if platformMode {
		return newFoxErrf(ErrGate, stepName, "step %q: FileSink is disabled in platform mode", stepName)
	}
	if err := sink.sinkValidate(stepName); err != nil {
		return err
	}
	if sink.sinkTrigger() == SinkOnPass && !stepPassed {
		return nil
	}
	if m == nil {
		return newFoxErrf(ErrInternal, stepName, "step %q: uninitialized sinkManager", stepName)
	}

	absPath, err := resolveSinkFilePath(sink.sinkPath(), scope, workDir, allowedRoot)
	if err != nil {
		return err
	}

	// Build a temporary child view overlaying built-in `$_step_*` metadata without mutating active step vars.
	evalScope := scope
	if scope != nil && len(metaVars) > 0 {
		cp := *scope
		mergedStep := make(map[string]any, len(scope.step)+len(metaVars))
		for k, v := range scope.step {
			mergedStep[k] = v
		}
		for k, v := range metaVars {
			mergedStep[k] = v
		}
		cp.step = mergedStep
		evalScope = &cp
	}

	tolerateMissing := sink.sinkTrigger() == SinkAlways && !stepPassed
	rowBytes, err := sink.sinkFormatRow(evalScope, tolerateMissing)
	if err != nil {
		return wrapFoxErr(ErrConfig, stepName, fmt.Errorf("step %q FileSink(%q): %w", stepName, sink.sinkPath(), err))
	}

	handle, err := m.getOrCreateHandle(stepName, absPath, sink)
	if err != nil {
		return err
	}

	handle.mu.Lock()
	defer handle.mu.Unlock()
	if !handle.opened {
		if err := handle.openAndInit(stepName, absPath, allowedRoot, sink); err != nil {
			return err
		}
	}
	if _, err := handle.bw.Write(rowBytes); err != nil {
		return newFoxErrf(ErrDelivery, stepName, "step %q FileSink(%q) write: %w", stepName, sink.sinkPath(), err)
	}
	if err := handle.bw.Flush(); err != nil {
		return newFoxErrf(ErrDelivery, stepName, "step %q FileSink(%q) flush: %w", stepName, sink.sinkPath(), err)
	}
	return nil
}

func (m *sinkManager) getOrCreateHandle(stepName, absPath string, sink FileSink) (*sinkFileHandle, error) {
	sig := sink.sinkConfigSignature()
	m.mu.Lock()
	defer m.mu.Unlock()

	if h, ok := m.handles[absPath]; ok {
		if h.signature != sig {
			return nil, newFoxErrf(ErrConfig, stepName, "step %q: conflicting FileSink configuration for output path %q (%s vs %s)", stepName, sink.sinkPath(), sig, h.signature)
		}
		return h, nil
	}
	if len(m.handles) >= maxOpenSinkHandles {
		return nil, newFoxErrf(ErrConfig, stepName, "step %q: FileSink exceeded maximum %d distinct output files per run", stepName, maxOpenSinkHandles)
	}
	h := &sinkFileHandle{signature: sig}
	m.handles[absPath] = h
	return h, nil
}

func (h *sinkFileHandle) openAndInit(stepName, absPath, allowedRoot string, sink FileSink) error {
	if err := os.MkdirAll(filepath.Dir(absPath), 0o700); err != nil {
		return newFoxErrf(ErrDelivery, stepName, "step %q FileSink create dir: %w", stepName, err)
	}
	flags := os.O_CREATE | os.O_WRONLY | os.O_TRUNC
	if sink.sinkAppend() {
		flags = os.O_CREATE | os.O_RDWR | os.O_APPEND
	}
	f, err := openInWorkspace(allowedRoot, absPath, flags, 0o600)
	if err != nil {
		return newFoxErrf(ErrDelivery, stepName, "step %q FileSink open %q: %w", stepName, sink.sinkPath(), err)
	}
	if chmodErr := f.Chmod(0o600); chmodErr != nil && !errors.Is(chmodErr, os.ErrPermission) && !errors.Is(chmodErr, errors.ErrUnsupported) {
		_ = f.Close()
		return newFoxErrf(ErrDelivery, stepName, "step %q FileSink chmod %q: %w", stepName, sink.sinkPath(), chmodErr)
	}

	writeHdr := true
	if sink.sinkAppend() {
		info, statErr := f.Stat()
		if statErr != nil {
			_ = f.Close()
			return newFoxErrf(ErrDelivery, stepName, "step %q FileSink stat %q: %w", stepName, sink.sinkPath(), statErr)
		}
		if size := info.Size(); size > 0 {
			writeHdr = false
			var last [1]byte
			if _, rErr := f.ReadAt(last[:], size-1); rErr == nil && last[0] != '\n' {
				if _, wErr := f.WriteString("\n"); wErr != nil {
					_ = f.Close()
					return newFoxErrf(ErrDelivery, stepName, "step %q FileSink newline %q: %w", stepName, sink.sinkPath(), wErr)
				}
			}
			_, _ = f.Seek(0, io.SeekEnd)
		}
	}

	bw := bufio.NewWriter(f)
	if writeHdr {
		hdrBytes, hErr := sink.sinkFormatHeader()
		if hErr != nil {
			_ = f.Close()
			return newFoxErrf(ErrDelivery, stepName, "step %q FileSink header %q: %w", stepName, sink.sinkPath(), hErr)
		}
		if len(hdrBytes) > 0 {
			if _, wErr := bw.Write(hdrBytes); wErr != nil {
				_ = f.Close()
				return newFoxErrf(ErrDelivery, stepName, "step %q FileSink write header %q: %w", stepName, sink.sinkPath(), wErr)
			}
			if fErr := bw.Flush(); fErr != nil {
				_ = f.Close()
				return newFoxErrf(ErrDelivery, stepName, "step %q FileSink flush header %q: %w", stepName, sink.sinkPath(), fErr)
			}
		}
	}

	h.file = f
	h.bw = bw
	h.opened = true
	return nil
}

func (m *sinkManager) closeAll() error {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	handles := m.handles
	m.handles = make(map[string]*sinkFileHandle)
	m.mu.Unlock()

	var errs []error
	for p, h := range handles {
		h.mu.Lock()
		if !h.opened || h.file == nil {
			h.mu.Unlock()
			continue
		}
		fErr := h.bw.Flush()
		sErr := h.file.Sync()
		cErr := h.file.Close()
		h.mu.Unlock()
		if err := errors.Join(fErr, sErr, cErr); err != nil {
			errs = append(errs, fmt.Errorf("finalize FileSink %q: %w", p, err))
		}
	}
	if len(errs) > 0 {
		return wrapFoxErr(ErrDelivery, "", errors.Join(errs...))
	}
	return nil
}

func buildDeclarativeSink(stepLabel string, ss *catalogbridge.SinkSpec) (FileSink, error) {
	if ss == nil {
		return nil, newFoxErrf(ErrConfig, stepLabel, "step %q: empty `sink` block", stepLabel)
	}
	p := strings.TrimSpace(ss.Path)
	if p == "" {
		return nil, newFoxErrf(ErrConfig, stepLabel, "step %q `sink.path` is required", stepLabel)
	}
	trigger := SinkOnPass
	switch strings.ToLower(strings.TrimSpace(ss.When)) {
	case "", "on_pass", "pass":
		trigger = SinkOnPass
	case "always":
		trigger = SinkAlways
	default:
		return nil, newFoxErrf(ErrConfig, stepLabel, "step %q `sink.when` must be `on_pass` or `always` (got %q)", stepLabel, ss.When)
	}

	format := strings.ToLower(strings.TrimSpace(ss.Format))
	if format == "" {
		if ss.Line != "" && len(ss.Columns) == 0 && len(ss.Fields) == 0 {
			format = "line"
		} else {
			ext := strings.ToLower(filepath.Ext(p))
			switch ext {
			case ".jsonl", ".ndjson":
				format = "jsonl"
			case ".csv":
				format = "csv"
			default:
				format = "csv"
			}
		}
	}

	switch format {
	case "csv":
		if ss.Line != "" {
			return nil, newFoxErrf(ErrConfig, stepLabel, "step %q CSV `sink` does not support `line` template (set `format: line`)", stepLabel)
		}
		cs := NewCSVFileSink(p).When(trigger)
		if ss.Append {
			cs.Append()
		}
		if ss.NoHeader {
			cs.NoHeader()
		}
		if ss.BOM {
			cs.WithBOM()
		}
		if ss.ForExcel {
			cs.ForExcel()
		}
		if len(ss.Columns) > 0 && len(ss.Fields) > 0 {
			return nil, newFoxErrf(ErrConfig, stepLabel, "step %q `sink` cannot specify both `columns` and `fields`", stepLabel)
		}
		if len(ss.Columns) > 0 {
			pairs := make([]string, 0, len(ss.Columns)*2)
			for _, col := range ss.Columns {
				pairs = append(pairs, col.Header, col.Expr)
			}
			cs.Columns(pairs...)
		} else if len(ss.Fields) > 0 {
			cs.Fields(ss.Fields...)
		} else {
			return nil, newFoxErrf(ErrConfig, stepLabel, "step %q CSV `sink` requires `columns` or `fields`", stepLabel)
		}
		if err := cs.sinkValidate(stepLabel); err != nil {
			return nil, err
		}
		return cs, nil

	case "jsonl", "ndjson":
		if ss.Line != "" {
			return nil, newFoxErrf(ErrConfig, stepLabel, "step %q JSONL `sink` does not support `line` template (set `format: line`)", stepLabel)
		}
		if len(ss.Fields) > 0 && len(ss.Columns) == 0 {
			return nil, newFoxErrf(ErrConfig, stepLabel, "step %q JSONL `sink` does not support headerless `fields`; use `columns` (`[{header, expr}, ...]`)", stepLabel)
		}
		js := NewJSONLFileSink(p).When(trigger)
		if ss.Append {
			js.Append()
		}
		if len(ss.Columns) == 0 {
			return nil, newFoxErrf(ErrConfig, stepLabel, "step %q JSONL `sink` requires `columns` (`[{header, expr}, ...]`)", stepLabel)
		}
		pairs := make([]string, 0, len(ss.Columns)*2)
		for _, col := range ss.Columns {
			if strings.TrimSpace(col.Header) == "" {
				return nil, newFoxErrf(ErrConfig, stepLabel, "step %q JSONL `sink.columns` requires non-empty `header` key", stepLabel)
			}
			pairs = append(pairs, col.Header, col.Expr)
		}
		js.Fields(pairs...)
		if err := js.sinkValidate(stepLabel); err != nil {
			return nil, err
		}
		return js, nil

	case "line", "txt":
		ls := NewLineFileSink(p).Format(ss.Line).When(trigger)
		if ss.Append {
			ls.Append()
		}
		if err := ls.sinkValidate(stepLabel); err != nil {
			return nil, err
		}
		return ls, nil

	default:
		return nil, newFoxErrf(ErrConfig, stepLabel, "step %q `sink.format` must be `csv`, `jsonl`, or `line` (got %q)", stepLabel, ss.Format)
	}
}
