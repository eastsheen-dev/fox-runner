package fox

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// RunReport is the complete structured result of one Runner.Run invocation.
type RunReport struct {
	RunID            string    `json:"runId"`
	Env              string    `json:"env"`
	RedactMode       string    `json:"redactMode,omitempty"`
	RedactPII        bool      `json:"redactPii,omitempty"`
	StartedAt        time.Time `json:"startedAt"`
	EndedAt          time.Time `json:"endedAt"`
	DurationMs       int64     `json:"durationMs"`
	Success          bool      `json:"success"`
	Complete         *bool     `json:"complete,omitempty"`
	IncompleteReason string    `json:"incompleteReason,omitempty"`
	CancelledAtMs    int64     `json:"cancelledAtMs,omitempty"`
	// Concurrency is the case-level worker count of a concurrent suite run.
	// It is omitted for serial runs.
	Concurrency int          `json:"concurrency,omitempty"`
	Cases       []CaseReport `json:"cases"`
}

// IsComplete reports whether the run completed cleanly (defaults to true for legacy reports).
func (r *RunReport) IsComplete() bool {
	return r == nil || r.Complete == nil || *r.Complete
}

// CaseReport captures one TestCase execution.
type CaseReport struct {
	ID              string         `json:"id,omitempty"`
	RowName         string         `json:"rowName,omitempty"`
	Name            string         `json:"name"`
	Tags            []string       `json:"tags,omitempty"`
	BaseURL         string         `json:"baseUrl,omitempty"`
	State           string         `json:"state"`
	SkipReason      string         `json:"skipReason,omitempty"`
	StartedAtMs     int64          `json:"startedAtMs"`
	EndedAtMs       int64          `json:"endedAtMs"`
	DurationMs      int64          `json:"durationMs"`
	Steps           []StepReport   `json:"steps"`
	Exports         map[string]any `json:"exports,omitempty"`
	DeclaredExports []string       `json:"declaredExports,omitempty"`
	SensitiveVars   []string       `json:"sensitiveVars,omitempty"`
	RedactMode      string         `json:"redactMode,omitempty"`
	RedactPII       bool           `json:"redactPii,omitempty"`
	AbortedRun      bool           `json:"abortedRun,omitempty"`
	Error           string         `json:"error,omitempty"`
	ErrorKind       ErrKind        `json:"errorKind,omitempty"`

	redactedInProcessMode RedactMode
	redactedInProcessPII  bool
}

// AttemptRecord captures one transport attempt when retries occur.
type AttemptRecord struct {
	Attempt    int    `json:"attempt"`
	Wrote      bool   `json:"wrote"`
	Error      string `json:"error,omitempty"`
	DurationMs int64  `json:"durationMs"`
}

// RedirectHop captures one HTTP redirect followed during a RequestStep.
type RedirectHop struct {
	StatusCode int    `json:"statusCode"`
	Method     string `json:"method"`
	FromURL    string `json:"fromUrl"`
	ToURL      string `json:"toUrl"`
	ReqID      string `json:"reqId,omitempty"`
}

// MultipartFieldRecord captures structured multipart/form-data fields for shell-safe cURL rendering.
type MultipartFieldRecord struct {
	Name        string `json:"name"`
	Value       string `json:"value,omitempty"`
	FilePath    string `json:"filePath,omitempty"`
	FileName    string `json:"fileName,omitempty"`
	ContentType string `json:"contentType,omitempty"`
	IsFile      bool   `json:"isFile,omitempty"`
}

// AIScorecardSummary persists the deterministic runtime 4-layer AI evaluation
// decision on a UseAI StepReport so HTML and downstream reports never need to
// re-evaluate a truncated or redacted LLM response body.
type AIScorecardSummary struct {
	TotalScore          int            `json:"totalScore"`
	PassThreshold       int            `json:"passThreshold"`
	Decision            string         `json:"decision"`
	ScoreSource         string         `json:"scoreSource,omitempty"`
	PreconditionBlocked bool           `json:"preconditionBlocked,omitempty"`
	RouteUnreasonable   bool           `json:"routeUnreasonable,omitempty"`
	VetoTriggered       []string       `json:"vetoTriggered,omitempty"`
	Metrics             map[string]int `json:"metrics,omitempty"`
	KeyPointsHit        []string       `json:"keyPointsHit,omitempty"`
	KeyPointsMissed     []string       `json:"keyPointsMissed,omitempty"`
	Reason              string         `json:"reason,omitempty"`
}

// LoopExchangeRecord stores compact submission evidence for non-final HTTP
// polling iterations executed inside RequestStep.Loop so safe-report/v1 reflects
// the true physical submission count without duplicating multi-megabyte bodies.
type LoopExchangeRecord struct {
	Iteration                int             `json:"iteration"`
	Attempts                 []AttemptRecord `json:"attempts,omitempty"`
	Redirects                []RedirectHop   `json:"redirects,omitempty"`
	Request                  *RequestRecord  `json:"request,omitempty"`
	Response                 *ResponseRecord `json:"response,omitempty"`
	requestHarvestIncomplete bool
}

// StepReport captures one step execution (HTTP request or nested CallRefCase).
type StepReport struct {
	StepID                   string               `json:"stepId"`
	Name                     string               `json:"name"`
	Type                     StepType             `json:"type"`
	State                    string               `json:"state"`
	SkipReason               string               `json:"skipReason,omitempty"`
	StartedAtMs              int64                `json:"startedAtMs"`
	EndedAtMs                int64                `json:"endedAtMs"`
	DurationMs               int64                `json:"durationMs"`
	LoopIterations           int                  `json:"loopIterations,omitempty"`
	LoopExchanges            []LoopExchangeRecord `json:"loopExchanges,omitempty"`
	AIJudge                  bool                 `json:"aiJudge,omitempty"`
	AIScorecard              *AIScorecardSummary  `json:"aiScorecard,omitempty"`
	omitted                  bool
	requestHarvestIncomplete bool
	Attempts                 []AttemptRecord    `json:"attempts,omitempty"`
	Redirects                []RedirectHop      `json:"redirects,omitempty"`
	Warnings                 []string           `json:"warnings,omitempty"`
	Request                  *RequestRecord     `json:"request,omitempty"`
	Response                 *ResponseRecord    `json:"response,omitempty"`
	Extractions              []ExtractionRecord `json:"extractions,omitempty"`
	Assertions               []AssertionRecord  `json:"assertions,omitempty"`
	SubCase                  *CaseReport        `json:"subCase,omitempty"`
	Error                    string             `json:"error,omitempty"`
	ErrorKind                ErrKind            `json:"errorKind,omitempty"`
}

// RequestRecord stores the actual HTTP request sent.
type RequestRecord struct {
	ReqID           string                 `json:"reqId,omitempty"`
	SubmittedAtMs   int64                  `json:"submittedAtMs,omitempty"`
	Method          string                 `json:"method"`
	URL             string                 `json:"url"`
	Headers         map[string]string      `json:"headers,omitempty"`
	Body            string                 `json:"body,omitempty"`
	BodyBytes       int                    `json:"bodyBytes,omitempty"`
	BodySHA256      string                 `json:"bodySha256,omitempty"`
	BodyTruncated   bool                   `json:"bodyTruncated,omitempty"`
	MultipartCurl   []string               `json:"multipartCurl,omitempty"`
	MultipartFields []MultipartFieldRecord `json:"multipartFields,omitempty"`
	Protocol        string                 `json:"protocol,omitempty"`
	Wrote           bool                   `json:"wrote,omitempty"`
	WriteUncertain  bool                   `json:"writeUncertain,omitempty"`
}

// StageDurationsRecord captures real HTTP lifecycle phase timings in milliseconds.
type StageDurationsRecord struct {
	DNS     int64 `json:"dns"`
	Connect int64 `json:"connect"`
	TLS     int64 `json:"tls"`
	Write   int64 `json:"write"`
	TTFB    int64 `json:"ttfb"`
	Read    int64 `json:"read"`
	Total   int64 `json:"total"`
	Reused  bool  `json:"reused,omitempty"`
}

// ResponseRecord stores the actual HTTP response received.
type ResponseRecord struct {
	StatusCode       int                   `json:"statusCode"`
	Proto            string                `json:"proto,omitempty"`
	Headers          http.Header           `json:"headers,omitempty"`
	Body             string                `json:"body,omitempty"`
	Size             int                   `json:"size,omitempty"`
	Truncated        bool                  `json:"truncated,omitempty"`
	DisplayTruncated bool                  `json:"displayTruncated,omitempty"`
	SHA256           string                `json:"sha256,omitempty"`
	Encoding         string                `json:"encoding,omitempty"`
	DurationMs       int64                 `json:"durationMs"`
	StageDurations   *StageDurationsRecord `json:"stageDurationsMs,omitempty"`
}

// DefaultReportDir is the default root directory for execution report artifacts.
const DefaultReportDir = "reports"

// ReportFormat identifies an output artifact format generated by Runner or CLI.
type ReportFormat string

const (
	ReportFormatJSON  ReportFormat = "json"
	ReportFormatSafe  ReportFormat = "safe"
	ReportFormatHTML  ReportFormat = "html"
	ReportFormatJUnit ReportFormat = "junit"
	ReportFormatAll   ReportFormat = "all"
	ReportFormatNone  ReportFormat = "none"
)

// DefaultReportFormats returns the full set of standard report artifacts emitted
// into ReportDir when no explicit format filter is configured.
func DefaultReportFormats() []ReportFormat {
	return []ReportFormat{
		ReportFormatJSON,
		ReportFormatSafe,
		ReportFormatHTML,
		ReportFormatJUnit,
	}
}

// ParseReportFormats parses a comma-separated report format specification
// (e.g. "", "all", "junit", "junit,html", "none") into a deduplicated list of
// active formats. An empty spec defaults to all 4 standard formats.
func ParseReportFormats(spec string) ([]ReportFormat, error) {
	trimmed := strings.TrimSpace(spec)
	if trimmed == "" {
		return DefaultReportFormats(), nil
	}
	parts := strings.Split(trimmed, ",")
	var out []ReportFormat
	seen := make(map[ReportFormat]bool, 4)
	sawNone := false
	sawOther := false
	addFmt := func(f ReportFormat) {
		if !seen[f] {
			seen[f] = true
			out = append(out, f)
		}
	}
	for _, raw := range parts {
		tok := strings.ToLower(strings.TrimSpace(raw))
		if tok == "" {
			continue
		}
		switch tok {
		case "all":
			sawOther = true
			for _, f := range DefaultReportFormats() {
				addFmt(f)
			}
		case "none", "off":
			sawNone = true
		case "json", "fox", "fox-report":
			sawOther = true
			addFmt(ReportFormatJSON)
		case "safe", "safe-report", "safev1":
			sawOther = true
			addFmt(ReportFormatSafe)
		case "html":
			sawOther = true
			addFmt(ReportFormatHTML)
		case "junit", "junit-xml", "xml":
			sawOther = true
			addFmt(ReportFormatJUnit)
		default:
			return nil, newFoxErrf(ErrConfig, "", "invalid report format %q (expected all, none, junit, html, json, or safe)", raw)
		}
	}
	if sawNone && sawOther {
		return nil, newFoxErrf(ErrConfig, "", "report format %q cannot combine 'none' with other formats", spec)
	}
	if sawNone {
		return []ReportFormat{}, nil
	}
	if len(out) == 0 {
		return DefaultReportFormats(), nil
	}
	return out, nil
}

var reportBaseSanitizeRe = regexp.MustCompile(`[^A-Za-z0-9_.-]+`)

// ReportDateDir returns the local YYYY-MM-DD date directory segment for this run.
func (r *RunReport) ReportDateDir() string {
	if r != nil && !r.StartedAt.IsZero() {
		return r.StartedAt.Local().Format("2006-01-02")
	}
	return time.Now().Local().Format("2006-01-02")
}

// ReportBaseName returns a filesystem- and URL-safe prefix for grouping
// artifacts of a single run (<base>.html, <base>.fox-report.json, etc.).
// When RunID is unset, it formats StartedAt in readable local timestamp
// format (2006-01-02_15-04-05.000).
func (r *RunReport) ReportBaseName() string {
	if r != nil {
		if raw := strings.TrimSpace(r.RunID); raw != "" {
			clean := strings.Trim(reportBaseSanitizeRe.ReplaceAllString(raw, "_"), "_.-")
			if clean != "" {
				return clean
			}
		}
		if !r.StartedAt.IsZero() {
			return r.StartedAt.Local().Format("2006-01-02_15-04-05.000")
		}
	}
	return "fox-report"
}

// ArtifactDir returns `<rootDir>/<YYYY-MM-DD>/<ReportBaseName()>` grouping all
// artifacts produced by a single execution run.
func (r *RunReport) ArtifactDir(rootDir string) string {
	return filepath.Join(rootDir, r.ReportDateDir(), r.ReportBaseName())
}

// ArtifactPath returns `<rootDir>/<YYYY-MM-DD>/<base>/<base><ext>` (for example,
// `reports/2026-12-09/2026-12-09_13-55-48.699/2026-12-09_13-55-48.699.html`).
func (r *RunReport) ArtifactPath(rootDir, ext string) string {
	return filepath.Join(r.ArtifactDir(rootDir), r.ReportBaseName()+ext)
}

// ExtractionRecord stores one variable extraction observation.
type ExtractionRecord struct {
	Name  string `json:"name"`
	Expr  string `json:"expr"`
	Type  string `json:"type,omitempty"`
	Value any    `json:"value"`
	Error string `json:"error,omitempty"`
}

// AssertionRecord stores one assertion evaluation.
type AssertionRecord struct {
	Description string `json:"description,omitempty"`
	Field       string `json:"field"`
	Kind        string `json:"kind"`
	Passed      bool   `json:"passed"`
	Actual      any    `json:"actual"`
	Expected    any    `json:"expected"`
	Message     string `json:"message,omitempty"`
}

// MarshalJSONBytes encodes the RunReport as indented JSON without HTML escaping.
// When an imported or deserialized RunReport declares RedactMode != "off" or
// RedactPII without proven in-process redaction, MarshalJSONBytes enforces an
// independent output-time redaction pass on a cloned copy before marshaling.
func (r *RunReport) MarshalJSONBytes() ([]byte, error) {
	target := r
	if r != nil && ((r.RedactMode != "" && r.RedactMode != string(RedactOff)) || r.RedactPII) {
		probeMode := RedactMode(r.RedactMode)
		if probeMode == "" || probeMode == RedactOff {
			probeMode = RedactMask
		}
		probeRed := NewRedactor(probeMode, r.RedactPII)
		needVerify := r.IncompleteReason != ""
		if !needVerify {
			for i := range r.Cases {
				if caseNeedsRedaction(&r.Cases[i], probeRed) {
					needVerify = true
					break
				}
			}
		}
		if needVerify {
			redacted, err := r.prepareRedactedForJUnit(probeRed)
			if err != nil {
				return nil, err
			}
			target = redacted
		}
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(target); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// WriteJSON writes the RunReport JSON atomically to path, creating parent directories if needed.
func (r *RunReport) WriteJSON(path string) error {
	return r.WriteJSONWithRedactor(path, nil)
}

// WriteJSONWithRedactor enforces an optional redaction floor on a cloned copy of r
// before writing the RunReport JSON atomically to path.
func (r *RunReport) WriteJSONWithRedactor(path string, red *Redactor) error {
	if r == nil {
		return fmt.Errorf("nil run report")
	}
	target, err := r.prepareRedactedForJUnit(red)
	if err != nil {
		return err
	}
	raw, err := target.MarshalJSONBytes()
	if err != nil {
		return err
	}
	perm := os.FileMode(0600)
	if target.RedactMode != "" && target.RedactMode != string(RedactOff) {
		perm = 0644
	}
	return writeReportFileAtomic(path, raw, perm)
}

func writeReportFileAtomic(outPath string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(outPath)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return fmt.Errorf("create report directory: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".fox-report-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}
	if err := tmp.Chmod(perm); err != nil {
		cleanup()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, outPath); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}
