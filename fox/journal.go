package fox

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"
)

type journalEntry struct {
	Type             string      `json:"type"`
	RunID            string      `json:"runId,omitempty"`
	Env              string      `json:"env,omitempty"`
	RedactMode       string      `json:"redactMode,omitempty"`
	RedactPII        *bool       `json:"redactPii,omitempty"`
	StartedAt        *time.Time  `json:"startedAt,omitempty"`
	EndedAt          *time.Time  `json:"endedAt,omitempty"`
	DurationMs       int64       `json:"durationMs,omitempty"`
	Success          *bool       `json:"success,omitempty"`
	Complete         *bool       `json:"complete,omitempty"`
	IncompleteReason string      `json:"incompleteReason,omitempty"`
	CancelledAtMs    int64       `json:"cancelledAtMs,omitempty"`
	Concurrency      int         `json:"concurrency,omitempty"`
	Case             *CaseReport `json:"case,omitempty"`
}

type reportJournal struct {
	f        *os.File
	firstErr error
}

func (j *reportJournal) recordErr(err error) {
	if j != nil && err != nil && j.firstErr == nil {
		j.firstErr = err
	}
}

func (j *reportJournal) Err() error {
	if j == nil {
		return nil
	}
	return j.firstErr
}

func openReportJournal(reportDir string, rep *RunReport) (*reportJournal, error) {
	if strings.TrimSpace(reportDir) == "" || rep == nil {
		return nil, nil
	}
	runDir := rep.ArtifactDir(reportDir)
	if err := os.MkdirAll(runDir, 0755); err != nil {
		return nil, fmt.Errorf("create journal directory: %w", err)
	}
	path := rep.ArtifactPath(reportDir, ".journal.ndjson")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return nil, fmt.Errorf("open journal %q: %w", path, err)
	}
	j := &reportJournal{f: f}
	started := rep.StartedAt
	pii := rep.RedactPII
	j.recordErr(j.writeLine(journalEntry{
		Type:        "header",
		RunID:       rep.RunID,
		Env:         rep.Env,
		RedactMode:  rep.RedactMode,
		RedactPII:   &pii,
		StartedAt:   &started,
		Concurrency: rep.Concurrency,
	}))
	return j, j.firstErr
}

func (j *reportJournal) writeCase(c CaseReport) {
	if j == nil || j.f == nil {
		return
	}
	cp := c
	j.recordErr(j.writeLine(journalEntry{
		Type: "case",
		Case: &cp,
	}))
}

func (j *reportJournal) closeWithFooter(rep *RunReport) {
	if j == nil || j.f == nil {
		return
	}
	if rep != nil {
		ended := rep.EndedAt
		succ := rep.Success
		comp := rep.IsComplete()
		pii := rep.RedactPII
		j.recordErr(j.writeLine(journalEntry{
			Type:             "footer",
			RedactMode:       rep.RedactMode,
			RedactPII:        &pii,
			EndedAt:          &ended,
			DurationMs:       rep.DurationMs,
			Success:          &succ,
			Complete:         &comp,
			IncompleteReason: rep.IncompleteReason,
			CancelledAtMs:    rep.CancelledAtMs,
			Concurrency:      rep.Concurrency,
		}))
	}
	j.recordErr(j.f.Close())
	j.f = nil
}

func (j *reportJournal) writeLine(entry journalEntry) error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(entry); err != nil {
		return err
	}
	if _, err := j.f.Write(buf.Bytes()); err != nil {
		return err
	}
	return j.f.Sync()
}

// LoadRunReportFile parses either a standard *.fox-report.json file or an
// incremental *.journal.ndjson crash-recovery journal into a RunReport.
func LoadRunReportFile(path string) (*RunReport, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("empty report file %q", path)
	}
	isNDJSON := strings.HasSuffix(strings.ToLower(path), ".ndjson") || bytes.HasPrefix(trimmed, []byte(`{"type":"header"`))
	if !isNDJSON {
		var rep RunReport
		if err := json.Unmarshal(raw, &rep); err != nil {
			return nil, err
		}
		return &rep, nil
	}

	rep := &RunReport{
		Success: true,
	}
	sawHeader := false
	sawFooter := false
	sawMidCorrupt := false
	var maxEndedMs int64
	rem := raw
	for len(rem) > 0 {
		var rawLine []byte
		var hasNewline bool
		rawLine, rem, hasNewline = bytes.Cut(rem, []byte("\n"))
		line := bytes.TrimSpace(rawLine)
		if len(line) == 0 {
			continue
		}
		var entry journalEntry
		if err := json.Unmarshal(line, &entry); err != nil {
			// Tolerate truncated final trailing line after abrupt SIGKILL / power loss,
			// while flagging mid-file corruption if additional non-empty lines follow.
			if hasNewline && len(bytes.TrimSpace(rem)) > 0 {
				sawMidCorrupt = true
			}
			break
		}
		switch entry.Type {
		case "header":
			sawHeader = true
			rep.RunID = entry.RunID
			rep.Env = entry.Env
			rep.RedactMode = entry.RedactMode
			if entry.RedactPII != nil {
				rep.RedactPII = *entry.RedactPII
			}
			if entry.StartedAt != nil {
				rep.StartedAt = *entry.StartedAt
			}
			if entry.Concurrency > 0 {
				rep.Concurrency = entry.Concurrency
			}
		case "case":
			if entry.Case != nil {
				rep.Cases = append(rep.Cases, *entry.Case)
				if entry.Case.State != "passed" && entry.Case.State != "skipped" {
					rep.Success = false
				}
				if entry.Case.EndedAtMs > maxEndedMs {
					maxEndedMs = entry.Case.EndedAtMs
				}
			}
		case "footer":
			sawFooter = true
			if entry.RedactMode != "" {
				rep.RedactMode = entry.RedactMode
			}
			if entry.RedactPII != nil && *entry.RedactPII {
				rep.RedactPII = true
			}
			if entry.EndedAt != nil {
				rep.EndedAt = *entry.EndedAt
			}
			rep.DurationMs = entry.DurationMs
			if entry.Success != nil {
				rep.Success = *entry.Success
			}
			rep.Complete = entry.Complete
			rep.IncompleteReason = entry.IncompleteReason
			rep.CancelledAtMs = entry.CancelledAtMs
			if entry.Concurrency > 0 {
				rep.Concurrency = entry.Concurrency
			}
		}
	}
	if sawMidCorrupt {
		sawFooter = false
		comp := false
		rep.Complete = &comp
		rep.Success = false
		rep.IncompleteReason = "journal_corrupt_line"
	}
	if !sawHeader && len(rep.Cases) == 0 {
		return nil, fmt.Errorf("no valid journal records found in %q", path)
	}
	if !sawFooter {
		comp := false
		rep.Complete = &comp
		rep.Success = false
		if rep.IncompleteReason == "" {
			rep.IncompleteReason = "journal_unclosed"
		}
		if maxEndedMs > 0 {
			rep.EndedAt = time.UnixMilli(maxEndedMs)
			if !rep.StartedAt.IsZero() {
				if rep.EndedAt.Before(rep.StartedAt) {
					rep.EndedAt = rep.StartedAt
				}
				rep.DurationMs = rep.EndedAt.Sub(rep.StartedAt).Milliseconds()
			}
		} else if !rep.StartedAt.IsZero() {
			rep.EndedAt = rep.StartedAt
		}
	}
	return rep, nil
}
