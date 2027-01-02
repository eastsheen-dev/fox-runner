package fox

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// MarshalHTML renders a self-contained, zero-CDN HTML collection report matching
// the Fox Runner test collection report design.
func (r *RunReport) MarshalHTML() ([]byte, error) {
	return r.MarshalHTMLWithOptions(SafeReportOptions{})
}

// MarshalHTMLWithOptions renders a self-contained, zero-CDN HTML collection
// report using the provided SafeReportOptions metadata.
func (r *RunReport) MarshalHTMLWithOptions(opts SafeReportOptions) ([]byte, error) {
	if r == nil {
		return nil, fmt.Errorf("nil run report")
	}
	reportForHTML := r
	htmlRed := opts.Redactor
	if htmlRed == nil || htmlRed.IsOff() {
		wantMode := RedactMode(r.RedactMode)
		if wantMode == RedactOff || wantMode == "" {
			if r.RedactPII {
				wantMode = RedactMask
			} else {
				wantMode = RedactOff
			}
		}
		if wantMode != RedactOff {
			htmlRed = NewRedactor(wantMode, r.RedactPII)
		}
	} else if r.RedactMode != "" || r.RedactPII {
		wantMode := clampRedactMode(htmlRed.Mode(), RedactMode(r.RedactMode))
		if wantMode != htmlRed.Mode() || (r.RedactPII && !htmlRed.PII()) {
			pii := htmlRed.PII() || r.RedactPII
			htmlRed = htmlRed.CloneWith(wantMode, &pii)
		}
	}
	if htmlRed != nil && !htmlRed.IsOff() {
		runMode := RedactMode(r.RedactMode)
		needAny := false
		for i := range r.Cases {
			if caseNeedsRedaction(&r.Cases[i], htmlRed) {
				needAny = true
				break
			}
		}
		if needAny || r.IncompleteReason != "" {
			cloned := *r
			cloned.IncompleteReason = scrubIncompleteReasonWithCases(htmlRed, r.IncompleteReason, r.Cases)
			if redactModeRank(runMode) < redactModeRank(htmlRed.Mode()) {
				cloned.RedactMode = string(htmlRed.Mode())
			}
			if htmlRed.PII() {
				cloned.RedactPII = true
			}
			if needAny && len(r.Cases) > 0 {
				rawCases, cErr := json.Marshal(r.Cases)
				if cErr != nil {
					return nil, fmt.Errorf("clone report cases for html redaction: %w", cErr)
				}
				var clonedCases []CaseReport
				dec := json.NewDecoder(bytes.NewReader(rawCases))
				dec.UseNumber()
				if dErr := dec.Decode(&clonedCases); dErr != nil {
					return nil, fmt.Errorf("decode cloned report cases for html redaction: %w", dErr)
				}
				for i := range clonedCases {
					ensureCaseRedacted(&clonedCases[i], htmlRed)
				}
				cloned.Cases = clonedCases
			}
			reportForHTML = &cloned
		}
	}
	view := buildHTMLReportView(reportForHTML, opts)
	rawJSON, err := json.Marshal(view)
	if err != nil {
		return nil, fmt.Errorf("marshal html report payload: %w", err)
	}
	data := struct {
		View     htmlReportView
		DataJSON template.JS
	}{
		View:     view,
		DataJSON: template.JS(rawJSON),
	}
	var buf bytes.Buffer
	if err := htmlReportTmpl.Execute(&buf, data); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// WriteHTML writes the self-contained HTML report to path with browser-readable
// permissions (0755 dir / 0644 file).
func (r *RunReport) WriteHTML(path string) error {
	return r.WriteHTMLWithOptions(path, SafeReportOptions{})
}

// WriteHTMLWithOptions writes the self-contained HTML report with platform
// metadata to path using browser-readable permissions (0755 dir / 0644 file).
func (r *RunReport) WriteHTMLWithOptions(path string, opts SafeReportOptions) error {
	raw, err := r.MarshalHTMLWithOptions(opts)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return fmt.Errorf("create html report directory: %w", err)
	}
	return os.WriteFile(path, raw, 0644)
}

type htmlKPIStats struct {
	TotalDurationMs  int64 `json:"totalDurationMs"`
	AvgDurationMs    int64 `json:"avgDurationMs"`
	TotalRequests    int   `json:"totalRequests"`
	PassedRequests   int   `json:"passedRequests"`
	FailedRequests   int   `json:"failedRequests"`
	FailedAssertions int   `json:"failedAssertions"`
	TotalAssertions  int   `json:"totalAssertions"`
	PassedAssertions int   `json:"passedAssertions"`
	CasesTotal       int   `json:"casesTotal"`
	CasesPassed      int   `json:"casesPassed"`
	CasesFailed      int   `json:"casesFailed"`
	CasesSkipped     int   `json:"casesSkipped"`
}

type htmlHeaderKV struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type htmlBindingRow struct {
	Name  string `json:"name"`
	Expr  string `json:"expr"`
	Type  string `json:"type"`
	Value string `json:"value"`
	Error string `json:"error,omitempty"`
}

type htmlAssertionRow struct {
	Selector    string `json:"selector"`
	Operator    string `json:"operator"`
	Expected    string `json:"expected"`
	Actual      string `json:"actual"`
	Passed      bool   `json:"passed"`
	Description string `json:"description,omitempty"`
	Message     string `json:"message,omitempty"`
}

type htmlLogEntry struct {
	Timestamp  string `json:"timestamp"`
	Level      string `json:"level"`
	ReqID      string `json:"req"`
	TraceID    string `json:"traceId"`
	Tag        string `json:"tag"`
	Summary    string `json:"summary"`
	DetailJSON string `json:"detailJson,omitempty"`
}

type htmlStepDetail struct {
	Index            int                    `json:"index"`
	ReqID            string                 `json:"reqid"`
	Title            string                 `json:"title"`
	CaseName         string                 `json:"caseName"`
	CaseKey          string                 `json:"caseKey,omitempty"`
	CaseBaseName     string                 `json:"caseBaseName,omitempty"`
	EndpointMethod   string                 `json:"endpointMethod,omitempty"`
	EndpointPath     string                 `json:"endpointPath,omitempty"`
	EndpointKey      string                 `json:"endpointKey,omitempty"`
	State            string                 `json:"state"`
	Skipped          bool                   `json:"skipped"`
	DurationMs       int64                  `json:"durationMs"`
	TraceID          string                 `json:"traceId"`
	Method           string                 `json:"method"`
	URL              string                 `json:"url"`
	SentAt           string                 `json:"sentAt"`
	EndedAt          string                 `json:"endedAt"`
	RequestHeaders   []htmlHeaderKV         `json:"requestHeaders"`
	RequestHeaderTxt string                 `json:"requestHeaderText"`
	RequestBodyRaw   *string                `json:"requestBodyRaw"`
	RequestTruncated bool                   `json:"requestTruncated,omitempty"`
	MultipartCurl    []string               `json:"multipartCurl,omitempty"`
	MultipartFields  []MultipartFieldRecord `json:"multipartFields,omitempty"`
	Bindings         []htmlBindingRow       `json:"bindings"`
	HasResponse      bool                   `json:"hasResponse"`
	StatusCode       int                    `json:"statusCode"`
	Proto            string                 `json:"proto"`
	BodyBytes        int                    `json:"bodyBytes"`
	BodySizeText     string                 `json:"bodySizeText"`
	ResponseHeaders  []htmlHeaderKV         `json:"responseHeaders"`
	ResponseHdrTxt   string                 `json:"responseHeaderText"`
	ResponseBodyRaw  *string                `json:"responseBodyRaw"`
	Assertions       []htmlAssertionRow     `json:"assertions"`
	AssertionsPassed int                    `json:"assertionsPassed"`
	AssertionsTotal  int                    `json:"assertionsTotal"`
	LoopIterations   int                    `json:"loopIterations,omitempty"`
	StageDurations   StageDurationsRecord   `json:"stageDurations"`
	Logs             []htmlLogEntry         `json:"logs"`
	RawLog           string                 `json:"rawLog"`
	ErrorCode        string                 `json:"errorCode,omitempty"`
	OccurPhase       string                 `json:"occurPhase,omitempty"`
	OpPhase          string                 `json:"opPhase,omitempty"`
	Category         string                 `json:"category,omitempty"`
	ErrorMessage     string                 `json:"errorMessage,omitempty"`
	SkipReason       string                 `json:"skipReason,omitempty"`
}

type htmlReportView struct {
	Title            string           `json:"title"`
	RunID            string           `json:"runId"`
	BaseName         string           `json:"baseName"`
	Env              string           `json:"env"`
	EnvUpper         string           `json:"envUpper"`
	RedactMode       string           `json:"redactMode,omitempty"`
	Complete         bool             `json:"complete"`
	IncompleteReason string           `json:"incompleteReason,omitempty"`
	State            string           `json:"state"`
	StartedAt        string           `json:"startedAt"`
	EndedAt          string           `json:"endedAt"`
	KPI              htmlKPIStats     `json:"kpi"`
	ErrorCode        string           `json:"errorCode,omitempty"`
	ErrorMessage     string           `json:"errorMessage,omitempty"`
	OccurPhase       string           `json:"occurPhase,omitempty"`
	OpPhase          string           `json:"opPhase,omitempty"`
	Category         string           `json:"category,omitempty"`
	SnapshotJSON     string           `json:"snapshotJson"`
	MultiCase        bool             `json:"multiCase"`
	Steps            []htmlStepDetail `json:"steps"`
}

func buildHTMLReportView(r *RunReport, opts SafeReportOptions) htmlReportView {
	runID := nonEmptyOr(r.RunID, r.ReportBaseName())
	baseName := r.ReportBaseName()
	env := nonEmptyOr(r.Env, nonEmptyOr(opts.EnvironmentID, "local"))
	envUpper := strings.ToUpper(env)

	overallState := "passed"
	if !r.Success {
		overallState = "failed"
	}

	title := "测试集合报告"
	if len(r.Cases) == 1 && strings.TrimSpace(r.Cases[0].Name) != "" {
		title = strings.TrimSpace(r.Cases[0].Name)
	} else if cid := strings.TrimSpace(opts.CollectionID); cid != "" && cid != "fox-collection" {
		title = cid
	} else if len(r.Cases) > 1 {
		title = fmt.Sprintf("测试集合报告（%d 个用例）", len(r.Cases))
	}

	htmlBodyMax := opts.HTMLBodyMaxBytes
	if htmlBodyMax <= 0 {
		htmlBodyMax = defaultHTMLBodyKB * 1024
	}

	view := htmlReportView{
		Title:            title,
		RunID:            runID,
		BaseName:         baseName,
		Env:              env,
		EnvUpper:         envUpper,
		RedactMode:       strings.TrimSpace(r.RedactMode),
		Complete:         r.IsComplete(),
		IncompleteReason: r.IncompleteReason,
		State:            overallState,
		StartedAt:        formatReportTimestamp(r.StartedAt),
		EndedAt:          formatReportTimestamp(r.EndedAt),
		MultiCase:        len(r.Cases) > 1,
		Steps:            make([]htmlStepDetail, 0),
	}

	var (
		sumReqDurMs    int64
		sumBizReqDurMs int64
		bizReqCount    int
		reqCounter     int
	)

	for idx, c := range r.Cases {
		view.KPI.CasesTotal++
		if c.State == "passed" {
			view.KPI.CasesPassed++
		} else if c.State == "skipped" {
			view.KPI.CasesSkipped++
		} else {
			view.KPI.CasesFailed++
		}
		caseName := nonEmptyOr(c.Name, fmt.Sprintf("case-%d", idx+1))
		caseBaseName := caseName
		if c.RowName != "" {
			suffix := "[" + c.RowName + "]"
			if strings.HasSuffix(caseBaseName, suffix) && len(caseBaseName) > len(suffix) {
				caseBaseName = strings.TrimSuffix(caseBaseName, suffix)
			}
		}
		caseKey := nonEmptyOr(c.ID, caseBaseName)

		beforeSteps := len(view.Steps)
		var walk func(prefix string, list []StepReport)
		walk = func(prefix string, list []StepReport) {
			for _, st := range list {
				stepTitle := st.Name
				if prefix != "" && stepTitle != "" && prefix != stepTitle {
					stepTitle = prefix + " / " + stepTitle
				} else if prefix != "" {
					stepTitle = prefix
				}
				if st.SubCase != nil {
					if len(st.SubCase.Steps) == 1 {
						single := st.SubCase.Steps[0]
						if stepTitle != "" {
							single.Name = stepTitle
						} else if single.Name == "" {
							single.Name = st.SubCase.Name
						}
						walk("", []StepReport{single})
					} else {
						subPrefix := stepTitle
						if subPrefix == "" {
							subPrefix = st.SubCase.Name
						}
						walk(subPrefix, st.SubCase.Steps)
					}
					needWrapperStep := len(st.SubCase.Steps) == 0 ||
						(st.State != "passed" && st.State != "skipped" && !subCaseHasNonPassedStep(st.SubCase))
					if !needWrapperStep {
						continue
					}
				}

				reqCounter++
				reqID := ""
				if st.Request != nil && isHex32(strings.ToLower(strings.TrimSpace(st.Request.ReqID))) {
					reqID = strings.ToLower(strings.TrimSpace(st.Request.ReqID))
				} else {
					reqID = deriveGUID32(fmt.Sprintf("%s|%d|%s|%s", runID, reqCounter, stepTitle, st.StepID))
				}
				detail := buildHTMLStepDetail(len(view.Steps)+1, reqID, nonEmptyOr(stepTitle, st.StepID), caseName, caseKey, caseBaseName, st, htmlBodyMax)
				view.Steps = append(view.Steps, detail)

				if st.State != "skipped" && (st.Request != nil || st.Type == StepTypeRequest) {
					view.KPI.TotalRequests++
					requestMs := detail.DurationMs
					if st.Response != nil {
						requestMs = st.Response.DurationMs
					}
					sumReqDurMs += requestMs
					if !st.AIJudge {
						bizReqCount++
						sumBizReqDurMs += requestMs
					}
					if detail.State == "passed" {
						view.KPI.PassedRequests++
					} else {
						view.KPI.FailedRequests++
					}
				}
				view.KPI.TotalAssertions += detail.AssertionsTotal
				view.KPI.PassedAssertions += detail.AssertionsPassed
				view.KPI.FailedAssertions += (detail.AssertionsTotal - detail.AssertionsPassed)

				if !r.Success && view.ErrorMessage == "" && detail.ErrorMessage != "" {
					view.ErrorCode = detail.ErrorCode
					view.ErrorMessage = detail.ErrorMessage
					view.OccurPhase = detail.OccurPhase
					view.OpPhase = detail.OpPhase
					view.Category = detail.Category
				}
			}
		}
		walk("", c.Steps)

		// Preserve cases without steps (e.g., pre-step config error, skipped case, or empty 0-step case).
		if len(view.Steps) == beforeSteps {
			reqCounter++
			state := nonEmptyOr(c.State, overallState)
			skipped := state == "skipped"
			skipReason := ""
			if skipped {
				skipReason = nonEmptyOr(c.SkipReason, "skipped")
			}
			caseReqID := deriveGUID32(fmt.Sprintf("%s|case|%d|%s", runID, idx+1, caseName))
			endedStr := formatUnixMs(c.EndedAtMs)
			if c.EndedAtMs <= 0 && c.StartedAtMs > 0 {
				endedStr = formatUnixMs(c.StartedAtMs + c.DurationMs)
			}
			detail := htmlStepDetail{
				Index:        len(view.Steps) + 1,
				ReqID:        caseReqID,
				Title:        caseName,
				CaseName:     caseName,
				CaseKey:      caseKey,
				CaseBaseName: caseBaseName,
				State:        state,
				Skipped:      skipped,
				DurationMs:   c.DurationMs,
				TraceID:      caseReqID,
				SentAt:       formatUnixMs(c.StartedAtMs),
				EndedAt:      endedStr,
				ErrorMessage: c.Error,
				SkipReason:   skipReason,
			}
			if state != "passed" && state != "skipped" {
				detail.ErrorCode = "case_failed"
				detail.OccurPhase = "preparing"
				detail.OpPhase = "setup"
				detail.Category = "config"
				if view.ErrorMessage == "" {
					view.ErrorCode = detail.ErrorCode
					view.ErrorMessage = nonEmptyOr(c.Error, "用例执行失败")
					view.OccurPhase = detail.OccurPhase
					view.OpPhase = detail.OpPhase
					view.Category = detail.Category
				}
			}
			ts := nonEmptyOr(detail.SentAt, detail.EndedAt)
			if skipped {
				msg := fmt.Sprintf("用例已跳过: %s", detail.SkipReason)
				detail.Logs = []htmlLogEntry{{
					Timestamp: ts,
					Level:     "WARN",
					ReqID:     caseReqID,
					TraceID:   caseReqID,
					Tag:       "[skip]",
					Summary:   msg,
				}}
				detail.RawLog = fmt.Sprintf("[%s] WARN  [SKIP] #%d %s (req=%s)\n%s", ts, detail.Index, detail.Title, caseReqID, msg)
			} else if state != "passed" {
				errTxt := nonEmptyOr(detail.ErrorMessage, "用例执行失败")
				detail.Logs = []htmlLogEntry{{
					Timestamp: ts,
					Level:     "ERROR",
					ReqID:     caseReqID,
					TraceID:   caseReqID,
					Tag:       "[error]",
					Summary:   fmt.Sprintf("%s: %s", nonEmptyOr(detail.ErrorCode, "case_failed"), errTxt),
				}}
				detail.RawLog = fmt.Sprintf("[%s] ERROR [ERROR] #%d %s (req=%s, phase=%s/%s, category=%s)\n%s: %s",
					ts, detail.Index, detail.Title, caseReqID,
					nonEmptyOr(detail.OccurPhase, "preparing"), nonEmptyOr(detail.OpPhase, "setup"), nonEmptyOr(detail.Category, "config"),
					nonEmptyOr(detail.ErrorCode, "case_failed"), errTxt)
			} else {
				detail.Logs = []htmlLogEntry{{
					Timestamp: ts,
					Level:     "INFO",
					ReqID:     caseReqID,
					TraceID:   caseReqID,
					Tag:       "[case]",
					Summary:   fmt.Sprintf("%s (%s)", detail.Title, state),
				}}
				detail.RawLog = fmt.Sprintf("[%s] INFO  [CASE] #%d %s (state=%s, duration=%s, req=%s)",
					ts, detail.Index, detail.Title, state, formatDurationMs(detail.DurationMs), caseReqID)
			}
			view.Steps = append(view.Steps, detail)
		}
	}

	view.KPI.TotalDurationMs = r.DurationMs
	if bizReqCount > 0 {
		view.KPI.AvgDurationMs = sumBizReqDurMs / int64(bizReqCount)
	} else if view.KPI.TotalRequests > 0 {
		view.KPI.AvgDurationMs = sumReqDurMs / int64(view.KPI.TotalRequests)
	}
	if !r.Success && view.ErrorMessage == "" {
		view.ErrorCode = "assertion_failed"
		view.ErrorMessage = "测试集合存在失败项，请检查左侧步骤详情。"
		view.OccurPhase = "running"
		view.OpPhase = "asserting"
		view.Category = "assertion"
	}

	sourceMode := "local_development"
	if strings.TrimSpace(opts.TenantID) != "" {
		sourceMode = "platform_approved"
	}
	caseSummaries := make([]map[string]any, 0, len(r.Cases))
	for i, c := range r.Cases {
		caseSummaries = append(caseSummaries, map[string]any{
			"instanceId": fmt.Sprintf("case-%d", i+1),
			"name":       c.Name,
			"state":      c.State,
			"durationMs": c.DurationMs,
			"steps":      len(c.Steps),
		})
	}
	snapshotDoc := map[string]any{
		"runId":        runID,
		"reportFile":   baseName + ".html",
		"env":          env,
		"sourceMode":   sourceMode,
		"redactMode":   nonEmptyOr(r.RedactMode, "off"),
		"collectionId": nonEmptyOr(opts.CollectionID, "fox-collection"),
		"rowId":        nonEmptyOr(opts.RowID, "row-default"),
		"startedAt":    view.StartedAt,
		"endedAt":      view.EndedAt,
		"complete":     r.IsComplete(),
		"sequence":     "1 / 1",
		"cases":        caseSummaries,
	}
	if r.IncompleteReason != "" {
		snapshotDoc["incompleteReason"] = r.IncompleteReason
	}
	view.SnapshotJSON = prettyJSONValue(snapshotDoc)
	return view
}

func nonZeroInt(a, fallback int) int {
	if a > 0 {
		return a
	}
	return fallback
}

func normalizeReportEndpoint(method, rawURL string) (m, path, key string) {
	m = strings.ToUpper(strings.TrimSpace(method))
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return "", "", ""
	}
	if m == "" {
		m = "GET"
	}
	if u, err := url.Parse(rawURL); err == nil {
		path = u.Path
	} else {
		path = rawURL
		if qIdx := strings.IndexByte(path, '?'); qIdx >= 0 {
			path = path[:qIdx]
		}
	}
	if path == "" {
		path = "/"
	}
	return m, path, m + " " + path
}

func buildHTMLStepDetail(index int, reqID, title, caseName, caseKey, caseBaseName string, st StepReport, htmlBodyMax int) htmlStepDetail {
	state := nonEmptyOr(st.State, "passed")
	durMs := st.DurationMs
	if durMs <= 0 && st.Response != nil && st.Response.StageDurations != nil && st.Response.StageDurations.Total > 0 {
		durMs = st.Response.StageDurations.Total
	} else if durMs <= 0 && st.Response != nil && st.Response.DurationMs > 0 {
		durMs = st.Response.DurationMs
	} else if durMs <= 0 && st.EndedAtMs > st.StartedAtMs && st.StartedAtMs > 0 {
		durMs = st.EndedAtMs - st.StartedAtMs
	}
	sentAt := formatUnixMs(st.StartedAtMs)
	endedAtMs := st.EndedAtMs
	if endedAtMs <= 0 && st.StartedAtMs > 0 && durMs >= 0 {
		endedAtMs = st.StartedAtMs + durMs
	}
	endedAt := formatUnixMs(endedAtMs)

	detail := htmlStepDetail{
		Index:        index,
		ReqID:        reqID,
		Title:        title,
		CaseName:     caseName,
		CaseKey:      caseKey,
		CaseBaseName: caseBaseName,
		State:        state,
		DurationMs:   durMs,
		TraceID:      reqID,
		SentAt:       sentAt,
		EndedAt:      endedAt,
		Bindings:     make([]htmlBindingRow, 0, len(st.Extractions)),
		Assertions:   make([]htmlAssertionRow, 0, len(st.Assertions)),
		Logs:         make([]htmlLogEntry, 0, 6),
	}

	if st.Request != nil {
		detail.Method = strings.ToUpper(nonEmptyOr(st.Request.Method, "GET"))
		detail.URL = st.Request.URL
		detail.EndpointMethod, detail.EndpointPath, detail.EndpointKey = normalizeReportEndpoint(detail.Method, detail.URL)
		detail.RequestHeaders, detail.RequestHeaderTxt = sortedRequestHeaderList(st.Request.Headers)
		if st.Request.Body != "" {
			b, htmlTrunc := truncateUTF8ReportBody(st.Request.Body, nonZeroInt(st.Request.BodyBytes, len(st.Request.Body)), st.Request.BodySHA256, htmlBodyMax)
			detail.RequestBodyRaw = &b
			detail.RequestTruncated = st.Request.BodyTruncated || htmlTrunc
		}
		if len(st.Request.MultipartCurl) > 0 {
			detail.MultipartCurl = append([]string(nil), st.Request.MultipartCurl...)
		}
		if len(st.Request.MultipartFields) > 0 {
			detail.MultipartFields = append([]MultipartFieldRecord(nil), st.Request.MultipartFields...)
		}
	} else if state == "skipped" {
		detail.Skipped = true
		detail.SkipReason = nonEmptyOr(st.SkipReason, nonEmptyOr(st.Error, "skipped"))
	}

	for _, ex := range st.Extractions {
		detail.Bindings = append(detail.Bindings, htmlBindingRow{
			Name:  ex.Name,
			Expr:  ex.Expr,
			Type:  nonEmptyOr(ex.Type, "string"),
			Value: prettyJSONValue(ex.Value),
			Error: ex.Error,
		})
	}

	var firstAssertFail string
	for _, a := range st.Assertions {
		if a.Passed {
			detail.AssertionsPassed++
		} else if firstAssertFail == "" {
			if a.Message != "" {
				firstAssertFail = a.Message
			} else {
				firstAssertFail = fmt.Sprintf("%s %s 期望 %s，实际 %s", a.Field, a.Kind, prettyJSONValue(a.Expected), prettyJSONValue(a.Actual))
			}
		}
		detail.AssertionsTotal++
		detail.Assertions = append(detail.Assertions, htmlAssertionRow{
			Selector:    a.Field,
			Operator:    a.Kind,
			Expected:    prettyJSONValue(a.Expected),
			Actual:      prettyJSONValue(a.Actual),
			Passed:      a.Passed,
			Description: a.Description,
			Message:     a.Message,
		})
	}

	if st.Response != nil {
		detail.HasResponse = true
		detail.StatusCode = st.Response.StatusCode
		detail.Proto = st.Response.Proto
		obsSize := nonZeroInt(st.Response.Size, len(st.Response.Body))
		detail.BodyBytes = obsSize
		detail.BodySizeText = formatByteSize(obsSize)
		detail.ResponseHeaders, detail.ResponseHdrTxt = sortedResponseHeaderList(st.Response.Headers)
		if trace := firstTraceHeader(st.Response.Headers); trace != "" {
			detail.TraceID = trace
		}
		if st.Response.Body != "" {
			bodyForHTML := st.Response.Body
			if st.AIJudge {
				bodyForHTML = formatAIJudgeResponseForHTML(st, bodyForHTML)
			}
			rb, _ := truncateUTF8ReportBody(bodyForHTML, obsSize, st.Response.SHA256, htmlBodyMax)
			detail.ResponseBodyRaw = &rb
		}
		if st.Response.StageDurations != nil {
			detail.StageDurations = *st.Response.StageDurations
		} else {
			dur := st.Response.DurationMs
			detail.StageDurations = StageDurationsRecord{TTFB: dur, Total: dur}
		}
		if detail.DurationMs == 0 && detail.StageDurations.Total > 0 {
			detail.DurationMs = detail.StageDurations.Total
		}
	} else {
		detail.StageDurations = StageDurationsRecord{Total: st.DurationMs}
	}

	if state != "passed" {
		detail.ErrorMessage = nonEmptyOr(st.Error, firstAssertFail)
		if !detail.HasResponse && st.Request != nil {
			detail.ErrorCode = "request_error"
			detail.OccurPhase = "running"
			detail.OpPhase = "sending"
			detail.Category = "transport"
		} else if firstAssertFail != "" || detail.AssertionsTotal > detail.AssertionsPassed {
			detail.ErrorCode = "assertion_failed"
			detail.OccurPhase = "running"
			detail.OpPhase = "asserting"
			detail.Category = "assertion"
		} else {
			detail.ErrorCode = "step_failed"
			detail.OccurPhase = "running"
			detail.OpPhase = "executing"
			detail.Category = "runtime"
		}
	}

	if st.Request != nil {
		detail.Logs = append(detail.Logs, htmlLogEntry{
			Timestamp:  nonEmptyOr(sentAt, "—"),
			Level:      "INFO",
			ReqID:      detail.ReqID,
			TraceID:    detail.TraceID,
			Tag:        "[request]",
			Summary:    fmt.Sprintf("%s %s", detail.Method, detail.URL),
			DetailJSON: prettyJSONValue(map[string]any{"req": detail.ReqID, "method": detail.Method, "url": detail.URL, "headersCount": len(detail.RequestHeaders)}),
		})
	}
	if st.LoopIterations > 0 {
		detail.LoopIterations = st.LoopIterations
		detail.Logs = append(detail.Logs, htmlLogEntry{
			Timestamp:  nonEmptyOr(endedAt, "—"),
			Level:      "INFO",
			ReqID:      detail.ReqID,
			TraceID:    detail.TraceID,
			Tag:        "[loop]",
			Summary:    fmt.Sprintf("Executed %d HTTP loop iteration(s) (step wall-clock %s)", st.LoopIterations, formatDurationMs(detail.DurationMs)),
			DetailJSON: prettyJSONValue(map[string]any{"loopIterations": st.LoopIterations, "stepDurationMs": detail.DurationMs}),
		})
	}
	if detail.HasResponse {
		lvl := "INFO"
		if detail.StatusCode >= 400 {
			lvl = "WARN"
		}
		detail.Logs = append(detail.Logs, htmlLogEntry{
			Timestamp:  nonEmptyOr(endedAt, "—"),
			Level:      lvl,
			ReqID:      detail.ReqID,
			TraceID:    detail.TraceID,
			Tag:        "[response]",
			Summary:    fmt.Sprintf("HTTP %d · %s · %s", detail.StatusCode, formatDurationMs(detail.DurationMs), detail.BodySizeText),
			DetailJSON: prettyJSONValue(map[string]any{"req": detail.ReqID, "status": detail.StatusCode, "proto": detail.Proto, "duration": formatDurationMs(detail.DurationMs), "durationMs": detail.DurationMs, "stageDurationsMs": detail.StageDurations}),
		})
	}
	for _, ex := range detail.Bindings {
		lvl := "INFO"
		sum := fmt.Sprintf("%s (%s) = %s", ex.Name, ex.Type, ex.Value)
		if ex.Error != "" {
			lvl = "ERROR"
			sum = fmt.Sprintf("%s extract failed: %s", ex.Name, ex.Error)
		}
		detail.Logs = append(detail.Logs, htmlLogEntry{
			Timestamp: nonEmptyOr(endedAt, "—"),
			Level:     lvl,
			ReqID:     detail.ReqID,
			TraceID:   detail.TraceID,
			Tag:       "[extract]",
			Summary:   sum,
		})
	}
	for _, a := range detail.Assertions {
		lvl := "INFO"
		resWord := "PASS"
		if !a.Passed {
			lvl = "ERROR"
			resWord = "FAIL"
		}
		sum := fmt.Sprintf("%s %s (%s): actual=%s expected=%s", resWord, a.Selector, a.Operator, a.Actual, a.Expected)
		if a.Description != "" {
			sum = fmt.Sprintf("%s %s | %s (%s): actual=%s expected=%s", resWord, a.Description, a.Selector, a.Operator, a.Actual, a.Expected)
		}
		detail.Logs = append(detail.Logs, htmlLogEntry{
			Timestamp: nonEmptyOr(endedAt, "—"),
			Level:     lvl,
			ReqID:     detail.ReqID,
			TraceID:   detail.TraceID,
			Tag:       "[assert]",
			Summary:   sum,
		})
	}
	if detail.ErrorMessage != "" {
		detail.Logs = append(detail.Logs, htmlLogEntry{
			Timestamp: nonEmptyOr(endedAt, "—"),
			Level:     "ERROR",
			ReqID:     detail.ReqID,
			TraceID:   detail.TraceID,
			Tag:       "[error]",
			Summary:   fmt.Sprintf("%s: %s", nonEmptyOr(detail.ErrorCode, "error"), detail.ErrorMessage),
		})
	}
	detail.RawLog = buildStepRawLog(detail, st)

	return detail
}

func prettyRawBodyForLog(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if (strings.HasPrefix(trimmed, "{") && strings.HasSuffix(trimmed, "}")) ||
		(strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]")) {
		var parsed any
		dec := json.NewDecoder(strings.NewReader(trimmed))
		dec.UseNumber()
		if err := dec.Decode(&parsed); err == nil {
			var buf bytes.Buffer
			enc := json.NewEncoder(&buf)
			enc.SetEscapeHTML(false)
			enc.SetIndent("", "  ")
			if enc.Encode(parsed) == nil {
				return strings.TrimRight(buf.String(), "\n")
			}
		}
	}
	return raw
}

func buildStepRawLog(detail htmlStepDetail, st StepReport) string {
	var blocks []string
	startTS := nonEmptyOr(detail.SentAt, "—")
	endTS := nonEmptyOr(detail.EndedAt, startTS)

	stepLine := fmt.Sprintf("[%s] INFO  [STEP] #%d %s (case=%s, state=%s, duration=%s, req=%s",
		startTS, detail.Index, detail.Title, nonEmptyOr(detail.CaseName, "—"), detail.State, formatDurationMs(detail.DurationMs), detail.ReqID)
	if detail.TraceID != "" && detail.TraceID != detail.ReqID {
		stepLine += ", trace=" + detail.TraceID
	}
	stepLine += ")"
	blocks = append(blocks, stepLine)

	if detail.Skipped {
		blocks = append(blocks, fmt.Sprintf("[%s] WARN  [SKIP] %s", startTS, nonEmptyOr(detail.SkipReason, "skipped")))
	}

	for _, w := range st.Warnings {
		if strings.TrimSpace(w) != "" {
			blocks = append(blocks, fmt.Sprintf("[%s] WARN  [WARN] %s", startTS, strings.TrimSpace(w)))
		}
	}

	if st.Request != nil {
		var reqLines []string
		reqLines = append(reqLines, fmt.Sprintf("[%s] INFO  [REQUEST] %s %s", startTS, detail.Method, detail.URL))
		reqLines = append(reqLines, fmt.Sprintf("> %s %s", detail.Method, detail.URL))
		if detail.RequestHeaderTxt != "" {
			for _, hl := range strings.Split(detail.RequestHeaderTxt, "\n") {
				reqLines = append(reqLines, "> "+hl)
			}
		}
		if detail.RequestBodyRaw != nil && *detail.RequestBodyRaw != "" {
			reqLines = append(reqLines, ">", "[Request Body]", prettyRawBodyForLog(*detail.RequestBodyRaw))
		} else {
			reqLines = append(reqLines, "> [Request Body: empty]")
		}
		blocks = append(blocks, strings.Join(reqLines, "\n"))
	}

	if st.LoopIterations > 0 {
		blocks = append(blocks, fmt.Sprintf("[%s] INFO  [LOOP] iterations=%d step_duration=%s", endTS, st.LoopIterations, formatDurationMs(detail.DurationMs)))
	}

	for _, att := range st.Attempts {
		attLine := fmt.Sprintf("[%s] WARN  [RETRY #%d] duration=%s wrote=%v", endTS, att.Attempt, formatDurationMs(att.DurationMs), att.Wrote)
		if att.Error != "" {
			attLine += " error=" + att.Error
		}
		blocks = append(blocks, attLine)
	}

	for i, hop := range st.Redirects {
		blocks = append(blocks, fmt.Sprintf("[%s] INFO  [REDIRECT #%d] %s %s -> HTTP %d %s",
			endTS, i+1, nonEmptyOr(hop.Method, detail.Method), hop.FromURL, hop.StatusCode, hop.ToURL))
	}

	if detail.HasResponse {
		lvl := "INFO "
		if detail.StatusCode >= 400 {
			lvl = "WARN "
		}
		proto := nonEmptyOr(detail.Proto, "HTTP/1.1")
		sd := detail.StageDurations
		var respLines []string
		respLines = append(respLines, fmt.Sprintf("[%s] %s [RESPONSE] %s %d (duration=%s, size=%s, dns=%s, connect=%s, tls=%s, write=%s, ttfb=%s, read=%s)",
			endTS, lvl, proto, detail.StatusCode, formatDurationMs(detail.DurationMs), nonEmptyOr(detail.BodySizeText, "0 B"),
			formatDurationMs(sd.DNS), formatDurationMs(sd.Connect), formatDurationMs(sd.TLS),
			formatDurationMs(sd.Write), formatDurationMs(sd.TTFB), formatDurationMs(sd.Read)))
		respLines = append(respLines, fmt.Sprintf("< %s %d", proto, detail.StatusCode))
		if detail.ResponseHdrTxt != "" {
			for _, hl := range strings.Split(detail.ResponseHdrTxt, "\n") {
				respLines = append(respLines, "< "+hl)
			}
		}
		if detail.ResponseBodyRaw != nil && *detail.ResponseBodyRaw != "" {
			respLines = append(respLines, "<", "[Response Body]", prettyRawBodyForLog(*detail.ResponseBodyRaw))
		} else {
			respLines = append(respLines, "< [Response Body: empty]")
		}
		blocks = append(blocks, strings.Join(respLines, "\n"))
	}

	if len(detail.Bindings) > 0 {
		var exLines []string
		for _, ex := range detail.Bindings {
			if ex.Error != "" {
				exLines = append(exLines, fmt.Sprintf("[%s] ERROR [EXTRACT] %s (expr=%s, type=%s) failed: %s", endTS, ex.Name, ex.Expr, ex.Type, ex.Error))
			} else {
				exLines = append(exLines, fmt.Sprintf("[%s] INFO  [EXTRACT] %s (expr=%s, type=%s) = %s", endTS, ex.Name, ex.Expr, ex.Type, ex.Value))
			}
		}
		blocks = append(blocks, strings.Join(exLines, "\n"))
	}

	if len(detail.Assertions) > 0 {
		var asLines []string
		for _, a := range detail.Assertions {
			lvl := "INFO "
			resWord := "PASS"
			if !a.Passed {
				lvl = "ERROR"
				resWord = "FAIL"
			}
			descPart := ""
			if a.Description != "" {
				descPart = a.Description + " | "
			}
			line := fmt.Sprintf("[%s] %s [ASSERT %s] %s%s (%s): actual=%s expected=%s",
				endTS, lvl, resWord, descPart, a.Selector, a.Operator, a.Actual, a.Expected)
			if !a.Passed && a.Message != "" {
				line += " (" + a.Message + ")"
			}
			asLines = append(asLines, line)
		}
		blocks = append(blocks, strings.Join(asLines, "\n"))
	}

	if detail.ErrorMessage != "" {
		blocks = append(blocks, fmt.Sprintf("[%s] ERROR [ERROR] %s (phase=%s/%s, category=%s): %s",
			endTS, nonEmptyOr(detail.ErrorCode, "error"),
			nonEmptyOr(detail.OccurPhase, "running"), nonEmptyOr(detail.OpPhase, "executing"),
			nonEmptyOr(detail.Category, "runtime"), detail.ErrorMessage))
	}

	return strings.Join(blocks, "\n\n")
}

func sortedRequestHeaderList(headers map[string]string) ([]htmlHeaderKV, string) {
	if len(headers) == 0 {
		return []htmlHeaderKV{}, ""
	}
	keys := make([]string, 0, len(headers))
	for k := range headers {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	items := make([]htmlHeaderKV, 0, len(keys))
	lines := make([]string, 0, len(keys))
	for _, k := range keys {
		items = append(items, htmlHeaderKV{Name: k, Value: headers[k]})
		lines = append(lines, fmt.Sprintf("%s: %s", k, headers[k]))
	}
	return items, strings.Join(lines, "\n")
}

func sortedResponseHeaderList(headers http.Header) ([]htmlHeaderKV, string) {
	if len(headers) == 0 {
		return []htmlHeaderKV{}, ""
	}
	keys := make([]string, 0, len(headers))
	for k := range headers {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var items []htmlHeaderKV
	var lines []string
	for _, k := range keys {
		for _, v := range headers[k] {
			items = append(items, htmlHeaderKV{Name: k, Value: v})
			lines = append(lines, fmt.Sprintf("%s: %s", k, v))
		}
	}
	return items, strings.Join(lines, "\n")
}

func firstTraceHeader(headers http.Header) string {
	for _, k := range []string{"X-Request-Id", "X-Trace-Id", "Trace-Id", "Request-Id", "X-Correlation-Id"} {
		if v := strings.TrimSpace(headers.Get(k)); v != "" {
			return v
		}
	}
	return ""
}

func formatReportTimestamp(t time.Time) string {
	if t.IsZero() {
		return "—"
	}
	return t.Local().Format("2006-01-02 15:04:05.000")
}

func formatUnixMs(ms int64) string {
	if ms <= 0 {
		return "—"
	}
	return time.UnixMilli(ms).Local().Format("2006-01-02 15:04:05.000")
}

func formatByteSize(n int) string {
	if n < 1024 {
		return fmt.Sprintf("%d B", n)
	}
	if n < 1024*1024 {
		return fmt.Sprintf("%.1f KB", float64(n)/1024.0)
	}
	return fmt.Sprintf("%.2f MB", float64(n)/(1024.0*1024.0))
}

func truncatePreview(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && (s[cut]&0xc0) == 0x80 {
		cut--
	}
	return s[:cut] + "\n... (preview truncated)"
}

func isHex32(s string) bool {
	if len(s) != 32 {
		return false
	}
	for i := 0; i < 32; i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func deriveGUID32(seed string) string {
	sum := sha256.Sum256([]byte(seed))
	return hex.EncodeToString(sum[:16])
}

func formatTrimmedSeconds(ms int64) string {
	s := fmt.Sprintf("%.3f", float64(ms)/1000.0)
	s = strings.TrimRight(s, "0")
	s = strings.TrimRight(s, ".")
	return s
}

// formatDurationMs formats millisecond durations cleanly:
// <1000 ms stays in ms; >=1000 ms converts to s/m/h with up to 3 decimals.
func formatDurationMs(ms int64) string {
	if ms < 0 {
		ms = 0
	}
	if ms < 1000 {
		return strconv.FormatInt(ms, 10) + " ms"
	}
	if ms < 60000 {
		return formatTrimmedSeconds(ms) + " s"
	}
	if ms < 3600000 {
		mins := ms / 60000
		rem := ms % 60000
		if rem == 0 {
			return fmt.Sprintf("%d m", mins)
		}
		return fmt.Sprintf("%d m %s s", mins, formatTrimmedSeconds(rem))
	}
	hrs := ms / 3600000
	remH := ms % 3600000
	mins := remH / 60000
	remS := remH % 60000
	parts := []string{fmt.Sprintf("%d h", hrs)}
	if mins > 0 {
		parts = append(parts, fmt.Sprintf("%d m", mins))
	}
	if remS > 0 {
		parts = append(parts, formatTrimmedSeconds(remS)+" s")
	}
	return strings.Join(parts, " ")
}

func prettyJSONValue(v any) string {
	if v == nil {
		return "null"
	}
	if s, ok := v.(string); ok {
		return s
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return fmt.Sprint(v)
	}
	return string(bytes.TrimRight(buf.Bytes(), "\n"))
}

var htmlReportTmpl = template.Must(template.New("fox-report").Funcs(template.FuncMap{
	"fmtDur": formatDurationMs,
}).Parse(`<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.View.Title}} - {{.View.BaseName}} - 报告详情</title>
<style>
  html, body { margin: 0; padding: 12px 16px; background: #f3f5f8; }
  ::-webkit-scrollbar {
    width: 11px;
    height: 11px;
  }
  ::-webkit-scrollbar-track {
    background: transparent;
  }
  ::-webkit-scrollbar-thumb {
    background-color: rgba(0, 0, 0, 0.35);
    border-radius: 999px;
    border: 2px solid transparent;
    background-clip: content-box;
  }
  ::-webkit-scrollbar-thumb:hover {
    background-color: rgba(0, 0, 0, 0.52);
  }
  ::-webkit-scrollbar-corner {
    background: transparent;
  }
  @supports not selector(::-webkit-scrollbar) {
    html, body, #af-design * {
      scrollbar-width: thin;
      scrollbar-color: rgba(0, 0, 0, 0.35) transparent;
    }
  }
  #af-design {
    --af-bg: #f7f8fa;
    --af-panel: #ffffff;
    --af-side: #ffffff;
    --af-text: #111827;
    --af-text-secondary: #4b5563;
    --af-sub: #6b7280;
    --af-line: #e5e7eb;
    --af-line-soft: #f0f2f5;
    --af-blue: #1d5bd6;
    --af-blue-hover: #164bc0;
    --af-soft: #eff4ff;
    --af-good: #15803d;
    --af-good-bg: #f0fdf4;
    --af-bad: #dc2626;
    --af-bad-bg: #fef2f2;
    --af-warn: #b45309;
    --af-warn-bg: #fffbeb;
    --af-code: #f9fafb;
    font: 14px/1.5 -apple-system, BlinkMacSystemFont, "Inter", "PingFang SC", "Microsoft YaHei", sans-serif;
    color: var(--af-text);
    max-width: 100%;
    --af-pad: 11px;
  }
  #af-design * { box-sizing: border-box; }
  #af-design button, #af-design input, #af-design select, #af-design textarea { font: inherit; }
  #af-design button { cursor: pointer; }
  #af-design button:disabled { cursor: not-allowed; opacity: .48; }
  #af-design button:focus-visible, #af-design input:focus-visible, #af-design select:focus-visible, #af-design textarea:focus-visible {
    outline: 2px solid var(--af-blue);
    outline-offset: 1px;
  }

  #af-design .af-window {
    display: flex;
    max-width: 1440px;
    margin: 0 auto;
    background: var(--af-bg);
    min-height: 760px;
    border: 1px solid var(--af-line);
    border-radius: 10px;
    overflow: clip;
    box-shadow: 0 1px 3px rgba(17, 24, 39, 0.04);
  }
  #af-design .af-logo {
    background: var(--af-blue);
    color: #fff;
    border-radius: 7px;
    width: 26px;
    height: 26px;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    font-size: 14px;
    font-weight: 600;
    flex: none;
  }
  #af-design .af-workspace { flex: 1; min-width: 0; position: relative; display: flex; flex-direction: column; }
  #af-design .af-topbar {
    background: var(--af-panel);
    border-bottom: 1px solid var(--af-line);
    padding: 12px 20px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    flex-wrap: wrap;
    font-size: 12px;
    color: var(--af-sub);
  }
  #af-design .af-topbar-left { display: inline-flex; align-items: center; gap: 10px; }
  #af-design .af-brand-name { font-size: 15px; font-weight: 600; color: var(--af-text); letter-spacing: -0.01em; }
  #af-design main { padding: 16px 20px; min-width: 0; flex: 1; }

  #af-design h2 { font-size: 15px; font-weight: 600; margin: 0 0 12px; color: var(--af-text); }
  #af-design h3 { font-size: 13px; font-weight: 600; margin: 16px 0 10px; color: var(--af-text); }
  #af-design p { margin: 6px 0; }
  #af-design .af-sub { color: var(--af-sub); font-size: 12px; }

  #af-design .af-subhead {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    flex-wrap: wrap;
    margin-bottom: 14px;
    padding: 10px 16px;
    background: var(--af-panel);
    border: 1px solid var(--af-line);
    border-radius: 8px;
  }
  #af-design .af-subhead-left { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; min-width: 0; }
  #af-design .af-subhead-title { font-size: 15px; font-weight: 600; color: var(--af-text); }
  #af-design .af-heading {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    flex-wrap: wrap;
    margin-bottom: 12px;
  }
  #af-design .af-heading h2, #af-design .af-heading h3 { margin: 0; }
  #af-design .af-actions { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }

  #af-design .af-button {
    background: var(--af-panel);
    color: var(--af-text);
    border: 1px solid var(--af-line);
    border-radius: 6px;
    padding: 0 12px;
    height: 32px;
    font-size: 13px;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 5px;
    white-space: nowrap;
    transition: border-color .12s, color .12s, background .12s;
  }
  #af-design .af-button:hover:not(:disabled) { border-color: var(--af-blue); color: var(--af-blue); }
  #af-design .af-button.primary { background: var(--af-blue); border-color: var(--af-blue); color: #fff; font-weight: 500; }
  #af-design .af-button.primary:hover:not(:disabled) { background: var(--af-blue-hover); border-color: var(--af-blue-hover); color: #fff; }
  #af-design .af-button.ghost { border-color: transparent; background: transparent; color: var(--af-text-secondary); padding: 0 8px; }
  #af-design .af-button.ghost:hover:not(:disabled) { background: var(--af-code); color: var(--af-text); border-color: transparent; }
  #af-design .af-button.sm { height: 28px; padding: 0 10px; font-size: 12px; }

  #af-design .af-panel {
    background: var(--af-panel);
    border: 1px solid var(--af-line);
    border-radius: 8px;
    padding: 16px;
    margin-bottom: 14px;
  }

  #af-design input:not([type=checkbox]), #af-design select, #af-design textarea {
    background: var(--af-panel);
    color: var(--af-text);
    border: 1px solid var(--af-line);
    border-radius: 6px;
    padding: 4px 10px;
    height: 32px;
    font-size: 13px;
    min-width: 0;
    max-width: 100%;
    transition: border-color .12s;
  }
  #af-design input:not([type=checkbox]):hover, #af-design select:hover, #af-design textarea:hover { border-color: #cbd5e1; }
  #af-design input[readonly], #af-design textarea[readonly] { background: var(--af-code); color: var(--af-sub); }
  #af-design textarea { width: 100%; min-height: 74px; height: auto; padding: 8px 10px; resize: vertical; }

  #af-design .af-inline-bar { display: flex; flex-wrap: wrap; align-items: center; gap: 10px 14px; margin-bottom: 10px; }

  #af-design .af-seg {
    display: inline-flex;
    background: var(--af-code);
    border: 1px solid var(--af-line);
    border-radius: 6px;
    padding: 2px;
    gap: 2px;
  }
  #af-design .af-seg-btn {
    border: 0;
    background: transparent;
    color: var(--af-text-secondary);
    border-radius: 4px;
    padding: 4px 12px;
    font-size: 12px;
    font-weight: 500;
    height: 26px;
    display: inline-flex;
    align-items: center;
    justify-content: center;
  }
  #af-design .af-seg-btn.icon { padding: 0 7px; min-width: 28px; }
  #af-design .af-seg-btn.active { background: var(--af-panel); color: var(--af-blue); box-shadow: 0 1px 2px rgba(0,0,0,0.06); }

  #af-design .af-table-wrap { overflow-x: auto; max-width: 100%; }
  #af-design table { width: 100%; border-collapse: collapse; font-size: 13px; }
  #af-design th {
    background: var(--af-code);
    text-align: left;
    font-weight: 500;
    font-size: 12px;
    color: var(--af-sub);
    white-space: nowrap;
    border-top: 1px solid var(--af-line-soft);
    border-bottom: 1px solid var(--af-line);
  }
  #af-design th, #af-design td { padding: var(--af-pad) 10px; border-bottom: 1px solid var(--af-line-soft); vertical-align: middle; }
  #af-design tbody tr:hover { background: var(--af-code); }
  #af-design td { overflow-wrap: anywhere; }
  #af-design code { font: 12px/1.55 ui-monospace, SFMono-Regular, Consolas, monospace; overflow-wrap: anywhere; color: #334155; }
  #af-design pre {
    background: var(--af-code);
    border: 1px solid var(--af-line);
    border-radius: 6px;
    padding: 12px 14px;
    white-space: pre-wrap;
    overflow-wrap: anywhere;
    font: 12px/1.65 ui-monospace, SFMono-Regular, Consolas, monospace;
    margin: 0;
    max-width: 100%;
    max-height: 440px;
    overflow-y: auto;
  }

  #af-design .af-pill {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    padding: 1px 7px;
    border-radius: 4px;
    background: var(--af-code);
    border: 1px solid var(--af-line);
    font-size: 12px;
    margin: 1px 3px 1px 0;
    color: var(--af-text-secondary);
    white-space: nowrap;
  }
  #af-design .af-pill.good { color: var(--af-good); background: var(--af-good-bg); border-color: #bbf7d0; }
  #af-design .af-pill.bad { color: var(--af-bad); background: var(--af-bad-bg); border-color: #fecaca; }
  #af-design .af-pill.warn { color: var(--af-warn); background: var(--af-warn-bg); border-color: #fde68a; }
  #af-design .af-pill.blue { color: var(--af-blue); background: var(--af-soft); border-color: #bfdbfe; }
  #af-design .af-dot { width: 6px; height: 6px; border-radius: 50%; background: currentColor; display: inline-block; flex: none; }
  #af-design .af-method { font-weight: 600; font-size: 12px; color: var(--af-blue); font-family: ui-monospace, SFMono-Regular, monospace; white-space: nowrap; }
  #af-design .af-method.post { color: #059669; }
  #af-design .af-method.put { color: #d97706; }
  #af-design .af-method.delete { color: #dc2626; }
  #af-design .af-method.patch { color: #7c3aed; }

  #af-design .af-tabs-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    border-bottom: 1px solid var(--af-line);
    margin-bottom: 12px;
    flex-wrap: nowrap;
  }
  #af-design .af-tabs { display: flex; flex-wrap: nowrap; gap: 16px; border-bottom: 1px solid var(--af-line); margin-bottom: 14px; overflow-x: auto; scrollbar-width: none; }
  #af-design .af-tabs::-webkit-scrollbar { display: none; }
  #af-design .af-tabs-bar .af-tabs { border-bottom: 0; margin-bottom: 0; gap: 14px; flex: 1 1 auto; min-width: 0; }
  #af-design .af-tab {
    background: transparent;
    border: 0;
    border-bottom: 2px solid transparent;
    color: var(--af-sub);
    padding: 8px 2px 10px;
    font-size: 13px;
    margin-bottom: -1px;
    white-space: nowrap;
    flex: none;
  }
  #af-design .af-tab:hover { color: var(--af-text); }
  #af-design .af-tab.active { color: var(--af-blue); border-color: var(--af-blue); font-weight: 500; }

  #af-design .af-kv { display: grid; grid-template-columns: 120px minmax(0, 1fr); gap: 8px 16px; margin: 10px 0 0; }
  #af-design .af-kv dt { color: var(--af-sub); font-size: 12px; }
  #af-design .af-kv dd { margin: 0; overflow-wrap: anywhere; font-size: 13px; }
  #af-design .af-banner { background: var(--af-code); padding: 10px 14px; border-left: 3px solid var(--af-blue); margin: 10px 0; color: var(--af-text-secondary); font-size: 12px; display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap; border-radius: 0 6px 6px 0; }
  #af-design .af-banner.bad { border-color: var(--af-bad); color: var(--af-bad); background: var(--af-bad-bg); }
  #af-design .af-empty { text-align: center; padding: 36px 20px; background: var(--af-panel); border: 1px solid var(--af-line); border-radius: 8px; }

  #af-design .af-report-meta-strip {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 10px 24px;
    padding-bottom: 12px;
    margin-bottom: 12px;
    border-bottom: 1px solid var(--af-line-soft);
    font-size: 12px;
  }
  #af-design .af-meta-item { display: inline-flex; align-items: center; gap: 6px; white-space: nowrap; }
  #af-design .af-meta-label { color: var(--af-sub); }
  #af-design .af-meta-val { color: var(--af-text); font-weight: 500; font-variant-numeric: tabular-nums; white-space: nowrap; }
  #af-design .af-kpi-grid { display: grid; grid-template-columns: repeat(6, minmax(0, 1fr)); gap: 10px; margin-bottom: 10px; }
  #af-design .af-kpi-grid:last-child { margin-bottom: 0; }
  #af-design .af-kpi-card { background: var(--af-code); border: 1px solid var(--af-line-soft); border-radius: 6px; padding: 9px 12px; display: grid; gap: 4px; min-width: 0; }
  #af-design .af-kpi-label { font-size: 11px; color: var(--af-sub); white-space: nowrap; }
  #af-design .af-kpi-val { font-size: 15px; font-weight: 600; color: var(--af-text); font-variant-numeric: tabular-nums; white-space: nowrap; }
  #af-design .af-kpi-val.good { color: var(--af-good); }
  #af-design .af-kpi-val.bad { color: var(--af-bad); }

  #af-design .af-report-layout { display: grid; grid-template-columns: 268px minmax(0, 1fr); gap: 14px; align-items: start; }
  #af-design .af-step-list { background: var(--af-panel); border: 1px solid var(--af-line); border-radius: 8px; align-self: start; padding: 8px; display: flex; flex-direction: column; gap: 6px; position: sticky; top: 12px; max-height: max(820px, calc(100vh - 48px)); }
  #af-design .af-step-toolbar { display: flex; justify-content: space-between; align-items: center; gap: 6px; padding: 2px 4px 0; flex: none; }
  #af-design .af-step-tree-actions { display: inline-flex; align-items: center; gap: 4px; flex: none; }
  #af-design .af-step-link-btn { border: 0; background: transparent; color: var(--af-sub); font-size: 11px; padding: 2px 5px; border-radius: 4px; cursor: pointer; }
  #af-design .af-step-link-btn:hover { background: var(--af-code); color: var(--af-text); }
  #af-design .af-step-search { width: 100%; padding: 5px 8px; border: 1px solid var(--af-line); border-radius: 5px; background: var(--af-code); color: var(--af-text); font-size: 11.5px; outline: none; flex: none; }
  #af-design .af-step-search:focus { border-color: var(--af-blue); background: var(--af-panel); }
  #af-design .af-step-items { display: flex; flex-direction: column; gap: 5px; overflow-y: auto; overscroll-behavior: contain; min-height: 0; flex: 1 1 auto; }
  #af-design .af-step-select { width: 100%; padding: 8px 9px; text-align: left; background: transparent; border: 0; border-left: 3px solid transparent; border-radius: 5px; color: var(--af-text); display: grid; gap: 4px; cursor: pointer; }
  #af-design .af-step-select:hover { background: var(--af-code); }
  #af-design .af-step-select.active { background: var(--af-soft); border-left-color: var(--af-blue); }
  #af-design .af-group { border: 1px solid var(--af-line-soft); border-radius: 6px; background: var(--af-panel); overflow: hidden; flex: none; }
  #af-design .af-group.has-fail { border-color: color-mix(in srgb, var(--af-bad) 32%, var(--af-line)); }
  #af-design .af-group-head { width: 100%; padding: 7px 8px; border: 0; background: var(--af-code); color: var(--af-text); text-align: left; display: grid; gap: 4px; cursor: pointer; }
  #af-design .af-group-head:hover { background: var(--af-soft); }
  #af-design .af-group-top { display: flex; align-items: flex-start; gap: 5px; min-width: 0; }
  #af-design .af-group-chevron { display: inline-flex; align-items: center; justify-content: center; width: 14px; height: 16px; color: var(--af-sub); font-size: 10px; flex: none; transition: transform 0.14s ease; }
  #af-design .af-group.expanded .af-group-chevron { transform: rotate(90deg); }
  #af-design .af-group-label { font-size: 11.5px; font-weight: 600; color: var(--af-text); overflow-wrap: anywhere; line-height: 1.35; flex: 1 1 auto; min-width: 0; font-family: ui-monospace, SFMono-Regular, Consolas, monospace; }
  #af-design .af-group-label.case-lbl { font-family: inherit; }
  #af-design .af-group-meta { display: flex; align-items: center; justify-content: space-between; gap: 6px; padding-left: 19px; font-size: 11px; color: var(--af-sub); }
  #af-design .af-method-mini { display: inline-flex; align-items: center; padding: 0 4px; border-radius: 3px; font: 600 10px/15px ui-monospace, SFMono-Regular, Consolas, monospace; background: var(--af-soft); color: var(--af-blue); flex: none; }
  #af-design .af-method-mini.post { background: #ecfdf5; color: #059669; }
  #af-design .af-method-mini.put { background: #fffbeb; color: #d97706; }
  #af-design .af-method-mini.delete { background: #fef2f2; color: #dc2626; }
  #af-design .af-method-mini.patch { background: #f5f3ff; color: #7c3aed; }
  #af-design .af-group-badge { display: inline-flex; align-items: center; gap: 4px; font-weight: 600; font-variant-numeric: tabular-nums; font-size: 11px; }
  #af-design .af-group-badge.good { color: var(--af-good); }
  #af-design .af-group-badge.bad { color: var(--af-bad); }
  #af-design .af-group-children { border-top: 1px solid var(--af-line-soft); padding: 4px 4px 4px 10px; display: grid; gap: 2px; background: var(--af-panel); }
  #af-design .af-group.collapsed .af-group-children { display: none; }
  #af-design .af-step-child { padding: 6px 8px; gap: 3px; }
  #af-design .af-step-child-title { font-size: 11.5px; font-weight: 500; overflow-wrap: anywhere; line-height: 1.35; }
  #af-design .af-step-child-sub { font-size: 10.5px; color: var(--af-sub); overflow-wrap: anywhere; }
  #af-design .af-step-child-meta { display: flex; align-items: center; justify-content: space-between; gap: 6px; font-size: 10.5px; color: var(--af-sub); }
  #af-design .af-step-dot { width: 6px; height: 6px; border-radius: 50%; display: inline-block; flex: none; background: var(--af-sub); }
  #af-design .af-step-dot.good { background: var(--af-good); }
  #af-design .af-step-dot.bad { background: var(--af-bad); }

  #af-design .af-pm-urlbar {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 6px 10px 6px 12px;
    background: var(--af-code);
    border: 1px solid var(--af-line);
    border-radius: 6px;
    flex-wrap: nowrap;
  }
  #af-design .af-pm-url { font: 12px/1.5 ui-monospace, SFMono-Regular, Consolas, monospace; flex: 1 1 auto; min-width: 0; overflow-wrap: anywhere; color: var(--af-text); }
  #af-design .af-pm-split { display: grid; grid-template-columns: 1fr; gap: 12px; }
  #af-design .af-pm-split.side { grid-template-columns: minmax(0, 42fr) minmax(0, 58fr); }
  #af-design .af-pm-box { background: var(--af-panel); border: 1px solid var(--af-line); border-radius: 8px; padding: 12px 14px 14px; min-width: 0; }
  #af-design .af-pm-box-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; min-height: 22px; margin-bottom: 2px; }
  #af-design .af-pm-pane-tag { font-size: 11px; font-weight: 600; color: var(--af-sub); text-transform: uppercase; letter-spacing: 0.05em; white-space: nowrap; }
  #af-design .af-pm-metrics { display: inline-flex; align-items: center; gap: 8px; font-size: 11px; color: var(--af-sub); white-space: nowrap; flex: none; }
  #af-design .af-pm-metric-sep { color: var(--af-line); }
  #af-design .af-pm-metrics strong { color: var(--af-text); font-weight: 600; font-variant-numeric: tabular-nums; }
  #af-design .af-pm-metrics strong.good { color: var(--af-good); }
  #af-design .af-pm-metrics strong.bad { color: var(--af-bad); }
  #af-design .af-pm-timing-trigger { position: relative; display: inline-flex; align-items: center; gap: 3px; cursor: default; border-bottom: 1px dashed var(--af-line); }
  #af-design .af-pm-timing-pop {
    display: none;
    position: absolute;
    right: 0;
    top: calc(100% + 8px);
    width: 268px;
    background: var(--af-panel);
    border: 1px solid var(--af-line);
    border-radius: 8px;
    padding: 10px 12px;
    box-shadow: 0 8px 24px rgba(15, 23, 42, 0.14);
    z-index: 40;
    white-space: normal;
  }
  #af-design .af-pm-timing-trigger:hover .af-pm-timing-pop,
  #af-design .af-pm-timing-trigger:focus-within .af-pm-timing-pop { display: grid; gap: 6px; }
  #af-design .af-pm-timing-row { display: flex; justify-content: space-between; align-items: center; gap: 10px; font-size: 12px; }
  #af-design .af-pm-timing-row span { color: var(--af-sub); }
  #af-design .af-pm-timing-row strong { color: var(--af-text); font-weight: 500; font-variant-numeric: tabular-nums; }
  #af-design .af-pm-timing-div { border-top: 1px solid var(--af-line-soft); margin: 2px 0; }
  #af-design .af-inline-code-copy { display: inline-flex; align-items: center; gap: 2px; }

  #af-design .af-raw-log-pre { max-height: 540px; line-height: 1.65; }

  #af-design .af-headers { display: grid; gap: 6px; font-size: 12px; }
  #af-design .af-header-row { display: grid; grid-template-columns: minmax(120px, 36%) minmax(0, 1fr); gap: 10px; border-bottom: 1px solid var(--af-line-soft); padding: 6px 0; overflow-wrap: anywhere; }
  #af-design .af-timing { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 12px; }
  #af-design .af-timing div { border-bottom: 1px solid var(--af-line-soft); padding: 8px; }
  #af-design .af-toast { margin: 0 20px 14px; color: var(--af-good); font-size: 12px; min-height: 18px; }
  #af-design .af-float-toast {
    position: fixed;
    top: 16px;
    left: 50%;
    transform: translateX(-50%);
    z-index: 999;
    padding: 6px 14px;
    border-radius: 6px;
    background: #111827;
    color: #fff;
    font-size: 12px;
    box-shadow: 0 8px 20px rgba(0,0,0,0.16);
    display: none;
  }
  #af-design .af-float-toast.show { display: block; }

  #af-design .af-icon-button {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    background: transparent;
    color: var(--af-sub);
    border: 0;
    border-radius: 4px;
    padding: 6px;
    min-width: 28px;
    min-height: 28px;
    flex: none;
  }
  #af-design .af-icon-button:hover:not(:disabled) { background: var(--af-code); color: var(--af-text); }
  #af-design .af-icon-button:disabled { opacity: .4; }
  #af-design .af-findbar {
    display: flex;
    align-items: center;
    gap: 4px;
    flex-wrap: wrap;
    margin-bottom: 10px;
    padding: 6px;
    background: var(--af-panel);
    border: 1px solid var(--af-line);
    border-radius: 6px;
  }
  #af-design .af-find-input { flex: 1 1 130px; min-width: 0; }
  #af-design .af-find-input input { width: 100%; min-width: 0; }
  #af-design .af-find-count { font-size: 12px; white-space: nowrap; color: var(--af-sub); font-variant-numeric: tabular-nums; }
  #af-design mark { background: #fef08a; color: var(--af-text); }
  #af-design mark.af-find-active { background: #fde047; outline: 1px solid var(--af-warn); }
  #af-design .af-copy-fallback { margin: 10px 0; display: grid; gap: 6px; }
  #af-design .af-copy-fallback textarea { margin-top: 4px; font-family: ui-monospace, SFMono-Regular, Consolas, monospace; }
  #af-design .hidden { display: none !important; }

  @media (max-width: 1200px) {
    #af-design .af-kpi-grid { grid-template-columns: repeat(3, minmax(0, 1fr)); }
    #af-design .af-pm-split.side { grid-template-columns: 1fr; }
  }
  @media (max-width: 760px) {
    #af-design .af-report-layout { grid-template-columns: 1fr; }
    #af-design .af-step-list { position: static; max-height: 320px !important; }
    #af-design .af-kpi-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  }
</style>
</head>
<body>
<div id="af-design">
  <div class="af-float-toast" id="af-float-toast" role="status" aria-live="polite"></div>
  <div class="af-window">
    <div class="af-workspace">
      <header class="af-topbar">
        <div class="af-topbar-left">
          <span class="af-logo">F</span>
          <span class="af-brand-name">Fox Runner</span>
          <span class="af-sub" id="af-crumb">接口测试 / 报告详情</span>
        </div>
        <span class="af-pill">{{.View.BaseName}}.html</span>
      </header>

      <main>
        <!-- Subhead -->
        <div class="af-subhead" id="af-detail-subhead">
          <div class="af-subhead-left">
            <span class="af-subhead-title">{{.View.Title}}</span>
            <span class="af-pill {{if eq .View.State "passed"}}good{{else}}bad{{end}}"><span class="af-dot"></span>{{if eq .View.State "passed"}}通过{{else}}失败{{end}}</span>
            {{if .View.RedactMode}}<span class="af-pill blue">已脱敏 ({{.View.RedactMode}})</span>{{end}}
            {{if not .View.Complete}}<span class="af-pill bad">未完成 ({{.View.IncompleteReason}})</span>{{end}}
            <span class="af-inline-code-copy">
              <code>{{.View.RunID}}</code>
              <button type="button" class="af-icon-button" id="btn-copy-runid" aria-label="复制 reqid" title="复制 reqid"><svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="9" y="9" width="13" height="13" rx="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path></svg></button>
            </span>
          </div>
          <div class="af-actions">
            <button type="button" class="af-button" id="btn-open-json">完整 JSON</button>
          </div>
        </div>

        <!-- Detail View -->
        <div id="af-detail-view">
          <!-- Summary & 6 KPI Panel -->
          <div class="af-panel">
            <div class="af-report-meta-strip" data-testid="report-basic-meta">
              <span class="af-meta-item"><span class="af-meta-label">测试环境</span><span class="af-pill blue">{{.View.EnvUpper}}</span></span>
              <span class="af-meta-item"><span class="af-meta-label">开始时间</span><span class="af-meta-val" data-testid="report-start-time">{{.View.StartedAt}}</span></span>
              <span class="af-meta-item"><span class="af-meta-label">结束时间</span><span class="af-meta-val" data-testid="report-end-time">{{.View.EndedAt}}</span></span>
              <span class="af-meta-item"><span class="af-meta-label">用例通过</span><span class="af-meta-val">{{.View.KPI.CasesPassed}} / {{.View.KPI.CasesTotal}}</span></span>
            </div>
            <div class="af-kpi-grid" data-testid="report-basic-kpis">
              <div class="af-kpi-card"><span class="af-kpi-label">总耗时</span><span class="af-kpi-val">{{fmtDur .View.KPI.TotalDurationMs}}</span></div>
              <div class="af-kpi-card"><span class="af-kpi-label">平均耗时</span><span class="af-kpi-val">{{fmtDur .View.KPI.AvgDurationMs}}</span></div>
              <div class="af-kpi-card"><span class="af-kpi-label">总请求数</span><span class="af-kpi-val">{{.View.KPI.TotalRequests}}</span></div>
              <div class="af-kpi-card"><span class="af-kpi-label">成功请求数</span><span class="af-kpi-val good">{{.View.KPI.PassedRequests}}</span></div>
              <div class="af-kpi-card"><span class="af-kpi-label">失败请求数</span><span class="af-kpi-val {{if gt .View.KPI.FailedRequests 0}}bad{{end}}">{{.View.KPI.FailedRequests}}</span></div>
              <div class="af-kpi-card"><span class="af-kpi-label">失败断言数</span><span class="af-kpi-val {{if gt .View.KPI.FailedAssertions 0}}bad{{end}}">{{.View.KPI.FailedAssertions}}</span></div>
            </div>
          </div>

          <!-- Master-Detail Execution Layout -->
          <div class="af-report-layout">
            <aside class="af-step-list" id="af-step-list" aria-label="接口执行列表">
              <div class="af-step-toolbar">
                <span class="af-sub" id="af-step-list-title" style="font-weight:500;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;min-width:0;flex:1 1 auto">接口执行列表（{{len .View.Steps}}）</span>
                {{if gt (len .View.Steps) 0}}
                <div class="af-step-tree-actions" id="af-tree-actions">
                  <button type="button" class="af-step-link-btn" id="btn-expand-all" title="展开全部">展开</button>
                  <button type="button" class="af-step-link-btn" id="btn-collapse-all" title="收起全部">收起</button>
                </div>
                {{end}}
              </div>
              {{if gt (len .View.Steps) 1}}
              <div class="af-seg" id="af-step-filters" style="margin:0 2px;justify-content:space-between;flex:none">
                <button type="button" class="af-seg-btn active" data-filter="all" style="flex:1;padding:2px 6px;height:24px">全部</button>
                <button type="button" class="af-seg-btn" data-filter="passed" style="flex:1;padding:2px 6px;height:24px">通过</button>
                <button type="button" class="af-seg-btn" data-filter="failed" style="flex:1;padding:2px 6px;height:24px">失败</button>
              </div>
              <input type="search" id="af-step-search" class="af-step-search" placeholder="筛选用例名或接口路径..." aria-label="筛选用例名或接口路径" />
              {{end}}
              <div class="af-step-items" id="af-step-items"></div>
            </aside>

            <div id="af-step-detail-col" style="display:grid;gap:12px;min-width:0;align-content:start">
              <!-- Step Header & Postman URL Bar -->
              <div class="af-panel" style="margin:0;align-self:start" id="af-step-head-panel">
                <div class="af-heading" style="margin-bottom:10px">
                  <div class="af-actions">
                    <strong id="det-title">—</strong>
                    <span class="af-pill" id="det-state-pill"><span class="af-dot"></span><span>—</span></span>
                    <span class="af-inline-code-copy af-sub">TraceID: <code id="det-trace-id">—</code><button type="button" class="af-icon-button" id="btn-copy-trace" aria-label="复制 TraceID" title="复制 TraceID"><svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="9" y="9" width="13" height="13" rx="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path></svg></button></span>
                  </div>
                  <div class="af-actions">
                    <div class="af-seg" role="group" aria-label="视图分栏方式" id="layout-switch">
                      <button type="button" class="af-seg-btn icon active" data-layout="stacked" title="上下分栏" aria-label="上下分栏"><svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="3" width="18" height="18" rx="2"></rect><line x1="3" y1="12" x2="21" y2="12"></line></svg></button>
                      <button type="button" class="af-seg-btn icon" data-layout="side" title="左右并排" aria-label="左右并排"><svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="3" width="18" height="18" rx="2"></rect><line x1="12" y1="3" x2="12" y2="21"></line></svg></button>
                    </div>
                  </div>
                </div>
                <div class="af-pm-urlbar" data-testid="postman-urlbar" id="det-urlbar">
                  <span class="af-method" id="det-method">GET</span>
                  <span class="af-pm-url" id="det-url">—</span>
                  <button type="button" class="af-icon-button" id="btn-copy-curl" aria-label="复制 cURL" title="复制 cURL"><svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="9" y="9" width="13" height="13" rx="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path></svg></button>
                </div>
                <div id="af-skipped-kv" class="hidden" style="margin-top:8px">
                  <dl class="af-kv">
                    <dt>接口执行reqid</dt><dd id="skip-reqid">—</dd>
                    <dt>开始 / 结束</dt><dd id="skip-times">— / —</dd>
                    <dt>原因</dt><dd id="skip-reason">—</dd>
                  </dl>
                  <p class="af-sub" id="skip-note" style="margin-top:10px">无已记录错误。</p>
                </div>
              </div>

              <!-- Request / Response Postman Split -->
              <div class="af-pm-split" id="af-pm-split">
                <section class="af-pm-box">
                  <div class="af-pm-box-head">
                    <span class="af-pm-pane-tag">Request</span>
                  </div>
                  <div class="af-tabs-bar">
                    <div class="af-tabs" role="tablist" id="req-tabs">
                      <button type="button" class="af-tab active" role="tab" aria-selected="true" data-req-tab="body">Body</button>
                      <button type="button" class="af-tab" role="tab" aria-selected="false" data-req-tab="headers">Headers (0)</button>
                      <button type="button" class="af-tab" role="tab" aria-selected="false" data-req-tab="params">入参绑定</button>
                    </div>
                  </div>
                  <div id="req-pane-content"></div>
                </section>

                <section class="af-pm-box">
                  <div class="af-pm-box-head">
                    <span class="af-pm-pane-tag">Response</span>
                    <div class="af-pm-metrics">
                      <span>状态码 <strong id="resp-status">—</strong></span>
                      <span class="af-pm-metric-sep">·</span>
                      <span class="af-pm-timing-trigger" tabindex="0">耗时 <strong id="resp-dur">—</strong><div class="af-pm-timing-pop" id="resp-timing-pop"></div></span>
                      <span class="af-pm-metric-sep">·</span>
                      <span>大小 <strong id="resp-size">—</strong></span>
                    </div>
                  </div>
                  <div class="af-tabs-bar">
                    <div class="af-tabs" role="tablist" id="resp-tabs">
                      <button type="button" class="af-tab active" role="tab" aria-selected="true" data-resp-tab="body">Body</button>
                      <button type="button" class="af-tab" role="tab" aria-selected="false" data-resp-tab="headers">Headers (0)</button>
                      <button type="button" class="af-tab" role="tab" aria-selected="false" data-resp-tab="assertions">断言 (0/0)</button>
                      <button type="button" class="af-tab" role="tab" aria-selected="false" data-resp-tab="timing">Timing</button>
                      <button type="button" class="af-tab" role="tab" aria-selected="false" data-resp-tab="logs">日志</button>
                      <button type="button" class="af-tab" role="tab" aria-selected="false" data-resp-tab="errors">错误</button>
                    </div>
                  </div>
                  <div id="resp-pane-content"></div>
                </section>
              </div>
            </div>
          </div>
        </div>

        <!-- Full JSON View -->
        <div id="af-json-view" class="hidden">
          <div class="af-subhead">
            <div class="af-subhead-left">
              <button type="button" class="af-button ghost" id="btn-back-detail"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m15 18-6-6 6-6"></path></svg><span>返回</span></button>
              <span class="af-subhead-title">{{.View.Title}} · 完整 JSON</span>
            </div>
            <div class="af-actions">
              <button type="button" class="af-button" id="btn-copy-full-json">复制 JSON</button>
              <button type="button" class="af-button" id="btn-download-json">下载 JSON</button>
            </div>
          </div>
          <div class="af-panel">
            <pre id="af-full-json-pre"></pre>
          </div>
        </div>
      </main>
      <div id="af-toast" class="af-toast" role="status" aria-live="polite"></div>
    </div>
  </div>
</div>

<script id="fox-report-data" type="application/json">{{.DataJSON}}</script>
<script>
(function () {
  const dataEl = document.getElementById('fox-report-data');
  if (!dataEl) return;
  let report;
  try {
    report = JSON.parse(dataEl.textContent || '{}');
  } catch (e) {
    return;
  }

  const steps = Array.isArray(report.steps) ? report.steps : [];
  const toastEl = document.getElementById('af-toast');
  const floatToastEl = document.getElementById('af-float-toast');
  let toastTimer = null;

  const SVG_COPY = '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="9" y="9" width="13" height="13" rx="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path></svg>';
  const SVG_SEARCH = '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="11" cy="11" r="8"></circle><path d="m21 21-4.3-4.3"></path></svg>';
  const SVG_UP = '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m18 15-6-6-6 6"></path></svg>';
  const SVG_DOWN = '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m6 9 6 6 6-6"></path></svg>';
  const SVG_CLOSE = '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M18 6 6 18"></path><path d="m6 6 12 12"></path></svg>';

  function formatDuration(ms) {
    const n = Math.max(0, Math.round(Number(ms) || 0));
    if (n < 1000) return n + ' ms';
    function fmtSec(m) {
      return (m / 1000).toFixed(3).replace(/\.?0+$/, '');
    }
    if (n < 60000) return fmtSec(n) + ' s';
    if (n < 3600000) {
      const mins = Math.floor(n / 60000);
      const rem = n % 60000;
      return rem === 0 ? (mins + ' m') : (mins + ' m ' + fmtSec(rem) + ' s');
    }
    const hrs = Math.floor(n / 3600000);
    const remH = n % 3600000;
    const mins = Math.floor(remH / 60000);
    const remS = remH % 60000;
    const parts = [hrs + ' h'];
    if (mins > 0) parts.push(mins + ' m');
    if (remS > 0) parts.push(fmtSec(remS) + ' s');
    return parts.join(' ');
  }

  function showToast(msg) {
    if (toastEl) toastEl.textContent = msg;
    if (floatToastEl) {
      floatToastEl.textContent = msg;
      floatToastEl.classList.add('show');
    }
    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = setTimeout(() => {
      if (floatToastEl) floatToastEl.classList.remove('show');
    }, 2200);
  }

  async function copyText(txt, manualBox) {
    if (!txt) return;
    if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      try {
        await navigator.clipboard.writeText(txt);
        showToast('已复制到剪贴板。');
        return;
      } catch {
        // Fallback below when opened under file:// or restricted context
      }
    }
    if (manualBox) {
      const ta = manualBox.querySelector('textarea');
      if (ta) {
        ta.value = txt;
        manualBox.classList.remove('hidden');
        ta.focus();
        ta.select();
        showToast('剪贴板不可用，请从下方文本框手动复制。');
        return;
      }
    }
    window.prompt('请复制以下内容：', txt);
  }

  function prettyJson(text) {
    if (!text) return '';
    try {
      JSON.parse(text);
    } catch {
      return text;
    }
    let out = '';
    let depth = 0;
    let quoted = false;
    let escaped = false;
    let prev = '';
    for (let i = 0; i < text.length; i++) {
      const ch = text[i];
      if (quoted) {
        out += ch;
        if (escaped) escaped = false;
        else if (ch === '\\') escaped = true;
        else if (ch === '"') quoted = false;
        continue;
      }
      if (/\s/.test(ch)) continue;
      if (ch === '"') {
        quoted = true;
        out += ch;
      } else if (ch === '{' || ch === '[') {
        out += ch;
        depth++;
        let j = i + 1;
        while (j < text.length && /\s/.test(text[j])) j++;
        if (text[j] !== '}' && text[j] !== ']') out += '\n' + '  '.repeat(depth);
      } else if (ch === '}' || ch === ']') {
        depth--;
        if (prev !== '{' && prev !== '[') out += '\n' + '  '.repeat(depth);
        out += ch;
      } else if (ch === ',') {
        out += ',\n' + '  '.repeat(depth);
      } else if (ch === ':') {
        out += ': ';
      } else {
        out += ch;
      }
      prev = ch;
    }
    return out;
  }

  function findMatches(text, query) {
    if (!query || !text) return [];
    const out = [];
    const lt = text.toLowerCase();
    const lq = query.toLowerCase();
    let i = 0;
    while (i <= lt.length) {
      const pos = lt.indexOf(lq, i);
      if (pos === -1) break;
      out.push({ start: pos, end: pos + lq.length });
      i = pos + lq.length;
    }
    return out;
  }

  function el(tag, cls, text) {
    const node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function iconBtn(svgHtml, label) {
    const b = document.createElement('button');
    b.type = 'button';
    b.className = 'af-icon-button';
    b.setAttribute('aria-label', label);
    b.setAttribute('title', label);
    b.innerHTML = svgHtml;
    return b;
  }

  function createManualBox() {
    const label = el('label', 'af-copy-fallback hidden');
    label.appendChild(el('span', 'af-sub', '剪贴板不可用，请选中并手动复制：'));
    const ta = document.createElement('textarea');
    ta.readOnly = true;
    label.appendChild(ta);
    return label;
  }

  function appendHighlightedText(parent, txt, query, globalCounter, targetIndex) {
    if (!query) {
      parent.appendChild(document.createTextNode(txt));
      return;
    }
    const matches = findMatches(txt, query);
    let cursor = 0;
    matches.forEach((m) => {
      if (m.start > cursor) parent.appendChild(document.createTextNode(txt.slice(cursor, m.start)));
      const mk = document.createElement('mark');
      mk.textContent = txt.slice(m.start, m.end);
      if (globalCounter.count === targetIndex) mk.className = 'af-find-active';
      globalCounter.count++;
      parent.appendChild(mk);
      cursor = m.end;
    });
    if (cursor < txt.length) parent.appendChild(document.createTextNode(txt.slice(cursor)));
  }

  function renderBodyViewer(container, rawText, opts) {
    let format = opts.defaultFormat || 'pretty';
    let findOpen = false;
    let query = '';
    let activeIdx = 0;

    const formats = Array.isArray(opts.formats) ? opts.formats : [];
    const bar = el('div', 'af-inline-bar');
    bar.style.justifyContent = formats.length > 0 ? 'space-between' : 'flex-end';
    bar.style.marginBottom = '8px';

    if (formats.length > 0) {
      const seg = el('div', 'af-seg');
      formats.forEach((f) => {
        const b = el('button', 'af-seg-btn' + (f.key === format ? ' active' : ''), f.label);
        b.type = 'button';
        b.addEventListener('click', () => {
          format = f.key;
          seg.querySelectorAll('.af-seg-btn').forEach((n) => n.classList.toggle('active', n === b));
          draw();
        });
        seg.appendChild(b);
      });
      bar.appendChild(seg);
    }

    const sideLabel = opts.side === 'request' ? 'Request' : 'Response';
    const targetName = opts.targetLabel || (sideLabel + ' Body');
    const findLabel = opts.targetLabel ? ('在' + opts.targetLabel + '中查找') : ('在 ' + targetName + ' 中查找');
    const copyLabel = opts.targetLabel ? ('复制' + opts.targetLabel) : ('复制 ' + targetName);
    const actGroup = el('div', 'af-actions');
    const findBtn = iconBtn(SVG_SEARCH, findLabel);
    const copyBtn = iconBtn(SVG_COPY, copyLabel);
    actGroup.append(findBtn, copyBtn);
    bar.appendChild(actGroup);

    const viewer = el('div', 'af-content-viewer');
    viewer.setAttribute('data-content-side', opts.side);
    viewer.setAttribute('data-content-kind', opts.kind || 'body');

    const findbar = el('div', 'af-findbar hidden');
    findbar.setAttribute('role', 'search');
    const inpLabel = el('label', 'af-find-input');
    const inp = document.createElement('input');
    inp.placeholder = opts.findPlaceholder || ('查找 ' + (opts.targetLabel || 'Body'));
    inp.autocomplete = 'off';
    inp.spellcheck = false;
    inpLabel.appendChild(inp);
    const countEl = el('span', 'af-find-count', '0 / 0');
    const prevBtn = iconBtn(SVG_UP, '上一个匹配');
    const nextBtn = iconBtn(SVG_DOWN, '下一个匹配');
    const closeBtn = iconBtn(SVG_CLOSE, '关闭查找');
    findbar.append(inpLabel, countEl, prevBtn, nextBtn, closeBtn);

    const pre = document.createElement('pre');
    if (opts.preClass) pre.className = opts.preClass;
    const manualBox = createManualBox();

    function currentText() {
      if (rawText === null || rawText === undefined || rawText === '') return '';
      if (format === 'pretty') return prettyJson(rawText);
      if (format === 'preview' && opts.previewText) return opts.previewText;
      return rawText;
    }

    let matchCount = 0;
    function draw() {
      const txt = currentText();
      copyBtn.disabled = !txt;
      pre.textContent = '';
      if (!txt) {
        countEl.textContent = '0 / 0';
        prevBtn.disabled = true;
        nextBtn.disabled = true;
        return;
      }
      const matches = findOpen && query ? findMatches(txt, query) : [];
      matchCount = matches.length;
      if (activeIdx >= matchCount) activeIdx = 0;
      const counter = { count: 0 };
      appendHighlightedText(pre, txt, findOpen ? query : '', counter, activeIdx);
      countEl.textContent = (matchCount ? activeIdx + 1 : 0) + ' / ' + matchCount;
      prevBtn.disabled = !matchCount;
      nextBtn.disabled = !matchCount;
      const activeEl = pre.querySelector('mark.af-find-active');
      if (activeEl && typeof activeEl.scrollIntoView === 'function') activeEl.scrollIntoView({ block: 'nearest' });
    }

    findBtn.addEventListener('click', () => {
      findOpen = !findOpen;
      findbar.classList.toggle('hidden', !findOpen);
      if (findOpen) {
        inp.focus();
      } else {
        query = '';
        inp.value = '';
        activeIdx = 0;
      }
      draw();
    });
    closeBtn.addEventListener('click', () => {
      findOpen = false;
      findbar.classList.add('hidden');
      query = '';
      inp.value = '';
      activeIdx = 0;
      draw();
    });
    inp.addEventListener('input', () => {
      query = inp.value;
      activeIdx = 0;
      draw();
    });
    inp.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' && matchCount > 0) {
        e.preventDefault();
        activeIdx = (activeIdx + (e.shiftKey ? -1 : 1) + matchCount) % matchCount;
        draw();
      } else if (e.key === 'Escape') {
        closeBtn.click();
      }
    });
    prevBtn.addEventListener('click', () => {
      if (!matchCount) return;
      activeIdx = (activeIdx - 1 + matchCount) % matchCount;
      draw();
    });
    nextBtn.addEventListener('click', () => {
      if (!matchCount) return;
      activeIdx = (activeIdx + 1) % matchCount;
      draw();
    });
    copyBtn.addEventListener('click', () => copyText(currentText(), manualBox));

    viewer.append(findbar, pre, manualBox);
    container.append(bar, viewer);
    draw();
  }

  function renderHeaderViewer(container, headers, headerText, side) {
    if (!headers || !headers.length) {
      container.appendChild(el('p', 'af-sub', '无请求头 / 响应头。'));
      return;
    }
    const sideLabel = side === 'request' ? 'Request' : 'Response';
    let findOpen = false;
    let query = '';
    let activeIdx = 0;

    const bar = el('div', 'af-inline-bar');
    bar.style.justifyContent = 'flex-end';
    bar.style.marginBottom = '8px';
    const actGroup = el('div', 'af-actions');
    const findBtn = iconBtn(SVG_SEARCH, '在 ' + sideLabel + ' Headers 中查找');
    const copyBtn = iconBtn(SVG_COPY, '复制 ' + sideLabel + ' Headers');
    actGroup.append(findBtn, copyBtn);
    bar.appendChild(actGroup);

    const findbar = el('div', 'af-findbar hidden');
    findbar.setAttribute('role', 'search');
    const inpLabel = el('label', 'af-find-input');
    const inp = document.createElement('input');
    inp.placeholder = '查找 Headers';
    inp.autocomplete = 'off';
    inp.spellcheck = false;
    inpLabel.appendChild(inp);
    const countEl = el('span', 'af-find-count', '0 / 0');
    const prevBtn = iconBtn(SVG_UP, '上一个匹配');
    const nextBtn = iconBtn(SVG_DOWN, '下一个匹配');
    const closeBtn = iconBtn(SVG_CLOSE, '关闭查找');
    findbar.append(inpLabel, countEl, prevBtn, nextBtn, closeBtn);

    const listWrap = el('div', 'af-headers');
    const manualBox = createManualBox();

    let matchCount = 0;
    function draw() {
      listWrap.textContent = '';
      const q = findOpen ? query : '';
      let total = 0;
      if (q) {
        headers.forEach((h) => {
          total += findMatches(h.name, q).length + findMatches(h.value, q).length;
        });
      }
      matchCount = total;
      if (activeIdx >= matchCount) activeIdx = 0;
      const counter = { count: 0 };
      headers.forEach((h) => {
        const row = el('div', 'af-header-row');
        const kNode = document.createElement('strong');
        appendHighlightedText(kNode, h.name, q, counter, activeIdx);
        const vNode = document.createElement('span');
        appendHighlightedText(vNode, h.value, q, counter, activeIdx);
        row.append(kNode, vNode);
        listWrap.appendChild(row);
      });
      countEl.textContent = (matchCount ? activeIdx + 1 : 0) + ' / ' + matchCount;
      prevBtn.disabled = !matchCount;
      nextBtn.disabled = !matchCount;
      const activeEl = listWrap.querySelector('mark.af-find-active');
      if (activeEl && typeof activeEl.scrollIntoView === 'function') activeEl.scrollIntoView({ block: 'nearest' });
    }

    findBtn.addEventListener('click', () => {
      findOpen = !findOpen;
      findbar.classList.toggle('hidden', !findOpen);
      if (findOpen) inp.focus();
      else { query = ''; inp.value = ''; activeIdx = 0; }
      draw();
    });
    closeBtn.addEventListener('click', () => {
      findOpen = false;
      findbar.classList.add('hidden');
      query = '';
      inp.value = '';
      activeIdx = 0;
      draw();
    });
    inp.addEventListener('input', () => { query = inp.value; activeIdx = 0; draw(); });
    inp.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' && matchCount > 0) {
        e.preventDefault();
        activeIdx = (activeIdx + (e.shiftKey ? -1 : 1) + matchCount) % matchCount;
        draw();
      } else if (e.key === 'Escape') closeBtn.click();
    });
    prevBtn.addEventListener('click', () => { if (matchCount) { activeIdx = (activeIdx - 1 + matchCount) % matchCount; draw(); } });
    nextBtn.addEventListener('click', () => { if (matchCount) { activeIdx = (activeIdx + 1) % matchCount; draw(); } });
    copyBtn.addEventListener('click', () => copyText(headerText, manualBox));

    container.append(bar, findbar, listWrap, manualBox);
    draw();
  }

  // Top-level controls
  document.getElementById('btn-copy-runid').addEventListener('click', () => copyText(report.runId || ''));

  const detailSubhead = document.getElementById('af-detail-subhead');
  const detailView = document.getElementById('af-detail-view');
  const jsonView = document.getElementById('af-json-view');
  const crumbEl = document.getElementById('af-crumb');
  const fullJsonPre = document.getElementById('af-full-json-pre');
  let cachedFullJson = null;
  function getFullJson() {
    if (cachedFullJson === null) {
      cachedFullJson = JSON.stringify(report, null, 2);
    }
    return cachedFullJson;
  }

  function setJsonMode(open) {
    if (open && !fullJsonPre.textContent) {
      fullJsonPre.textContent = getFullJson();
    }
    detailSubhead.classList.toggle('hidden', open);
    detailView.classList.toggle('hidden', open);
    jsonView.classList.toggle('hidden', !open);
    crumbEl.textContent = open ? '接口测试 / 完整 JSON' : '接口测试 / 报告详情';
    if (!open && steps.length) syncStepListHeight();
  }
  document.getElementById('btn-open-json').addEventListener('click', () => setJsonMode(true));
  document.getElementById('btn-back-detail').addEventListener('click', () => setJsonMode(false));
  document.getElementById('btn-copy-full-json').addEventListener('click', () => copyText(getFullJson()));
  document.getElementById('btn-download-json').addEventListener('click', () => {
    const blob = new Blob([getFullJson()], { type: 'application/json;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = (report.baseName || 'fox-report') + '.fox-report.json';
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  });

  if (!steps.length) {
    const col = document.getElementById('af-step-detail-col');
    col.textContent = '';
    col.appendChild(el('div', 'af-empty', '本次运行未记录任何执行步骤。'));
    return;
  }

  let selectedIdx = 0;
  const firstFailed = steps.findIndex((s) => s.state !== 'passed' && !s.skipped);
  if (firstFailed >= 0) selectedIdx = firstFailed;
  let activeReqTab = 'body';
  let activeRespTab = 'body';
  let layoutMode = 'stacked';
  let filterMode = 'all';
  let searchQuery = '';
  const expandedState = new Map();
  const filterExpandedOverride = new Map();

  function isFilteredView() {
    return filterMode !== 'all' || Boolean(searchQuery);
  }

  const stepListEl = document.getElementById('af-step-list');
  const stepItemsEl = document.getElementById('af-step-items');
  const stepListTitleEl = document.getElementById('af-step-list-title');
  const treeActionsEl = document.getElementById('af-tree-actions');
  const detailColEl = document.getElementById('af-step-detail-col');
  const filterButtons = Array.from(document.querySelectorAll('#af-step-filters .af-seg-btn'));
  const searchInputEl = document.getElementById('af-step-search');
  const expandAllBtn = document.getElementById('btn-expand-all');
  const collapseAllBtn = document.getElementById('btn-collapse-all');
  const reqTabs = Array.from(document.querySelectorAll('#req-tabs .af-tab'));
  const respTabs = Array.from(document.querySelectorAll('#resp-tabs .af-tab'));
  const layoutButtons = Array.from(document.querySelectorAll('#layout-switch .af-seg-btn'));
  const pmSplit = document.getElementById('af-pm-split');
  let stepButtons = [];

  function stepStateClass(st) {
    if (st.state === 'passed') return 'good';
    if (st.skipped) return '';
    return 'bad';
  }

  function stepStateText(st) {
    if (st.state === 'passed') return '通过';
    if (st.skipped) return '已跳过';
    return '失败';
  }

  function endpointMetaFor(st) {
    if (st.endpointKey) {
      return {
        key: st.endpointKey,
        method: st.endpointMethod || st.method || 'GET',
        path: st.endpointPath || st.endpointKey,
        isHTTP: true,
      };
    }
    if (st.url) {
      const m = String(st.method || 'GET').toUpperCase();
      let p = st.url;
      try {
        p = new URL(st.url).pathname || '/';
      } catch (_e) {
        const qi = p.indexOf('?');
        if (qi >= 0) p = p.slice(0, qi);
      }
      return { key: m + ' ' + p, method: m, path: p, isHTTP: true };
    }
    const fallbackName = st.caseBaseName || st.caseName || st.title || ('step-' + st.index);
    return { key: '__non_http__:' + fallbackName, method: '', path: fallbackName, isHTTP: false };
  }

  function matchesStepFilter(st) {
    if (filterMode === 'passed' && st.state !== 'passed') return false;
    if (filterMode === 'failed' && (st.state === 'passed' || st.skipped)) return false;
    if (searchQuery) {
      const ep = endpointMetaFor(st);
      const hay = [ep.key, st.url || '', st.title || '', st.caseName || '', st.caseBaseName || ''].join(' ').toLowerCase();
      if (!hay.includes(searchQuery)) return false;
    }
    return true;
  }

  function buildGroups() {
    const groups = [];
    const byKey = new Map();
    steps.forEach((st, idx) => {
      if (!matchesStepFilter(st)) return;
      const key = st.caseKey || st.caseBaseName || st.caseName || ('case-' + idx);
      const label = st.caseBaseName || st.caseName || st.title || key;
      let grp = byKey.get(key);
      if (!grp) {
        grp = {
          key,
          label,
          items: [],
          passed: 0,
          failed: 0,
          skipped: 0,
          totalDurMs: 0,
        };
        byKey.set(key, grp);
        groups.push(grp);
      }
      grp.items.push({ idx, st });
      if (st.state === 'passed') grp.passed++;
      else if (st.skipped) grp.skipped++;
      else grp.failed++;
      grp.totalDurMs += (st.durationMs || 0);
    });
    return groups;
  }

  function isGroupExpanded(grp) {
    if (isFilteredView()) {
      if (filterExpandedOverride.has(grp.key)) {
        return filterExpandedOverride.get(grp.key);
      }
      return true;
    }
    if (expandedState.has(grp.key)) {
      return expandedState.get(grp.key);
    }
    return grp.failed > 0;
  }

  function selectStepByIdx(idx, scrollDetail) {
    selectedIdx = idx;
    renderStep();
    if (scrollDetail && detailColEl) {
      const rect = detailColEl.getBoundingClientRect();
      if (rect.top < 0) {
        detailColEl.scrollIntoView({ behavior: 'smooth', block: 'start' });
      }
    }
  }

  function makeStepSelectButton(item) {
    const st = item.st;
    const btn = el('button', 'af-step-select af-step-child' + (item.idx === selectedIdx ? ' active' : ''));
    btn.type = 'button';
    btn.setAttribute('data-step-idx', String(item.idx));
    btn.setAttribute('data-state', st.state || 'passed');

    const ep = endpointMetaFor(st);
    const primaryText = st.index + '. ' + (st.title || ep.path || ('#' + st.index));
    const rowTag = (st.caseName && st.caseBaseName && st.caseName !== st.caseBaseName) ? st.caseName : '';
    const secondaryText = rowTag && ep.isHTTP ? (rowTag + ' · ' + ep.key) : (rowTag || (ep.isHTTP ? ep.key : ''));

    const titleRow = el('div', 'af-group-top');
    titleRow.appendChild(el('strong', 'af-step-child-title', primaryText));
    btn.appendChild(titleRow);

    if (secondaryText) {
      btn.appendChild(el('div', 'af-step-child-sub', secondaryText));
    }

    const metaRow = el('div', 'af-step-child-meta');
    const leftMeta = el('span', null);
    leftMeta.style.display = 'inline-flex';
    leftMeta.style.alignItems = 'center';
    leftMeta.style.gap = '5px';
    leftMeta.appendChild(el('span', 'af-step-dot ' + stepStateClass(st)));
    let statusLabel = stepStateText(st);
    if (st.hasResponse && st.statusCode) statusLabel = String(st.statusCode) + ' · ' + statusLabel;
    leftMeta.appendChild(el('span', null, statusLabel));
    metaRow.appendChild(leftMeta);
    metaRow.appendChild(el('span', null, st.skipped ? '—' : formatDuration(st.durationMs || 0)));
    btn.appendChild(metaRow);

    btn.addEventListener('click', () => selectStepByIdx(item.idx, true));
    return btn;
  }

  function renderStepTree() {
    if (!stepItemsEl) return;
    const groups = buildGroups();
    const visibleSteps = groups.reduce((acc, g) => acc + g.items.length, 0);

    if (stepListTitleEl) {
      const titleText = '用例列表（' + groups.length + '用例·' + visibleSteps + '条）';
      stepListTitleEl.textContent = titleText;
      stepListTitleEl.title = titleText;
    }
    if (treeActionsEl) {
      treeActionsEl.classList.toggle('hidden', groups.length === 0);
    }

    // If current selection is filtered out, move selection to first visible item.
    if (visibleSteps > 0) {
      const stillVisible = groups.some((g) => g.items.some((it) => it.idx === selectedIdx));
      if (!stillVisible) {
        selectedIdx = groups[0].items[0].idx;
      }
    }

    stepItemsEl.textContent = '';
    stepButtons = [];

    if (!groups.length) {
      stepItemsEl.appendChild(el('div', 'af-empty', '当前筛选条件下没有匹配的执行记录。'));
      syncStepListHeight();
      return;
    }

    groups.forEach((grp) => {
      const expanded = isGroupExpanded(grp);
      const wrap = el('div', 'af-group ' + (expanded ? 'expanded' : 'collapsed') + (grp.failed > 0 ? ' has-fail' : ''));
      wrap.setAttribute('data-group-key', grp.key);

      const head = el('button', 'af-group-head');
      head.type = 'button';
      head.setAttribute('aria-expanded', expanded ? 'true' : 'false');

      const top = el('div', 'af-group-top');
      top.appendChild(el('span', 'af-group-chevron', '▶'));
      top.appendChild(el('span', 'af-group-label case-lbl', grp.label));
      head.appendChild(top);

      const meta = el('div', 'af-group-meta');
      const badgeCls = grp.failed > 0 ? 'bad' : (grp.passed > 0 ? 'good' : '');
      const badgeText = grp.failed > 0
        ? (grp.passed + '/' + grp.items.length + ' · ' + grp.failed + ' 失败')
        : (grp.passed === grp.items.length
          ? (grp.passed + '/' + grp.items.length + ' 通过')
          : (grp.skipped === grp.items.length ? '已跳过' : (grp.items.length + ' 条')));
      const badge = el('span', 'af-group-badge ' + badgeCls);
      badge.appendChild(el('span', 'af-step-dot ' + badgeCls));
      badge.appendChild(el('span', null, badgeText));
      meta.appendChild(badge);
      meta.appendChild(el('span', null, grp.skipped === grp.items.length ? '—' : formatDuration(grp.totalDurMs)));
      head.appendChild(meta);

      const children = el('div', 'af-group-children');
      grp.items.forEach((item) => {
        const childBtn = makeStepSelectButton(item);
        stepButtons.push(childBtn);
        children.appendChild(childBtn);
      });

      head.addEventListener('click', () => {
        const nextOpen = wrap.classList.contains('collapsed');
        wrap.classList.toggle('expanded', nextOpen);
        wrap.classList.toggle('collapsed', !nextOpen);
        head.setAttribute('aria-expanded', nextOpen ? 'true' : 'false');
        if (isFilteredView()) {
          filterExpandedOverride.set(grp.key, nextOpen);
        } else {
          expandedState.set(grp.key, nextOpen);
        }
        if (nextOpen && grp.items.length === 1 && selectedIdx !== grp.items[0].idx) {
          selectStepByIdx(grp.items[0].idx, false);
        }
        syncStepListHeight();
      });

      wrap.append(head, children);
      stepItemsEl.appendChild(wrap);
    });

    syncStepListHeight();
  }

  function syncStepListHeight() {
    if (!stepListEl || !detailColEl) return;
    if (window.innerWidth <= 760) {
      stepListEl.style.maxHeight = '';
      return;
    }
    const rightH = detailColEl.offsetHeight || 0;
    const targetH = Math.max(rightH + 72, 680);
    stepListEl.style.maxHeight = targetH + 'px';
  }

  function shq(v) {
    return "'" + String(v == null ? '' : v).replace(/'/g, "'\\''") + "'";
  }

  function buildCurl(st) {
    if (!st.method || !st.url) return '';
    const q = shq;
    const cmd = 'curl';
    const cont = ' \\\n';
    const mFields = Array.isArray(st.multipartFields) ? st.multipartFields : [];
    const mLegacy = Array.isArray(st.multipartCurl) ? st.multipartCurl : [];
    const isMultipart = mFields.length > 0 || mLegacy.length > 0;

    let prefixComment = '';
    if (report.redactMode && report.redactMode !== 'off') {
      prefixComment += '# WARNING: report is redacted (mode=' + report.redactMode + '); replace masked credentials before replaying.\n';
    }
    if (st.requestTruncated) {
      prefixComment += '# WARNING: request body was truncated in report; replace --data-raw with the full payload before replaying.\n';
    }

    const parts = [cmd + ' -X ' + st.method + ' ' + q(st.url)];
    (st.requestHeaders || []).forEach((h) => {
      if (isMultipart && String(h.name || '').toLowerCase() === 'content-type') {
        return;
      }
      parts.push('  -H ' + q(h.name + ': ' + h.value));
    });
    if (mFields.length > 0) {
      mFields.forEach((mf) => {
        if (mf.isFile) {
          const target = mf.filePath || mf.fileName || 'upload.bin';
          const ctSuffix = mf.contentType ? ';type=' + mf.contentType : '';
          parts.push('  -F ' + q(mf.name + '=@' + target + ctSuffix));
        } else {
          parts.push('  --form-string ' + q(mf.name + '=' + (mf.value == null ? '' : mf.value)));
        }
      });
    } else if (mLegacy.length > 0) {
      mLegacy.forEach((f) => {
        const eqIdx = String(f).indexOf('=');
        const valPart = eqIdx >= 0 ? String(f).slice(eqIdx + 1) : '';
        if (valPart.startsWith('@')) {
          parts.push('  -F ' + q(f));
        } else {
          parts.push('  --form-string ' + q(f));
        }
      });
    } else if (st.requestBodyRaw) {
      parts.push('  --data-raw ' + q(st.requestBodyRaw));
    }
    return prefixComment + parts.join(cont);
  }

  function renderReqPane(st) {
    const container = document.getElementById('req-pane-content');
    container.textContent = '';
    if (activeReqTab === 'body') {
      if (!st.requestBodyRaw) {
        container.appendChild(el('p', 'af-sub', '空 body'));
        return;
      }
      renderBodyViewer(container, st.requestBodyRaw, {
        side: 'request',
        defaultFormat: 'pretty',
        formats: [{ key: 'pretty', label: 'Pretty' }, { key: 'raw', label: 'Raw' }],
      });
    } else if (activeReqTab === 'headers') {
      renderHeaderViewer(container, st.requestHeaders, st.requestHeaderText, 'request');
    } else {
      const bindings = st.bindings || [];
      if (!bindings.length) {
        container.appendChild(el('p', 'af-sub', '无入参或提取变量记录。'));
        return;
      }
      const wrap = el('div', 'af-table-wrap');
      const tbl = document.createElement('table');
      const thead = document.createElement('thead');
      const hr = document.createElement('tr');
      ['入参', '来源', '值'].forEach((h) => hr.appendChild(el('th', null, h)));
      thead.appendChild(hr);
      const tbody = document.createElement('tbody');
      bindings.forEach((b) => {
        const tr = document.createElement('tr');
        tr.appendChild(el('td', null, b.name));
        tr.appendChild(el('td', null, 'extract · ' + b.expr + ' (' + b.type + ')'));
        tr.appendChild(el('td', null, b.error ? 'ERROR: ' + b.error : b.value));
        tbody.appendChild(tr);
      });
      tbl.append(thead, tbody);
      wrap.appendChild(tbl);
      container.appendChild(wrap);
    }
  }

  function renderRespPane(st) {
    const container = document.getElementById('resp-pane-content');
    container.textContent = '';
    if (activeRespTab === 'body') {
      if (!st.hasResponse) {
        const banner = el('div', 'af-banner bad');
        banner.appendChild(el('strong', null, '未收到 HTTP 响应（response = null）'));
        container.appendChild(banner);
        return;
      }
      if (!st.responseBodyRaw) {
        container.appendChild(el('p', 'af-sub', '空 body（0 B）'));
        return;
      }
      renderBodyViewer(container, st.responseBodyRaw, {
        side: 'response',
        defaultFormat: 'pretty',
        previewText: (st.responseBodyRaw || '').slice(0, 4096),
        formats: [{ key: 'pretty', label: 'Pretty' }, { key: 'raw', label: 'Raw' }, { key: 'preview', label: 'Preview' }],
      });
    } else if (activeRespTab === 'headers') {
      renderHeaderViewer(container, st.responseHeaders, st.responseHeaderText, 'response');
    } else if (activeRespTab === 'assertions') {
      const list = st.assertions || [];
      if (!list.length) {
        container.appendChild(el('p', 'af-sub', '此步骤未配置断言规则。'));
        return;
      }
      const wrap = el('div', 'af-table-wrap');
      const tbl = document.createElement('table');
      const thead = document.createElement('thead');
      const hr = document.createElement('tr');
      ['选择器', '操作符', '预期', '实际', '结果'].forEach((h) => hr.appendChild(el('th', null, h)));
      thead.appendChild(hr);
      const tbody = document.createElement('tbody');
      list.forEach((a) => {
        const tr = document.createElement('tr');
        const selCell = document.createElement('td');
        selCell.appendChild(el('code', null, a.selector));
        if (a.description) selCell.appendChild(el('div', 'af-sub', a.description));
        tr.appendChild(selCell);
        tr.appendChild(el('td', null, a.operator));
        const expCell = document.createElement('td');
        expCell.appendChild(el('code', null, a.expected));
        tr.appendChild(expCell);
        const actCell = document.createElement('td');
        actCell.appendChild(el('code', null, a.actual));
        if (!a.passed && a.message) actCell.appendChild(el('div', 'af-sub', a.message));
        tr.appendChild(actCell);
        const resCell = document.createElement('td');
        const pill = el('span', 'af-pill ' + (a.passed ? 'good' : 'bad'));
        pill.appendChild(el('span', 'af-dot'));
        pill.appendChild(document.createTextNode(a.passed ? '通过' : '失败'));
        resCell.appendChild(pill);
        tr.appendChild(resCell);
        tbody.appendChild(tr);
      });
      tbl.append(thead, tbody);
      wrap.appendChild(tbl);
      container.appendChild(wrap);
    } else if (activeRespTab === 'timing') {
      const strip = el('div', 'af-report-meta-strip');
      [
        ['发送时间', st.sentAt || '—'],
        ['完成时间', st.endedAt || '—'],
        ['总耗时', formatDuration(st.durationMs || 0)],
      ].forEach(([k, v]) => {
        const item = el('span', 'af-meta-item');
        item.appendChild(el('span', 'af-meta-label', k));
        item.appendChild(el('span', 'af-meta-val', v));
        strip.appendChild(item);
      });
      const grid = el('div', 'af-timing');
      const sd = st.stageDurations || {};
      [
        ['dnsMs', sd.dns || 0],
        ['connectMs', sd.connect || 0],
        ['tlsMs', sd.tls || 0],
        ['writeMs', sd.write || 0],
        ['ttfbMs', sd.ttfb || 0],
        ['readMs', sd.read || 0],
        ['totalMs', sd.total || st.durationMs || 0],
      ].forEach(([k, v]) => {
        const cell = document.createElement('div');
        cell.appendChild(el('span', 'af-sub', k));
        const p = document.createElement('p');
        p.appendChild(el('strong', null, formatDuration(v)));
        cell.appendChild(p);
        grid.appendChild(cell);
      });
      container.append(strip, grid);
    } else if (activeRespTab === 'logs') {
      const fallbackRaw = (st.logs || []).map((e) => [e.timestamp, e.level, 'req=' + (e.req || st.reqid || ''), e.tag, e.summary].join(' ')).join('\n');
      const fullRawText = (st.rawLog && String(st.rawLog).trim()) ? String(st.rawLog) : fallbackRaw;
      if (!fullRawText) {
        container.appendChild(el('p', 'af-sub', '无原始日志记录。'));
        return;
      }
      renderBodyViewer(container, fullRawText, {
        side: 'logs',
        kind: 'logs',
        targetLabel: '日志',
        findPlaceholder: '查找日志',
        preClass: 'af-raw-log-pre',
        defaultFormat: 'raw',
        formats: [],
      });
    } else {
      const reqH = el('h3', null, '请求错误');
      reqH.style.marginTop = '4px';
      container.appendChild(reqH);
      if (!st.hasResponse && st.errorMessage) {
        const b = el('div', 'af-banner bad');
        b.appendChild(el('strong', null, st.errorCode || 'request_error'));
        b.appendChild(el('span', null, st.errorMessage));
        container.appendChild(b);
      } else {
        container.appendChild(el('p', 'af-sub', '无已记录错误。'));
      }

      container.appendChild(el('h3', null, '接口错误'));
      if (st.state !== 'passed' && st.errorMessage) {
        const b2 = el('div', 'af-banner bad');
        b2.appendChild(el('strong', null, st.errorCode || 'assertion_failed'));
        b2.appendChild(el('span', null, st.errorMessage));
        const kv = el('dl', 'af-kv');
        kv.append(
          el('dt', null, '发生阶段'), el('dd', null, st.occurPhase || 'running'),
          el('dt', null, '操作阶段'), el('dd', null, st.opPhase || 'asserting'),
          el('dt', null, '类别'), el('dd', null, st.category || 'assertion')
        );
        container.append(b2, kv);
      } else {
        container.appendChild(el('p', 'af-sub', '无已记录错误。'));
      }
    }
  }

  function renderStep() {
    const st = steps[selectedIdx] || steps[0];
    if (!st) return;

    stepButtons.forEach((btn) => {
      const idx = Number(btn.getAttribute('data-step-idx'));
      btn.classList.toggle('active', idx === selectedIdx);
    });

    document.getElementById('det-title').textContent = st.title;
    const pill = document.getElementById('det-state-pill');
    pill.className = 'af-pill ' + (st.state === 'passed' ? 'good' : st.skipped ? '' : 'bad');
    pill.querySelector('span:last-child').textContent = st.state === 'passed' ? '通过' : st.skipped ? '已跳过' : '失败';
    document.getElementById('det-trace-id').textContent = st.traceId || st.reqid;

    const urlbar = document.getElementById('det-urlbar');
    const skippedKv = document.getElementById('af-skipped-kv');
    if (st.skipped || !st.url) {
      urlbar.classList.add('hidden');
      skippedKv.classList.remove('hidden');
      pmSplit.classList.add('hidden');
      document.getElementById('skip-reqid').textContent = st.reqid || '—';
      document.getElementById('skip-times').textContent = (st.sentAt || '—') + ' / ' + (st.endedAt || '—');
      document.getElementById('skip-reason').textContent = st.skipReason || st.errorMessage || '—';
      syncStepListHeight();
      return;
    }

    urlbar.classList.remove('hidden');
    skippedKv.classList.add('hidden');
    pmSplit.classList.remove('hidden');

    const methodEl = document.getElementById('det-method');
    methodEl.textContent = st.method;
    methodEl.className = 'af-method ' + (st.method === 'GET' ? '' : st.method.toLowerCase());
    document.getElementById('det-url').textContent = st.url;

    reqTabs.forEach((t) => {
      const key = t.getAttribute('data-req-tab');
      if (key === 'headers') t.textContent = 'Headers (' + (st.requestHeaders || []).length + ')';
      t.classList.toggle('active', key === activeReqTab);
      t.setAttribute('aria-selected', key === activeReqTab ? 'true' : 'false');
    });
    const errCount = st.state !== 'passed' && st.errorMessage ? 1 : 0;
    respTabs.forEach((t) => {
      const key = t.getAttribute('data-resp-tab');
      if (key === 'headers') t.textContent = 'Headers (' + (st.responseHeaders || []).length + ')';
      if (key === 'assertions') t.textContent = '断言 (' + st.assertionsPassed + '/' + st.assertionsTotal + ')';
      if (key === 'errors') t.textContent = errCount > 0 ? '错误 (' + errCount + ')' : '错误';
      t.classList.toggle('active', key === activeRespTab);
      t.setAttribute('aria-selected', key === activeRespTab ? 'true' : 'false');
    });

    const statusEl = document.getElementById('resp-status');
    if (st.hasResponse && st.statusCode > 0) {
      statusEl.textContent = String(st.statusCode);
      statusEl.className = st.statusCode < 400 ? 'good' : 'bad';
    } else {
      statusEl.textContent = '无响应';
      statusEl.className = 'bad';
    }
    document.getElementById('resp-dur').textContent = formatDuration(st.durationMs || 0);
    document.getElementById('resp-size').textContent = st.bodySizeText || '0 B';

    const pop = document.getElementById('resp-timing-pop');
    pop.textContent = '';
    const sd = st.stageDurations || {};
    [['发送时间', st.sentAt || '—'], ['完成时间', st.endedAt || '—']].forEach(([k, v]) => {
      const r = el('div', 'af-pm-timing-row');
      r.append(el('span', null, k), el('strong', null, v));
      pop.appendChild(r);
    });
    pop.appendChild(el('div', 'af-pm-timing-div'));
    [
      ['dnsMs', formatDuration(sd.dns || 0)],
      ['connectMs', formatDuration(sd.connect || 0)],
      ['tlsMs', formatDuration(sd.tls || 0)],
      ['writeMs', formatDuration(sd.write || 0)],
      ['ttfbMs', formatDuration(sd.ttfb || 0)],
      ['readMs', formatDuration(sd.read || 0)],
    ].forEach(([k, v]) => {
      const r = el('div', 'af-pm-timing-row');
      r.append(el('span', null, k), el('strong', null, v));
      pop.appendChild(r);
    });
    pop.appendChild(el('div', 'af-pm-timing-div'));
    const totalRow = el('div', 'af-pm-timing-row');
    totalRow.append(el('span', null, 'totalMs'), el('strong', null, formatDuration(sd.total || st.durationMs || 0)));
    pop.appendChild(totalRow);

    renderReqPane(st);
    renderRespPane(st);
    syncStepListHeight();
  }

  filterButtons.forEach((btn) => {
    btn.addEventListener('click', () => {
      filterMode = btn.getAttribute('data-filter') || 'all';
      filterExpandedOverride.clear();
      filterButtons.forEach((b) => b.classList.toggle('active', b === btn));
      renderStepTree();
      renderStep();
    });
  });

  if (searchInputEl) {
    searchInputEl.addEventListener('input', () => {
      searchQuery = String(searchInputEl.value || '').trim().toLowerCase();
      filterExpandedOverride.clear();
      renderStepTree();
      renderStep();
    });
  }

  if (expandAllBtn) {
    expandAllBtn.addEventListener('click', () => {
      const targetMap = isFilteredView() ? filterExpandedOverride : expandedState;
      buildGroups().forEach((g) => targetMap.set(g.key, true));
      renderStepTree();
    });
  }
  if (collapseAllBtn) {
    collapseAllBtn.addEventListener('click', () => {
      const targetMap = isFilteredView() ? filterExpandedOverride : expandedState;
      buildGroups().forEach((g) => targetMap.set(g.key, false));
      renderStepTree();
    });
  }

  reqTabs.forEach((btn) => {
    btn.addEventListener('click', () => {
      activeReqTab = btn.getAttribute('data-req-tab') || 'body';
      reqTabs.forEach((b) => {
        const active = b === btn;
        b.classList.toggle('active', active);
        b.setAttribute('aria-selected', active ? 'true' : 'false');
      });
      renderReqPane(steps[selectedIdx]);
      syncStepListHeight();
    });
  });

  respTabs.forEach((btn) => {
    btn.addEventListener('click', () => {
      activeRespTab = btn.getAttribute('data-resp-tab') || 'body';
      respTabs.forEach((b) => {
        const active = b === btn;
        b.classList.toggle('active', active);
        b.setAttribute('aria-selected', active ? 'true' : 'false');
      });
      renderRespPane(steps[selectedIdx]);
      syncStepListHeight();
    });
  });

  layoutButtons.forEach((btn) => {
    btn.addEventListener('click', () => {
      layoutMode = btn.getAttribute('data-layout') || 'stacked';
      layoutButtons.forEach((b) => b.classList.toggle('active', b === btn));
      pmSplit.classList.toggle('side', layoutMode === 'side');
      syncStepListHeight();
    });
  });

  window.addEventListener('resize', syncStepListHeight);

  document.getElementById('btn-copy-trace').addEventListener('click', () => {
    const st = steps[selectedIdx];
    if (st) copyText(st.traceId || st.reqid);
  });
  document.getElementById('btn-copy-curl').addEventListener('click', () => {
    const st = steps[selectedIdx];
    if (st) copyText(buildCurl(st));
  });

  renderStepTree();
  renderStep();
  const activeBtn = stepButtons.find((b) => Number(b.getAttribute('data-step-idx')) === selectedIdx);
  if (selectedIdx > 0 && activeBtn && typeof activeBtn.scrollIntoView === 'function') {
    activeBtn.scrollIntoView({ block: 'nearest' });
  }
})();
</script>
</body>
</html>
`))
