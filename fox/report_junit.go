package fox

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	junitMaxMessageRunes     = 120
	junitRespPreviewMaxBytes = 2048
	junitSystemOutMaxBytes   = 64 * 1024
	junitSystemErrMaxBytes   = 16 * 1024
)

// JUnitReportOptions configures metadata overrides and defensive redaction when
// rendering a RunReport into JUnit XML.
type JUnitReportOptions struct {
	SuiteName string
	ClassName string
	Redactor  *Redactor
}

type junitTestSuites struct {
	XMLName  xml.Name         `xml:"testsuites"`
	Name     string           `xml:"name,attr"`
	Tests    int              `xml:"tests,attr"`
	Failures int              `xml:"failures,attr"`
	Errors   int              `xml:"errors,attr"`
	Skipped  int              `xml:"skipped,attr"`
	Time     string           `xml:"time,attr"`
	Suites   []junitTestSuite `xml:"testsuite"`
}

type junitTestSuite struct {
	Name      string          `xml:"name,attr"`
	Tests     int             `xml:"tests,attr"`
	Failures  int             `xml:"failures,attr"`
	Errors    int             `xml:"errors,attr"`
	Skipped   int             `xml:"skipped,attr"`
	Time      string          `xml:"time,attr"`
	Timestamp string          `xml:"timestamp,attr"`
	Cases     []junitTestCase `xml:"testcase"`
}

type junitProperty struct {
	Name  string `xml:"name,attr"`
	Value string `xml:"value,attr"`
}

type junitProperties struct {
	Properties []junitProperty `xml:"property"`
}

type junitTestCase struct {
	Name       string           `xml:"name,attr"`
	ClassName  string           `xml:"classname,attr"`
	Time       string           `xml:"time,attr"`
	Properties *junitProperties `xml:"properties,omitempty"`
	Skipped    *junitSkipped    `xml:"skipped,omitempty"`
	Failure    *junitFailure    `xml:"failure,omitempty"`
	Error      *junitFailure    `xml:"error,omitempty"`
	SystemOut  string           `xml:"system-out,omitempty"`
	SystemErr  string           `xml:"system-err,omitempty"`
}

type junitSkipped struct {
	Message string `xml:"message,attr,omitempty"`
}

type junitFailure struct {
	Message string `xml:"message,attr"`
	Type    string `xml:"type,attr,omitempty"`
	Body    string `xml:",chardata"`
}

type junitCaseStats struct {
	stepsTotal       int
	stepsPassed      int
	stepsFailed      int
	stepsSkipped     int
	requestsTotal    int
	assertionsTotal  int
	assertionsPassed int
	assertionsFailed int
}

// MarshalJUnitXML converts RunReport into standard JUnit XML for CI systems
// (Jenkins, GitLab CI, GitHub Actions).
func (r *RunReport) MarshalJUnitXML() ([]byte, error) {
	return r.MarshalJUnitXMLWithOptions(JUnitReportOptions{})
}

// MarshalJUnitXMLWithOptions converts RunReport into standard JUnit XML using
// optional suite/classname overrides and defensive redaction enforcement.
func (r *RunReport) MarshalJUnitXMLWithOptions(opts JUnitReportOptions) ([]byte, error) {
	if r == nil {
		return nil, fmt.Errorf("nil run report")
	}

	reportForJUnit, err := r.prepareRedactedForJUnit(opts.Redactor)
	if err != nil {
		return nil, err
	}

	envName := nonEmptyOr(sanitizeXMLSingleLine(reportForJUnit.Env), "local")
	suiteName := nonEmptyOr(sanitizeXMLSingleLine(opts.SuiteName), "fox-"+envName)
	className := nonEmptyOr(sanitizeXMLSingleLine(opts.ClassName), "fox."+envName)

	failures := 0
	errCount := 0
	skipped := 0
	hasAbortCase := false
	cases := make([]junitTestCase, 0, len(reportForJUnit.Cases)+1)

	for i, c := range reportForJUnit.Cases {
		caseName := nonEmptyOr(sanitizeXMLSingleLine(c.Name), nonEmptyOr(sanitizeXMLSingleLine(c.ID), fmt.Sprintf("case-%d", i+1)))
		tc := junitTestCase{
			Name:       caseName,
			ClassName:  className,
			Time:       fmt.Sprintf("%.3f", float64(c.DurationMs)/1000.0),
			Properties: buildJUnitCaseProperties(reportForJUnit, envName, c),
			SystemOut:  buildJUnitSystemOut(c),
			SystemErr:  buildJUnitSystemErr(c),
		}
		if c.State == "skipped" {
			skipped++
			tc.Skipped = &junitSkipped{
				Message: truncateJUnitMessage(nonEmptyOr(c.SkipReason, "skipped")),
			}
		} else if c.State != "passed" {
			if c.AbortedRun || (i == len(reportForJUnit.Cases)-1 && c.ErrorKind == ErrCancelled) {
				hasAbortCase = true
			}
			node := &junitFailure{
				Message: buildJUnitFailureSummary(c),
				Type:    sanitizeXMLSingleLine(nonEmptyOr(string(c.ErrorKind), "assertion")),
				Body:    buildJUnitFailureBody(c),
			}
			if c.State == "internal_error" {
				errCount++
				tc.Error = node
			} else {
				failures++
				tc.Failure = node
			}
		}
		cases = append(cases, tc)
	}

	if !reportForJUnit.IsComplete() && !hasAbortCase {
		failures++
		reason := nonEmptyOr(reportForJUnit.IncompleteReason, "run incomplete (cancelled or timed out)")
		msg := truncateJUnitMessage(reason)
		cases = append(cases, junitTestCase{
			Name:      "__run_incomplete__",
			ClassName: className,
			Time:      "0.000",
			Failure: &junitFailure{
				Message: msg,
				Type:    "run_incomplete",
				Body:    sanitizeXMLText(reason),
			},
		})
	}

	totalTime := fmt.Sprintf("%.3f", float64(reportForJUnit.DurationMs)/1000.0)
	doc := junitTestSuites{
		Name:     sanitizeXMLSingleLine(reportForJUnit.RunID),
		Tests:    len(cases),
		Failures: failures,
		Errors:   errCount,
		Skipped:  skipped,
		Time:     totalTime,
		Suites: []junitTestSuite{{
			Name:      suiteName,
			Tests:     len(cases),
			Failures:  failures,
			Errors:    errCount,
			Skipped:   skipped,
			Time:      totalTime,
			Timestamp: reportForJUnit.StartedAt.Format(time.RFC3339),
			Cases:     cases,
		}},
	}
	out, err := xml.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	return append([]byte(xml.Header), append(out, '\n')...), nil
}

// WriteJUnitXML writes the JUnit XML report atomically to path.
func (r *RunReport) WriteJUnitXML(path string) error {
	return r.WriteJUnitXMLWithOptions(path, JUnitReportOptions{})
}

// WriteJUnitXMLWithOptions writes the JUnit XML report atomically to path with options.
func (r *RunReport) WriteJUnitXMLWithOptions(path string, opts JUnitReportOptions) error {
	raw, err := r.MarshalJUnitXMLWithOptions(opts)
	if err != nil {
		return err
	}
	return writeReportFileAtomic(path, raw, 0644)
}

func (r *RunReport) prepareRedactedForJUnit(red *Redactor) (*RunReport, error) {
	junitRed := red
	if junitRed == nil || junitRed.IsOff() {
		wantMode := RedactMode(r.RedactMode)
		if wantMode == RedactOff || wantMode == "" {
			if r.RedactPII {
				wantMode = RedactMask
			} else {
				wantMode = RedactOff
			}
		}
		if wantMode != RedactOff {
			junitRed = NewRedactor(wantMode, r.RedactPII)
		}
	} else if r.RedactMode != "" || r.RedactPII {
		wantMode := clampRedactMode(junitRed.Mode(), RedactMode(r.RedactMode))
		if wantMode != junitRed.Mode() || (r.RedactPII && !junitRed.PII()) {
			pii := junitRed.PII() || r.RedactPII
			junitRed = junitRed.CloneWith(wantMode, &pii)
		}
	}
	if junitRed == nil || junitRed.IsOff() {
		return r, nil
	}
	metaUpgrade := redactModeRank(RedactMode(r.RedactMode)) < redactModeRank(junitRed.Mode()) || (junitRed.PII() && !r.RedactPII)
	scrubbedReason := r.IncompleteReason
	if scrubbedReason != "" {
		scrubbedReason = junitRed.ScrubText(scrubbedReason)
	}
	needCases := false
	for i := range r.Cases {
		if caseNeedsRedaction(&r.Cases[i], junitRed) {
			needCases = true
			break
		}
	}
	if !needCases && !metaUpgrade && scrubbedReason == r.IncompleteReason {
		return r, nil
	}
	cloned := *r
	cloned.IncompleteReason = scrubbedReason
	if redactModeRank(RedactMode(r.RedactMode)) < redactModeRank(junitRed.Mode()) {
		cloned.RedactMode = string(junitRed.Mode())
	}
	if junitRed.PII() {
		cloned.RedactPII = true
	}
	if !needCases || len(r.Cases) == 0 {
		return &cloned, nil
	}
	rawCases, err := json.Marshal(r.Cases)
	if err != nil {
		return nil, fmt.Errorf("clone report cases for junit redaction: %w", err)
	}
	var clonedCases []CaseReport
	dec := json.NewDecoder(bytes.NewReader(rawCases))
	dec.UseNumber()
	if err := dec.Decode(&clonedCases); err != nil {
		return nil, fmt.Errorf("decode cloned report cases for junit redaction: %w", err)
	}
	for i := range clonedCases {
		ensureCaseRedacted(&clonedCases[i], junitRed)
	}
	cloned.Cases = clonedCases
	return &cloned, nil
}

func collectJUnitCaseStats(steps []StepReport, st *junitCaseStats) {
	for _, s := range steps {
		st.stepsTotal++
		switch s.State {
		case "passed":
			st.stepsPassed++
		case "skipped":
			st.stepsSkipped++
		default:
			st.stepsFailed++
		}
		if s.Request != nil {
			st.requestsTotal++
		}
		st.requestsTotal += len(s.LoopExchanges)
		for _, a := range s.Assertions {
			st.assertionsTotal++
			if a.Passed {
				st.assertionsPassed++
			} else {
				st.assertionsFailed++
			}
		}
		if s.SubCase != nil {
			collectJUnitCaseStats(s.SubCase.Steps, st)
		}
	}
}

func buildJUnitCaseProperties(r *RunReport, envName string, c CaseReport) *junitProperties {
	var stats junitCaseStats
	collectJUnitCaseStats(c.Steps, &stats)

	var props []junitProperty
	addProp := func(k, v string) {
		v = sanitizeXMLSingleLine(v)
		if v != "" {
			props = append(props, junitProperty{Name: k, Value: v})
		}
	}
	addProp("run.id", r.RunID)
	addProp("env", envName)
	if rm := nonEmptyOr(c.RedactMode, r.RedactMode); rm != "" && rm != string(RedactOff) {
		addProp("redact.mode", rm)
	}
	addProp("case.id", c.ID)
	addProp("case.row", c.RowName)
	if len(c.Tags) > 0 {
		addProp("case.tags", strings.Join(c.Tags, ","))
	}
	addProp("case.base_url", c.BaseURL)
	addProp("case.state", nonEmptyOr(c.State, "unknown"))
	if c.ErrorKind != "" {
		addProp("case.error_kind", string(c.ErrorKind))
	}
	props = append(props,
		junitProperty{Name: "steps.total", Value: fmt.Sprintf("%d", stats.stepsTotal)},
		junitProperty{Name: "steps.passed", Value: fmt.Sprintf("%d", stats.stepsPassed)},
		junitProperty{Name: "steps.failed", Value: fmt.Sprintf("%d", stats.stepsFailed)},
		junitProperty{Name: "steps.skipped", Value: fmt.Sprintf("%d", stats.stepsSkipped)},
		junitProperty{Name: "requests.total", Value: fmt.Sprintf("%d", stats.requestsTotal)},
		junitProperty{Name: "assertions.total", Value: fmt.Sprintf("%d", stats.assertionsTotal)},
		junitProperty{Name: "assertions.passed", Value: fmt.Sprintf("%d", stats.assertionsPassed)},
		junitProperty{Name: "assertions.failed", Value: fmt.Sprintf("%d", stats.assertionsFailed)},
	)
	return &junitProperties{Properties: props}
}

func findFirstFailedStepChain(steps []StepReport, prefix []string) ([]string, *StepReport) {
	for i := range steps {
		st := &steps[i]
		if st.State == "passed" || st.State == "skipped" {
			continue
		}
		label := nonEmptyOr(strings.TrimSpace(st.Name), nonEmptyOr(st.StepID, fmt.Sprintf("step-%d", i+1)))
		chain := append(append([]string(nil), prefix...), label)
		if st.SubCase != nil {
			if subChain, subStep := findFirstFailedStepChain(st.SubCase.Steps, chain); subStep != nil {
				return subChain, subStep
			}
		}
		return chain, st
	}
	return nil, nil
}

// buildJUnitFailureSummary produces a single-line root-cause summary strictly
// capped at 120 runes with the most actionable signal upfront (for issue-tracker
// first-line parsing and Jenkins summary lists).
func buildJUnitFailureSummary(c CaseReport) string {
	chain, failedStep := findFirstFailedStepChain(c.Steps, nil)
	if failedStep != nil {
		stepTag := "[" + chain[len(chain)-1] + "] "
		if len(chain) > 1 {
			stepTag = "[" + strings.Join(chain, " > ") + "] "
		}
		epSuffix := formatJUnitShortEndpoint(failedStep)

		for _, a := range failedStep.Assertions {
			if !a.Passed {
				core := fmt.Sprintf("%s %s: expected %s, actual %s",
					a.Field, a.Kind,
					truncateRunes(formatJUnitValue(a.Expected), 24),
					truncateRunes(formatJUnitValue(a.Actual), 24),
				)
				if desc := strings.TrimSpace(a.Description); desc != "" {
					core = desc + " (" + core + ")"
				} else if msg := strings.TrimSpace(a.Message); msg != "" && !strings.Contains(core, msg) {
					core += " (" + truncateRunes(singleLineSpace(msg), 32) + ")"
				}
				return truncateJUnitMessage(stepTag + core + epSuffix)
			}
		}
		for _, ex := range failedStep.Extractions {
			if strings.TrimSpace(ex.Error) != "" {
				core := fmt.Sprintf("extract %s (%s): %s", ex.Name, ex.Expr, stripRedundantStepPrefix(ex.Error, failedStep.Name, failedStep.Request))
				return truncateJUnitMessage(stepTag + core + epSuffix)
			}
		}
		if strings.TrimSpace(failedStep.Error) != "" {
			core := stripRedundantStepPrefix(failedStep.Error, failedStep.Name, failedStep.Request)
			return truncateJUnitMessage(stepTag + core + epSuffix)
		}
	}
	raw := stripRedundantCasePrefix(c.Error, c.ID, c.RowName)
	return truncateJUnitMessage(nonEmptyOr(raw, "case failed"))
}

func formatJUnitShortEndpoint(st *StepReport) string {
	if st == nil || st.Request == nil {
		return ""
	}
	method := strings.TrimSpace(st.Request.Method)
	shortPath := strings.TrimSpace(st.Request.URL)
	if u, err := url.Parse(shortPath); err == nil && u.Path != "" {
		shortPath = u.Path
	}
	var parts []string
	if method != "" || shortPath != "" {
		parts = append(parts, strings.TrimSpace(method+" "+shortPath))
	}
	if st.Response != nil && st.Response.StatusCode > 0 {
		parts = append(parts, fmt.Sprintf("HTTP %d", st.Response.StatusCode))
	}
	if len(parts) == 0 {
		return ""
	}
	return " [" + strings.Join(parts, " ") + "]"
}

func buildJUnitFailureBody(c CaseReport) string {
	var b strings.Builder
	caseHeader := nonEmptyOr(c.Name, c.ID)
	if c.ID != "" && c.ID != caseHeader {
		fmt.Fprintf(&b, "Case: %s (ID: %s)\n", caseHeader, c.ID)
	} else if caseHeader != "" {
		fmt.Fprintf(&b, "Case: %s\n", caseHeader)
	}
	if c.RowName != "" {
		fmt.Fprintf(&b, "Parameter Row: %s\n", c.RowName)
	}
	fmt.Fprintf(&b, "State: %s | ErrorKind: %s | Duration: %dms\n",
		nonEmptyOr(c.State, "failed"),
		nonEmptyOr(string(c.ErrorKind), "assertion"),
		c.DurationMs,
	)

	chain, failedStep := findFirstFailedStepChain(c.Steps, nil)
	if failedStep != nil {
		fmt.Fprintf(&b, "Failed Step: %s (%dms)\n", strings.Join(chain, " -> "), failedStep.DurationMs)
		if failedStep.Request != nil {
			reqLine := strings.TrimSpace(failedStep.Request.Method + " " + failedStep.Request.URL)
			var extras []string
			if len(failedStep.Attempts) > 1 {
				extras = append(extras, fmt.Sprintf("attempts=%d", len(failedStep.Attempts)))
			}
			if failedStep.LoopIterations > 1 {
				extras = append(extras, fmt.Sprintf("loop=%d", failedStep.LoopIterations))
			}
			if len(extras) > 0 {
				reqLine += " (" + strings.Join(extras, ", ") + ")"
			}
			fmt.Fprintf(&b, "Request: %s\n", reqLine)
		}
		if failedStep.Response != nil {
			resp := failedStep.Response
			fmt.Fprintf(&b, "Response: HTTP %d (%dB, %dms", resp.StatusCode, resp.Size, resp.DurationMs)
			if sd := resp.StageDurations; sd != nil {
				fmt.Fprintf(&b, ", dns=%dms connect=%dms tls=%dms ttfb=%dms", sd.DNS, sd.Connect, sd.TLS, sd.TTFB)
			}
			b.WriteString(")\n")
		}
		for _, a := range failedStep.Assertions {
			if !a.Passed {
				fmt.Fprintf(&b, "Failed Assertion: field=%s kind=%s expected=%s actual=%s",
					a.Field, a.Kind, formatJUnitValue(a.Expected), formatJUnitValue(a.Actual))
				if a.Description != "" {
					fmt.Fprintf(&b, " desc=%q", a.Description)
				}
				if a.Message != "" {
					fmt.Fprintf(&b, " message=%q", a.Message)
				}
				b.WriteByte('\n')
			}
		}
		for _, ex := range failedStep.Extractions {
			if ex.Error != "" {
				fmt.Fprintf(&b, "Failed Extraction: %s (%s) -> %s\n", ex.Name, ex.Expr, ex.Error)
			}
		}
		if sc := failedStep.AIScorecard; sc != nil {
			fmt.Fprintf(&b, "AI Judge: decision=%s score=%d/%d", sc.Decision, sc.TotalScore, sc.PassThreshold)
			if len(sc.VetoTriggered) > 0 {
				fmt.Fprintf(&b, " veto=[%s]", strings.Join(sc.VetoTriggered, ","))
			}
			if len(sc.KeyPointsMissed) > 0 {
				fmt.Fprintf(&b, " missed=[%s]", strings.Join(sc.KeyPointsMissed, ","))
			}
			if sc.Reason != "" {
				fmt.Fprintf(&b, " reason=%s", singleLineSpace(sc.Reason))
			}
			b.WriteByte('\n')
		}
		if failedStep.Response != nil && strings.TrimSpace(failedStep.Response.Body) != "" {
			preview := truncateUTF8Bytes(strings.TrimSpace(failedStep.Response.Body), junitRespPreviewMaxBytes)
			fmt.Fprintf(&b, "Response Body Preview:\n%s\n", preview)
		}
	}
	if strings.TrimSpace(c.Error) != "" {
		fmt.Fprintf(&b, "Error:\n%s", strings.TrimSpace(c.Error))
	}
	return sanitizeXMLText(b.String())
}

func buildJUnitSystemOut(c CaseReport) string {
	if len(c.Steps) == 0 && len(c.Exports) == 0 {
		return ""
	}
	var b strings.Builder
	writeJUnitStepsTimeline(&b, c.Steps, "")
	if len(c.Exports) > 0 {
		keys := make([]string, 0, len(c.Exports))
		for k := range c.Exports {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		b.WriteString("Exports:\n")
		for _, k := range keys {
			fmt.Fprintf(&b, "  %s = %s\n", k, formatJUnitValue(c.Exports[k]))
		}
	}
	out := strings.TrimRight(b.String(), "\n")
	return sanitizeXMLText(truncateUTF8Bytes(out, junitSystemOutMaxBytes))
}

func writeJUnitStepsTimeline(b *strings.Builder, steps []StepReport, indent string) {
	for i, st := range steps {
		if b.Len() > junitSystemOutMaxBytes+64 {
			return
		}
		stepTitle := nonEmptyOr(strings.TrimSpace(st.Name), nonEmptyOr(st.StepID, fmt.Sprintf("step-%d", i+1)))
		stateLabel := strings.ToUpper(nonEmptyOr(st.State, "UNKNOWN"))
		fmt.Fprintf(b, "%s[%d] %s (%s, %dms)", indent, i+1, stepTitle, stateLabel, st.DurationMs)
		if st.Request != nil {
			fmt.Fprintf(b, " %s %s", st.Request.Method, st.Request.URL)
			if st.Response != nil {
				fmt.Fprintf(b, " -> HTTP %d (%dB, %dms)", st.Response.StatusCode, st.Response.Size, st.Response.DurationMs)
			}
			var meta []string
			if len(st.Attempts) > 1 {
				meta = append(meta, fmt.Sprintf("attempts=%d", len(st.Attempts)))
			}
			if st.LoopIterations > 1 {
				meta = append(meta, fmt.Sprintf("loop=%d", st.LoopIterations))
			}
			if len(st.Redirects) > 0 {
				meta = append(meta, fmt.Sprintf("redirects=%d", len(st.Redirects)))
			}
			if len(meta) > 0 {
				fmt.Fprintf(b, " [%s]", strings.Join(meta, ", "))
			}
		}
		b.WriteByte('\n')

		childIndent := indent + "    "
		if st.State == "skipped" && st.SkipReason != "" {
			fmt.Fprintf(b, "%sskip: %s\n", childIndent, singleLineSpace(st.SkipReason))
		}
		for _, a := range st.Assertions {
			if a.Passed {
				line := fmt.Sprintf("%s[PASS] assert %s %s %s", childIndent, a.Field, a.Kind, formatJUnitValue(a.Expected))
				if a.Description != "" {
					line += " (" + singleLineSpace(a.Description) + ")"
				}
				b.WriteString(line + "\n")
			} else {
				line := fmt.Sprintf("%s[FAIL] assert %s %s: expected=%s, actual=%s",
					childIndent, a.Field, a.Kind, formatJUnitValue(a.Expected), formatJUnitValue(a.Actual))
				if a.Description != "" {
					line += " (" + singleLineSpace(a.Description) + ")"
				}
				if a.Message != "" {
					line += " msg=" + singleLineSpace(a.Message)
				}
				b.WriteString(line + "\n")
			}
		}
		for _, ex := range st.Extractions {
			if ex.Error != "" {
				fmt.Fprintf(b, "%s[FAIL] extract %s (%s): %s\n", childIndent, ex.Name, ex.Expr, singleLineSpace(ex.Error))
			} else {
				fmt.Fprintf(b, "%sextract %s = %s (%s)\n", childIndent, ex.Name, truncateRunes(formatJUnitValue(ex.Value), 80), ex.Expr)
			}
		}
		if sc := st.AIScorecard; sc != nil {
			fmt.Fprintf(b, "%sai_judge: %s score=%d/%d", childIndent, sc.Decision, sc.TotalScore, sc.PassThreshold)
			if len(sc.Metrics) > 0 {
				mKeys := make([]string, 0, len(sc.Metrics))
				for k := range sc.Metrics {
					mKeys = append(mKeys, k)
				}
				sort.Strings(mKeys)
				pairs := make([]string, 0, len(mKeys))
				for _, k := range mKeys {
					pairs = append(pairs, fmt.Sprintf("%s=%d", k, sc.Metrics[k]))
				}
				fmt.Fprintf(b, " [%s]", strings.Join(pairs, ", "))
			}
			if sc.Reason != "" {
				fmt.Fprintf(b, " reason=%s", truncateRunes(singleLineSpace(sc.Reason), 120))
			}
			b.WriteByte('\n')
		}
		if st.Error != "" && len(st.Assertions) == 0 {
			fmt.Fprintf(b, "%serror: %s\n", childIndent, singleLineSpace(st.Error))
		}
		if st.SubCase != nil && len(st.SubCase.Steps) > 0 {
			writeJUnitStepsTimeline(b, st.SubCase.Steps, childIndent)
		}
	}
}

func buildJUnitSystemErr(c CaseReport) string {
	var b strings.Builder
	collectJUnitStepWarnings(&b, c.Steps, "")
	out := strings.TrimRight(b.String(), "\n")
	if out == "" {
		return ""
	}
	return sanitizeXMLText(truncateUTF8Bytes(out, junitSystemErrMaxBytes))
}

func collectJUnitStepWarnings(b *strings.Builder, steps []StepReport, prefix string) {
	for i, st := range steps {
		if b.Len() > junitSystemErrMaxBytes+64 {
			return
		}
		stepLabel := nonEmptyOr(strings.TrimSpace(st.Name), nonEmptyOr(st.StepID, fmt.Sprintf("step-%d", i+1)))
		if prefix != "" {
			stepLabel = prefix + " > " + stepLabel
		}
		for _, w := range st.Warnings {
			if strings.TrimSpace(w) != "" {
				fmt.Fprintf(b, "[WARN][%s] %s\n", stepLabel, strings.TrimSpace(w))
			}
		}
		for _, att := range st.Attempts {
			if strings.TrimSpace(att.Error) != "" {
				fmt.Fprintf(b, "[RETRY][%s] attempt #%d (%dms): %s\n", stepLabel, att.Attempt, att.DurationMs, strings.TrimSpace(att.Error))
			}
		}
		if st.SubCase != nil {
			collectJUnitStepWarnings(b, st.SubCase.Steps, stepLabel)
		}
	}
}

func formatJUnitValue(v any) string {
	if v == nil {
		return "null"
	}
	if s, ok := v.(string); ok {
		return singleLineSpace(s)
	}
	if raw, err := json.Marshal(v); err == nil {
		return singleLineSpace(string(raw))
	}
	return singleLineSpace(fmt.Sprintf("%v", v))
}

func stripRedundantCasePrefix(raw, caseID, rowName string) string {
	firstLine := firstNonEmptyLine(raw)
	if caseID != "" {
		firstLine = strings.TrimPrefix(firstLine, fmt.Sprintf("case %q: ", caseID))
	}
	if rowName != "" {
		firstLine = strings.TrimPrefix(firstLine, fmt.Sprintf("row %q: ", rowName))
	}
	return strings.TrimSpace(firstLine)
}

func stripRedundantStepPrefix(raw, stepName string, req *RequestRecord) string {
	firstLine := firstNonEmptyLine(raw)
	if stepName != "" {
		firstLine = strings.TrimPrefix(firstLine, fmt.Sprintf("step %q: ", stepName))
		firstLine = strings.TrimPrefix(firstLine, fmt.Sprintf("step %q ", stepName))
	}
	if req != nil && req.Method != "" && req.URL != "" {
		firstLine = strings.TrimPrefix(firstLine, fmt.Sprintf("http %s %s: ", req.Method, req.URL))
	}
	return strings.TrimSpace(firstLine)
}

func firstNonEmptyLine(s string) string {
	for _, line := range strings.Split(s, "\n") {
		t := strings.TrimSpace(line)
		if t != "" {
			return t
		}
	}
	return ""
}

func singleLineSpace(s string) string {
	return strings.Join(strings.Fields(sanitizeXMLText(s)), " ")
}

func sanitizeXMLSingleLine(s string) string {
	s = sanitizeXMLText(s)
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	return strings.TrimSpace(s)
}

func truncateJUnitMessage(s string) string {
	clean := singleLineSpace(s)
	if clean == "" {
		return "failed"
	}
	return truncateRunes(clean, junitMaxMessageRunes)
}

func truncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 || utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	if maxRunes <= 3 {
		runes := []rune(s)
		return string(runes[:maxRunes])
	}
	runes := []rune(s)
	return string(runes[:maxRunes-3]) + "..."
}

func truncateUTF8Bytes(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	const suffix = "\n...[truncated]"
	limit := maxBytes - len(suffix)
	if limit <= 0 {
		limit = maxBytes
	}
	for limit > 0 && !utf8.RuneStart(s[limit]) {
		limit--
	}
	return s[:limit] + suffix
}

// sanitizeXMLText strips characters disallowed by XML 1.0 Fifth Edition
// (#x9 | #xA | #xD | [#x20-#xD7FF] | [#xE000-#xFFFD] | [#x10000-#x10FFFF])
// so downstream Java/Jenkins/CI XML parsers never fail on control bytes.
func sanitizeXMLText(s string) string {
	if s == "" {
		return ""
	}
	needsClean := false
	for i := 0; i < len(s); {
		r, width := utf8.DecodeRuneInString(s[i:])
		if (r == utf8.RuneError && width == 1) || !isValidXML10Rune(r) {
			needsClean = true
			break
		}
		i += width
	}
	if !needsClean {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		r, width := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && width == 1 {
			i++
			continue
		}
		if isValidXML10Rune(r) {
			b.WriteRune(r)
		}
		i += width
	}
	return b.String()
}

func isValidXML10Rune(r rune) bool {
	return r == 0x09 ||
		r == 0x0A ||
		r == 0x0D ||
		(r >= 0x20 && r <= 0xD7FF) ||
		(r >= 0xE000 && r <= 0xFFFD) ||
		(r >= 0x10000 && r <= 0x10FFFF)
}
