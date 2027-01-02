package fox

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"unicode/utf8"
)

var (
	safeIDRe        = regexp.MustCompile(`[^A-Za-z0-9_.-]+`)
	strictSafeIDRe  = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)
	strictSHA256Re  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	exeSHAOnce      sync.Once
	cachedExeSHA256 string
)

const safeBodyPreviewMaxBytes = 4096

// SafeReportOptions configures metadata when exporting a RunReport to
// the bundled fox.safe-report/v1 schema.
type SafeReportOptions struct {
	CollectionID     string
	EnvironmentID    string
	RowID            string
	TenantID         string
	ProjectID        string
	BusinessModuleID string
	WorkspaceID      string
	IdentityID       string
	RequestHash      string
	WorkDir          string
	FailurePolicy    FailurePolicy
	HTMLBodyMaxBytes int
	Redactor         *Redactor
}

func computeExecutableSHA256() string {
	exeSHAOnce.Do(func() {
		exePath, err := os.Executable()
		if err != nil || exePath == "" {
			return
		}
		raw, err := os.ReadFile(exePath)
		if err != nil || len(raw) == 0 {
			return
		}
		sum := sha256.Sum256(raw)
		cachedExeSHA256 = hex.EncodeToString(sum[:])
	})
	return cachedExeSHA256
}

func computeCatalogSHA256(workDir string) string {
	var candidates []string
	if strings.TrimSpace(workDir) != "" {
		candidates = append(candidates,
			filepath.Join(workDir, "testcase", "fox.entrypoints.json"),
			filepath.Join(workDir, "fox.entrypoints.json"),
		)
	}
	candidates = append(candidates, filepath.Join("testcase", "fox.entrypoints.json"))
	for _, p := range candidates {
		raw, err := os.ReadFile(p)
		if err == nil && len(raw) > 0 {
			sum := sha256.Sum256(raw)
			return hex.EncodeToString(sum[:])
		}
	}
	return ""
}

// MarshalSafeReportV1 converts the RunReport into an fox.safe-report/v1 JSON
// document strictly conforming to the fox.safe-report/v1 JSON Schema.
func (r *RunReport) MarshalSafeReportV1(opts SafeReportOptions) ([]byte, error) {
	if r == nil {
		return nil, fmt.Errorf("nil run report")
	}
	if reqHashOpt := strings.ToLower(strings.TrimSpace(opts.RequestHash)); reqHashOpt != "" {
		if !strictSHA256Re.MatchString(reqHashOpt) {
			return nil, newFoxErrf(ErrConfig, "", "invalid RequestHash %q (expected 64 lowercase hex chars)", opts.RequestHash)
		}
		opts.RequestHash = reqHashOpt
	}

	sourceMode := "local_development"
	if strings.TrimSpace(opts.TenantID) != "" {
		sourceMode = "platform_approved"
		for _, field := range []struct{ label, val string }{
			{"tenantId", strings.TrimSpace(opts.TenantID)},
			{"projectId", nonEmptyOr(strings.TrimSpace(opts.ProjectID), "fox-project")},
			{"businessModuleId", nonEmptyOr(strings.TrimSpace(opts.BusinessModuleID), "fox-module")},
		} {
			if !strictSafeIDRe.MatchString(field.val) {
				return nil, newFoxErrf(ErrConfig, "", "invalid %s %q for safe-report/v1 (must match ^[A-Za-z0-9_.-]{1,128}$)", field.label, field.val)
			}
		}
	}

	runID := sanitizeSafeID(r.RunID, "fox-run")
	collectionID := sanitizeSafeID(opts.CollectionID, "fox-collection")
	envID := sanitizeSafeID(opts.EnvironmentID, sanitizeSafeID(r.Env, "local"))
	rowID := sanitizeSafeID(opts.RowID, "row-default")

	startedMs := r.StartedAt.UnixMilli()
	endedMs := r.EndedAt.UnixMilli()
	if startedMs <= 0 {
		startedMs = 1
	}
	if endedMs < startedMs {
		endedMs = startedMs
	}

	red := opts.Redactor
	redactActive := sourceMode == "platform_approved" || (red != nil && !red.IsOff()) || (r.RedactMode != "" && r.RedactMode != string(RedactOff)) || r.RedactPII
	safeRed := red
	if redactActive {
		floor := RedactOff
		if sourceMode == "platform_approved" || r.RedactPII {
			floor = RedactMask
		}
		wantMode := clampRedactMode(RedactMode(r.RedactMode), floor)
		if safeRed == nil || safeRed.IsOff() {
			if wantMode == RedactOff {
				wantMode = RedactMask
			}
			safeRed = NewRedactor(wantMode, r.RedactPII)
		} else if redactModeRank(safeRed.Mode()) < redactModeRank(wantMode) || (r.RedactPII && !safeRed.PII()) {
			pii := safeRed.PII() || r.RedactPII
			safeRed = safeRed.CloneWith(clampRedactMode(safeRed.Mode(), wantMode), &pii)
		}
	}

	casesForSafe := r.Cases
	if redactActive && !safeRed.IsOff() && len(r.Cases) > 0 {
		needAny := false
		for i := range r.Cases {
			if caseNeedsRedaction(&r.Cases[i], safeRed) {
				needAny = true
				break
			}
		}
		if needAny {
			// Deep-clone Cases via JSON roundtrip before applying safe-report redaction
			// so the caller's in-memory RunReport is never mutated. Fail closed if cloning fails.
			rawCases, cErr := json.Marshal(r.Cases)
			if cErr != nil {
				return nil, fmt.Errorf("clone report cases for safe-report redaction: %w", cErr)
			}
			var cloned []CaseReport
			dec := json.NewDecoder(bytes.NewReader(rawCases))
			dec.UseNumber()
			if dErr := dec.Decode(&cloned); dErr != nil {
				return nil, fmt.Errorf("decode cloned report cases for safe-report redaction: %w", dErr)
			}
			for i := range cloned {
				ensureCaseRedacted(&cloned[i], safeRed)
			}
			casesForSafe = cloned
		}
	}

	interfaces := make([]any, 0, len(casesForSafe))
	plannedInstances := make([]any, 0, len(casesForSafe))
	var topOmittedFields []any
	seenTopOmitted := make(map[string]bool)
	reqCounter := 0
	var firstFailKind ErrKind
	var firstFailMsg string
	var firstFailState string

	for idx, c := range casesForSafe {
		caseRed := safeRed
		if caseRed != nil && len(c.SensitiveVars) > 0 {
			caseRed = caseRed.CloneWith(caseRed.Mode(), nil, c.SensitiveVars...)
		}
		ifc, ifOmitted := buildSafeInterface(idx, c, &reqCounter, redactActive, caseRed)
		interfaces = append(interfaces, ifc)
		for _, om := range ifOmitted {
			if !seenTopOmitted[om] {
				seenTopOmitted[om] = true
				topOmittedFields = append(topOmittedFields, om)
			}
		}
		if stStr, _ := ifc["state"].(string); stStr != "passed" && stStr != "skipped" && firstFailState == "" {
			firstFailState = stStr
			firstFailKind = c.ErrorKind
			firstFailMsg = c.Error
		}
		plannedInstances = append(plannedInstances, map[string]any{
			"instanceId":      ifc["instanceId"],
			"interfaceId":     ifc["interfaceId"],
			"caseRevision":    "1",
			"dependencies":    []any{},
			"bindings":        []any{},
			"requiredOutputs": []any{},
		})
	}
	if topOmittedFields == nil {
		topOmittedFields = []any{}
	}

	complete := r.IsComplete()
	var incompleteReason any
	cancellation := map[string]any{
		"accepted":      false,
		"requestedAtMs": nil,
		"completedAtMs": nil,
	}

	overallState := "passed"
	if !complete {
		reasonStr := nonEmptyOr(r.IncompleteReason, "cancelled")
		if redactActive && safeRed != nil && !safeRed.IsOff() && reasonStr != "cancelled" && reasonStr != "timeout" {
			reasonStr = scrubIncompleteReasonWithCases(safeRed, reasonStr, r.Cases)
		}
		incompleteReason = reasonStr
		if reasonStr == "timeout" {
			overallState = "timed_out"
			if firstFailKind == "" {
				firstFailKind = ErrTimeout
			}
		} else {
			overallState = "cancelled"
			if firstFailKind == "" {
				firstFailKind = ErrCancelled
			}
			reqAt := r.CancelledAtMs
			if reqAt <= 0 || reqAt > endedMs {
				reqAt = startedMs
			}
			cancellation = map[string]any{
				"accepted":      true,
				"requestedAtMs": reqAt,
				"completedAtMs": endedMs,
			}
		}
	} else if !r.Success {
		switch firstFailState {
		case "internal_error", "timed_out", "cancelled", "failed":
			overallState = firstFailState
		default:
			overallState = "failed"
		}
	}

	artifactSHA := computeExecutableSHA256()
	catalogSHA := computeCatalogSHA256(opts.WorkDir)

	var scope map[string]any
	var localIdentity any
	var frozenInputs any
	var requestHash string
	if sourceMode == "platform_approved" {
		scope = map[string]any{
			"tenantId":         strings.TrimSpace(opts.TenantID),
			"projectId":        nonEmptyOr(strings.TrimSpace(opts.ProjectID), "fox-project"),
			"businessModuleId": nonEmptyOr(strings.TrimSpace(opts.BusinessModuleID), "fox-module"),
		}
		localIdentity = nil
		frozenInputs = nil
		if opts.RequestHash != "" {
			requestHash = opts.RequestHash
		} else {
			sum := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%s|%d", runID, collectionID, envID, len(casesForSafe))))
			requestHash = hex.EncodeToString(sum[:])
		}
	} else {
		scope = map[string]any{"tenantId": nil}
		ws := sanitizeSafeID(opts.WorkspaceID, "fox-local")
		id := sanitizeSafeID(opts.IdentityID, "fox-runner")
		localIdentity = map[string]any{"workspaceId": ws, "identityId": id}
		baseURL := "https://fox.example.invalid"
		for _, c := range casesForSafe {
			if c.BaseURL != "" {
				baseURL = c.BaseURL
				break
			}
		}
		proj := buildLocalFrozenInputs(ws, id, collectionID, envID, rowID, baseURL, endedMs, opts.FailurePolicy, artifactSHA, catalogSHA, plannedInstances)
		if opts.RequestHash != "" {
			requestHash = opts.RequestHash
		} else {
			projBytes, err := json.Marshal(proj)
			if err != nil {
				return nil, fmt.Errorf("marshal local frozenInputs: %w", err)
			}
			sum := sha256.Sum256(projBytes)
			requestHash = hex.EncodeToString(sum[:])
		}
		frozenInputs = proj
	}

	var topErr any
	if overallState != "passed" {
		topErr = buildSafeErrorObject(firstFailKind, firstFailMsg, nil)
	}

	doc := map[string]any{
		"schema":                    "fox.safe-report/v1",
		"isSyntheticData":           false,
		"runId":                     runID,
		"requestHash":               requestHash,
		"scope":                     scope,
		"state":                     overallState,
		"startedAtMs":               startedMs,
		"endedAtMs":                 endedMs,
		"attempt":                   1,
		"collections":               []any{map[string]any{"collectionId": collectionID, "environmentId": envID, "rowId": rowID, "reqid": sanitizeSafeID("coll-"+collectionID, "coll-1"), "interfaces": interfaces}},
		"highestContiguousSequence": 1,
		"finalSequence":             1,
		"complete":                  complete,
		"incompleteReason":          incompleteReason,
		"error":                     topErr,
		"diagnostics":               []any{},
		"sourceMode":                sourceMode,
		"localIdentity":             localIdentity,
		"frozenInputs":              frozenInputs,
		"declaredSource":            nil,
		"observedSource": map[string]any{
			"sourceTreeSha256":      nil,
			"sourceInputsSha256":    nil,
			"buildManifestSha256":   nil,
			"artifactSha256":        nullableSHA256(artifactSHA),
			"catalogSha256":         nullableSHA256(catalogSHA),
			"sdkArchiveSha256":      nil,
			"toolchainBinarySha256": nil,
			"toolchainTreeSha256":   nil,
		},
		"declaredProfile": nil,
		"observedProfile": map[string]any{
			"identitySha256":      nil,
			"rawProfileSha256":    nil,
			"runtimeBudgetSha256": nil,
		},
		"cancellation":   cancellation,
		"classification": map[string]any{"state": "classified", "policyRevision": nil, "omittedFields": topOmittedFields},
	}
	if sourceMode == "local_development" {
		doc["approved"] = false
		doc["executionReady"] = false
		doc["preflightPassed"] = true
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(doc); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func nullableSHA256(s string) any {
	if strictSHA256Re.MatchString(s) {
		return s
	}
	return nil
}

// WriteSafeReportV1 writes the fox.safe-report/v1 JSON atomically to path.
func (r *RunReport) WriteSafeReportV1(path string, opts SafeReportOptions) error {
	raw, err := r.MarshalSafeReportV1(opts)
	if err != nil {
		return err
	}
	return writeReportFileAtomic(path, raw, 0644)
}

func normalizeSafeInterfaceState(state string, kind ErrKind) string {
	switch state {
	case "passed", "skipped", "cancelled", "timed_out", "internal_error", "failed":
		return state
	}
	switch kind {
	case ErrInternal:
		return "internal_error"
	case ErrTimeout:
		return "timed_out"
	case ErrCancelled:
		return "cancelled"
	default:
		if state == "" {
			return "passed"
		}
		return "failed"
	}
}

func isSensitiveOutputName(name string, red *Redactor) bool {
	if isSensitiveName(name) || isBuiltInSensitiveKey(name) {
		return true
	}
	return red != nil && red.IsSensitiveKey(name)
}

func subCaseHasNonPassedStep(c *CaseReport) bool {
	if c == nil {
		return false
	}
	for _, st := range c.Steps {
		if st.SubCase != nil {
			if subCaseHasNonPassedStep(st.SubCase) {
				return true
			}
			if st.State != "passed" && st.State != "skipped" {
				return true
			}
			continue
		}
		if st.State != "passed" && st.State != "skipped" {
			return true
		}
	}
	return false
}

func buildSafeInterface(idx int, c CaseReport, reqCounter *int, redactActive bool, red *Redactor) (map[string]any, []string) {
	baseInst := fmt.Sprintf("case-%d", idx+1)
	instanceID := baseInst
	if strings.TrimSpace(c.RowName) != "" {
		instanceID = sanitizeSafeID(baseInst+"-"+c.RowName, baseInst)
	}
	rawIfID := strings.TrimSpace(c.ID)
	if rawIfID == "" {
		rawIfID = deriveInterfaceID(c.Name, baseInst)
	}
	interfaceID := sanitizeSafeID(rawIfID, baseInst)
	ifState := normalizeSafeInterfaceState(c.State, c.ErrorKind)

	requests := []any{}
	steps := []any{}
	assertions := []any{}
	extractions := []any{}
	type extractedCandidate struct {
		name         string
		declaredType string
		defined      bool
		value        any
		sensitive    bool
	}
	var extractedOutputs []extractedCandidate
	extractedByName := make(map[string]extractedCandidate)
	topExtractedByName := make(map[string]extractedCandidate)

	stepCounter := 0
	var collectSteps func(prefix string, stepList []StepReport)
	collectSteps = func(prefix string, stepList []StepReport) {
		for _, st := range stepList {
			if st.SubCase != nil {
				subTag := sanitizeSafeID(nonEmptyOr(st.SubCase.ID, nonEmptyOr(st.Name, st.SubCase.Name)), "sub")
				nextPrefix := subTag
				if prefix != "" {
					nextPrefix = prefix + "." + subTag
				}
				collectSteps(nextPrefix, st.SubCase.Steps)
				needWrapperStep := len(st.SubCase.Steps) == 0 ||
					(st.State != "passed" && st.State != "skipped" && !subCaseHasNonPassedStep(st.SubCase))
				if !needWrapperStep {
					continue
				}
			}
			stepCounter++
			stepInstID := fmt.Sprintf("step-%d", stepCounter)
			rawStepName := nonEmptyOr(st.Name, stepInstID)
			if prefix != "" {
				rawStepName = prefix + "." + rawStepName
			}
			stepID := sanitizeSafeID(rawStepName, stepInstID)
			stState := normalizeSafeInterfaceState(st.State, st.ErrorKind)

			reqIDs := []any{}
			appendExchange := func(st StepReport) {
				if st.Request == nil || (!st.Request.Wrote && !st.Request.WriteUncertain && st.Response == nil) {
					return
				}
				if st.Request.SubmittedAtMs > 0 {
					st.StartedAtMs = st.Request.SubmittedAtMs
				}
				*reqCounter++
				callIdx := *reqCounter - 1
				logicalCallID := fmt.Sprintf("call-%d", *reqCounter)
				var prevHopReqID any

				for hopIdx, hop := range st.Redirects {
					hopReqID := sanitizeSafeID(hop.ReqID, fmt.Sprintf("http-%d-hop-%d", *reqCounter, hopIdx+1))
					reqIDs = append(reqIDs, hopReqID)
					requests = append(requests, buildSafeRedirectHopRequest(hopReqID, logicalCallID, callIdx, hopIdx, prevHopReqID, stepInstID, hop, st.StartedAtMs))
					prevHopReqID = hopReqID
				}

				finalReqID := fmt.Sprintf("http-%d", *reqCounter)
				if st.Request.ReqID != "" {
					finalReqID = sanitizeSafeID(st.Request.ReqID, finalReqID)
				}
				reqIDs = append(reqIDs, finalReqID)
				requests = append(requests, buildSafeRequest(finalReqID, logicalCallID, callIdx, len(st.Redirects), prevHopReqID, stepInstID, st))
			}

			for _, lx := range st.LoopExchanges {
				appendExchange(StepReport{StartedAtMs: st.StartedAtMs, Request: lx.Request,
					Response: lx.Response, Attempts: lx.Attempts, Redirects: lx.Redirects})
			}
			appendExchange(st)

			for _, ex := range st.Extractions {
				safeVarName := sanitizeSafeID(ex.Name, "var")
				sens := isSensitiveOutputName(ex.Name, red) || red.isSensitiveExtractionExpr(ex.Expr, ex.Type)
				var extErr any
				if ex.Error != "" {
					extErr = buildSafeErrorObject(ErrExtract, ex.Error, map[string]any{
						"variableName":  safeVarName,
						"extractorType": nonEmptyOr(ex.Type, "jsonpath"),
						"reason":        truncateParamStr(ex.Error, 256),
					})
				}
				extractions = append(extractions, map[string]any{
					"stepInstanceId": stepInstID,
					"name":           safeVarName,
					"defined":        ex.Error == "",
					"type":           nonEmptyOr(ex.Type, "string"),
					"sensitive":      sens,
					"error":          extErr,
				})
				cand := extractedCandidate{
					name:         ex.Name,
					declaredType: safeDeclaredType(ex.Type),
					defined:      ex.Error == "",
					value:        ex.Value,
					sensitive:    sens,
				}
				// Only direct top-level step extractions (prefix == "") participate in
				// fallback declaredOutputs when Config.ExportVars is not declared,
				// matching static catalog semantics so internal sub-case extractions do
				// not leak into a parent collection's public outputs.
				if prefix == "" {
					extractedOutputs = append(extractedOutputs, cand)
					topExtractedByName[ex.Name] = cand
				}
				extractedByName[ex.Name] = cand
			}

			for _, a := range st.Assertions {
				var asErr any
				if !a.Passed {
					msg := nonEmptyOr(a.Message, nonEmptyOr(a.Description, "assertion_failed"))
					params := map[string]any{
						"assertionType": nonEmptyOr(a.Kind, "equal"),
						"fieldPointer":  truncateParamStr(a.Field, 256),
						"observed":      truncateParamStr(formatScalar(a.Actual), 256),
						"reason":        truncateParamStr(msg, 256),
					}
					asErr = buildSafeErrorObject(ErrAssertion, msg, params)
				}
				assertions = append(assertions, map[string]any{
					"stepInstanceId": stepInstID,
					"passed":         a.Passed,
					"error":          asErr,
				})
			}

			stStart := st.StartedAtMs
			stEnd := st.EndedAtMs
			if stStart <= 0 {
				stStart = 1
			}
			if stEnd < stStart {
				stEnd = stStart
			}
			var stErr any
			if stState != "passed" && stState != "skipped" {
				stErr = buildSafeErrorObject(st.ErrorKind, st.Error, map[string]any{
					"stepId": stepID,
				})
			}
			steps = append(steps, map[string]any{
				"stepId":         stepID,
				"stepInstanceId": stepInstID,
				"kind":           "main",
				"state":          stState,
				"startedAtMs":    stStart,
				"endedAtMs":      stEnd,
				"durationMs":     nonNegInt64(st.DurationMs),
				"requestReqids":  reqIDs,
				"error":          stErr,
				"diagnostics":    []any{},
			})
		}
	}
	collectSteps("", c.Steps)

	// Build declaredOutputs: filter to explicit CaseReport.Exports when non-empty;
	// fall back to extracted variables when Exports is empty so top-level cases retain outputs.
	declared := []any{}
	var omittedFields []string
	var omittedAny []any
	appendDeclared := func(rawName string, val any, declType string, defined bool) {
		safeName := sanitizeSafeID(rawName, "var")
		sens := isSensitiveOutputName(rawName, red)
		if !sens {
			if cand, ok := topExtractedByName[rawName]; ok && cand.sensitive {
				sens = true
			} else if cand, ok := extractedByName[rawName]; ok && cand.sensitive {
				sens = true
			}
		}
		if !sens {
			if s, ok := val.(string); ok && isAlreadyMaskedLiteral(strings.TrimSpace(s)) {
				sens = true
			}
		}
		committed := ifState == "passed" && defined
		normDeclType := safeDeclaredType(declType)
		if sens && redactActive {
			omPath := "declaredOutputs." + safeName
			omittedFields = append(omittedFields, omPath)
			omittedAny = append(omittedAny, omPath)
			declared = append(declared, map[string]any{
				"name":           safeName,
				"classification": "sensitive",
				"committed":      committed,
				"defined":        defined,
				"length":         nil,
				"omittedReason":  "sensitive_value_omitted",
				"sensitive":      true,
				"value":          nil,
				"declaredType":   normDeclType,
				"observedType":   nullableObservedType(defined, normDeclType),
			})
			return
		}
		var lenVal any
		if defined && val != nil {
			if n, ok := valueLength(val); ok {
				lenVal = n
			}
		}
		// In local_development with redaction disabled (!redactActive), keep raw value
		// for local debugging and emit non_sensitive classification so host validators
		// never see `sensitive: true` paired with a non-null value.
		declared = append(declared, map[string]any{
			"name":           safeName,
			"classification": "non_sensitive",
			"committed":      committed,
			"defined":        defined,
			"length":         lenVal,
			"omittedReason":  nil,
			"sensitive":      false,
			"value":          val,
			"declaredType":   normDeclType,
			"observedType":   nullableObservedType(defined, normDeclType),
		})
	}

	if len(c.DeclaredExports) > 0 {
		expSet := make(map[string]bool, len(c.DeclaredExports))
		expKeys := make([]string, 0, len(c.DeclaredExports))
		for _, k := range c.DeclaredExports {
			if k == "" || expSet[k] {
				continue
			}
			expSet[k] = true
			expKeys = append(expKeys, k)
		}
		sort.Strings(expKeys)
		for _, k := range expKeys {
			if v, ok := c.Exports[k]; ok {
				declType := safeDeclaredType(valueTypeName(v))
				if cand, okC := topExtractedByName[k]; okC {
					declType = cand.declaredType
				} else if cand, okC := extractedByName[k]; okC {
					declType = cand.declaredType
				}
				appendDeclared(k, v, declType, true)
			} else {
				declType := "string"
				if cand, okC := extractedByName[k]; okC {
					declType = safeDeclaredType(cand.declaredType)
				}
				appendDeclared(k, nil, declType, false)
			}
		}
	} else if len(c.Exports) > 0 {
		expKeys := make([]string, 0, len(c.Exports))
		for k := range c.Exports {
			expKeys = append(expKeys, k)
		}
		sort.Strings(expKeys)
		for _, k := range expKeys {
			v := c.Exports[k]
			declType := safeDeclaredType(valueTypeName(v))
			if cand, ok := topExtractedByName[k]; ok {
				declType = cand.declaredType
			} else if cand, ok := extractedByName[k]; ok {
				declType = cand.declaredType
			}
			appendDeclared(k, v, declType, true)
		}
	} else {
		seenOut := make(map[string]bool, len(extractedOutputs))
		for _, cand := range extractedOutputs {
			if seenOut[cand.name] {
				continue
			}
			seenOut[cand.name] = true
			finalCand := topExtractedByName[cand.name]
			appendDeclared(finalCand.name, finalCand.value, finalCand.declaredType, finalCand.defined)
		}
	}
	if omittedAny == nil {
		omittedAny = []any{}
	}

	startMs := c.StartedAtMs
	endMs := c.EndedAtMs
	if startMs <= 0 {
		startMs = 1
	}
	if endMs < startMs {
		endMs = startMs
	}
	var ifErr any
	if ifState != "passed" && ifState != "skipped" {
		ifErr = buildSafeErrorObject(c.ErrorKind, c.Error, map[string]any{
			"instanceId": instanceID,
		})
	}
	return map[string]any{
		"instanceId":              instanceID,
		"interfaceId":             interfaceID,
		"reqid":                   sanitizeSafeID("if-"+instanceID, "if-1"),
		"state":                   ifState,
		"startedAtMs":             startMs,
		"endedAtMs":               endMs,
		"requests":                requests,
		"observedSubmissionCount": len(requests),
		"assertions":              assertions,
		"extractions":             extractions,
		"error":                   ifErr,
		"diagnostics":             []any{},
		"steps":                   steps,
		"declaredOutputs":         declared,
		"committed":               ifState == "passed",
		"cleanup": map[string]any{
			"required":           false,
			"state":              "not_registered",
			"complete":           true,
			"mainCallbackJoined": true,
			"durationMs":         0,
			"error":              nil,
		},
		"classification": map[string]any{"state": "classified", "policyRevision": nil, "omittedFields": omittedAny},
	}, omittedFields
}

func nullableObservedType(defined bool, declType string) any {
	if !defined {
		return nil
	}
	return declType
}

func nonNegInt64(v int64) int64 {
	if v < 0 {
		return 0
	}
	return v
}

func truncateParamStr(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

func buildSafeRedirectHopRequest(reqID, logicalCallID string, callIdx, redirectIdx int, prevReqID any, stepInstID string, hop RedirectHop, submittedMs int64) map[string]any {
	if submittedMs <= 0 {
		submittedMs = 1
	}
	respHeaders := []any{}
	if hop.ToURL != "" {
		respHeaders = append(respHeaders, map[string]any{"name": "Location", "values": []string{hop.ToURL}})
	}
	return map[string]any{
		"reqid":             reqID,
		"logicalCallId":     logicalCallID,
		"callIndex":         callIdx,
		"redirectIndex":     redirectIdx,
		"redirectFromReqid": prevReqID,
		"method":            nonEmptyOr(hop.Method, http.MethodGet),
		"url":               hop.FromURL,
		"headers":           []any{},
		"body":              buildSafeBodyDetails("", "", 0, "", "", false, false),
		"protocol":          "http1",
		"protocolEvidence": map[string]any{
			"requested":    "auto",
			"resolved":     "http1",
			"negotiated":   "http1",
			"alpn":         nil,
			"connectionId": nil,
			"streamId":     nil,
			"goaway":       nil,
			"rstStream":    nil,
		},
		"submittedAtMs": submittedMs,
		"writeState":    "complete",
		"response": map[string]any{
			"status":     hop.StatusCode,
			"headers":    respHeaders,
			"serviceIds": []any{},
			"durationMs": 0,
			"body":       buildSafeBodyDetails("", "", 0, "", "", false, false),
		},
		"error": nil,
		"stageDurationsMs": map[string]any{
			"dns": 0, "connect": 0, "tls": 0, "write": 0, "ttfb": 0, "read": 0, "total": 0,
		},
		"stepInstanceId": stepInstID,
	}
}

func buildSafeRequest(reqID, logicalCallID string, callIdx, redirectIdx int, prevReqID any, stepInstID string, st StepReport) map[string]any {
	req := st.Request
	proto := "http1"
	if st.Response != nil && strings.HasPrefix(strings.ToLower(st.Response.Proto), "http/2") {
		proto = "http2"
	} else if strings.HasPrefix(strings.ToLower(req.Protocol), "http/2") {
		proto = "http2"
	}
	reqHeaders := make([]any, 0, len(req.Headers))
	keys := make([]string, 0, len(req.Headers))
	for k := range req.Headers {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		reqHeaders = append(reqHeaders, map[string]any{"name": k, "values": []string{req.Headers[k]}})
	}
	reqCT := headerValueCI(req.Headers, "Content-Type")
	reqBody := buildSafeBodyDetails(req.Body, reqCT, req.BodyBytes, req.BodySHA256, "", false, req.BodyTruncated)

	writeState := "complete"
	if st.Response == nil || req.WriteUncertain {
		writeState = "unknown"
	}

	var respObj any
	var durMs int64
	if st.Response != nil {
		durMs = nonNegInt64(st.Response.DurationMs)
		respHeaders := []any{}
		rkeys := make([]string, 0, len(st.Response.Headers))
		for k := range st.Response.Headers {
			rkeys = append(rkeys, k)
		}
		sort.Strings(rkeys)
		for _, k := range rkeys {
			respHeaders = append(respHeaders, map[string]any{"name": k, "values": append([]string(nil), st.Response.Headers[k]...)})
		}
		respObj = map[string]any{
			"status":     st.Response.StatusCode,
			"headers":    respHeaders,
			"serviceIds": extractServiceIDs(st.Response.Headers),
			"durationMs": durMs,
			"body": buildSafeBodyDetails(
				st.Response.Body,
				st.Response.Headers.Get("Content-Type"),
				st.Response.Size,
				st.Response.SHA256,
				st.Response.Encoding,
				st.Response.Truncated,
				st.Response.DisplayTruncated,
			),
		}
	}
	submittedMs := st.StartedAtMs
	if submittedMs <= 0 {
		submittedMs = 1
	}
	stageDurations := map[string]any{
		"dns": 0, "connect": 0, "tls": 0, "write": 0, "ttfb": durMs, "read": 0, "total": durMs,
	}
	if st.Response != nil && st.Response.StageDurations != nil {
		sd := st.Response.StageDurations
		stageDurations = map[string]any{
			"dns":     nonNegInt64(sd.DNS),
			"connect": nonNegInt64(sd.Connect),
			"tls":     nonNegInt64(sd.TLS),
			"write":   nonNegInt64(sd.Write),
			"ttfb":    nonNegInt64(sd.TTFB),
			"read":    nonNegInt64(sd.Read),
			"total":   nonNegInt64(sd.Total),
		}
	}
	var reqErrObj any
	if st.Response == nil && st.Error != "" {
		kind := st.ErrorKind
		if kind == "" {
			kind = ErrTransport
		}
		reqErrObj = buildSafeErrorObject(kind, st.Error, nil)
	}
	return map[string]any{
		"reqid":             reqID,
		"logicalCallId":     logicalCallID,
		"callIndex":         callIdx,
		"redirectIndex":     redirectIdx,
		"redirectFromReqid": prevReqID,
		"method":            nonEmptyOr(req.Method, http.MethodGet),
		"url":               req.URL,
		"headers":           reqHeaders,
		"body":              reqBody,
		"protocol":          proto,
		"protocolEvidence": map[string]any{
			"requested":    "auto",
			"resolved":     proto,
			"negotiated":   proto,
			"alpn":         nil,
			"connectionId": nil,
			"streamId":     nil,
			"goaway":       nil,
			"rstStream":    nil,
		},
		"submittedAtMs":    submittedMs,
		"writeState":       writeState,
		"response":         respObj,
		"error":            reqErrObj,
		"stageDurationsMs": stageDurations,
		"stepInstanceId":   stepInstID,
	}
}

func buildSafeBodyDetails(content, mime string, observedSize int, rawSHA256, encoding string, captureTrunc, displayTrunc bool) map[string]any {
	if len(content) == 0 && observedSize == 0 {
		return map[string]any{
			"state":                "empty",
			"content":              "",
			"preview":              "",
			"mime":                 nullableNonEmpty(mime),
			"encoding":             nil,
			"observedEncodedBytes": 0,
			"observedDecodedBytes": 0,
			"storedBytes":          0,
			"captureTruncated":     false,
			"displayTruncated":     false,
			"safeContentSha256":    nil,
			"omittedReason":        nil,
		}
	}
	state := "complete"
	if captureTrunc || displayTrunc {
		state = "partial"
	}
	preview := content
	if len(preview) > safeBodyPreviewMaxBytes {
		cut := safeBodyPreviewMaxBytes
		for cut > 0 && !utf8.RuneStart(preview[cut]) {
			cut--
		}
		preview = preview[:cut]
		displayTrunc = true
	}
	sum := sha256.Sum256([]byte(content))
	shaHex := hex.EncodeToString(sum[:])
	obsBytes := observedSize
	if obsBytes < len(content) {
		obsBytes = len(content)
	}
	return map[string]any{
		"state":                state,
		"content":              content,
		"preview":              preview,
		"mime":                 nullableNonEmpty(mime),
		"encoding":             nullableNonEmpty(encoding),
		"observedEncodedBytes": obsBytes,
		"observedDecodedBytes": obsBytes,
		"storedBytes":          len(content),
		"captureTruncated":     captureTrunc,
		"displayTruncated":     displayTrunc,
		"safeContentSha256":    shaHex,
		"omittedReason":        nil,
	}
}

var serviceIDHeaderNames = map[string]bool{
	"x-request-id":     true,
	"x-trace-id":       true,
	"trace-id":         true,
	"request-id":       true,
	"x-correlation-id": true,
}

// extractServiceIDs collects well-known tracing/request ID response headers
// in sorted order matching safe-report.v1 schema ({name, values}).
func extractServiceIDs(headers http.Header) []any {
	if len(headers) == 0 {
		return []any{}
	}
	var keys []string
	for k := range headers {
		if serviceIDHeaderNames[strings.ToLower(strings.TrimSpace(k))] {
			keys = append(keys, k)
		}
	}
	if len(keys) == 0 {
		return []any{}
	}
	sort.Strings(keys)
	out := make([]any, 0, len(keys))
	for _, k := range keys {
		vals := headers[k]
		cp := make([]string, len(vals))
		copy(cp, vals)
		out = append(out, map[string]any{
			"name":   k,
			"values": cp,
		})
	}
	return out
}

func safeDeclaredType(t string) string {
	switch t {
	case "string", "number", "boolean", "json", "secret_ref":
		return t
	case "object", "array", "null":
		return "json"
	default:
		return "string"
	}
}

func buildSafeErrorObject(kind ErrKind, fallbackMsg string, params map[string]any) map[string]any {
	var code, phase, stage, owner, category, msgKey string
	switch kind {
	case ErrExtract:
		code = "extraction_failed"
		phase = "running"
		stage = "extracting"
		owner = "script"
		category = "extraction"
		msgKey = "fox.error.extractionFailed"
	case ErrTransport:
		code = "transport_error"
		phase = "running"
		stage = "sending"
		owner = "target"
		category = "transport"
		msgKey = "fox.error.transportError"
	case ErrTimeout:
		code = "request_timed_out"
		phase = "running"
		stage = "sending"
		owner = "target"
		category = "timeout"
		msgKey = "fox.error.requestTimedOut"
	case ErrCancelled:
		code = "execution_cancelled"
		phase = "running"
		stage = "cancelling"
		owner = "caller"
		category = "cancellation"
		msgKey = "fox.error.executionCancelled"
	case ErrConfig, ErrGate:
		code = "configuration_error"
		phase = "preparing"
		stage = "validating"
		owner = "caller"
		category = "configuration"
		msgKey = "fox.error.configurationError"
	case ErrInternal:
		code = "internal_error"
		phase = "running"
		stage = "executing"
		owner = "runner"
		category = "internal"
		msgKey = "fox.error.internalError"
	default:
		code = "assertion_failed"
		phase = "running"
		stage = "asserting"
		owner = "script"
		category = "assertion"
		msgKey = "fox.error.assertionFailed"
	}
	fb := strings.TrimSpace(fallbackMsg)
	if fb == "" {
		fb = code
	}
	if len(fb) > 512 {
		fb = truncateParamStr(fb, 512)
	}
	cleanParams := make(map[string]any, len(params))
	for k, v := range params {
		if v != nil && v != "" {
			cleanParams[k] = v
		}
	}
	return map[string]any{
		"code":          code,
		"phase":         phase,
		"stage":         stage,
		"owner":         owner,
		"category":      category,
		"messageKey":    msgKey,
		"fallback":      fb,
		"messageParams": cleanParams,
	}
}

func sanitizeSafeID(raw, fallback string) string {
	s := safeIDRe.ReplaceAllString(strings.TrimSpace(raw), "_")
	s = strings.Trim(s, "_.-")
	if s == "" {
		return fallback
	}
	if len(s) > 120 {
		s = s[:120]
	}
	return s
}

func nullableNonEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func nonEmptyOr(s, fallback string) string {
	if s == "" {
		return fallback
	}
	return s
}

func buildLocalFrozenInputs(
	workspaceID, identityID, collectionID, envID, rowID, baseURL string,
	deadlineMs int64,
	policy FailurePolicy,
	artifactSHA, catalogSHA string,
	instances []any,
) map[string]any {
	zeroHash := strings.Repeat("0", 64)
	artHash := zeroHash
	if strictSHA256Re.MatchString(artifactSHA) {
		artHash = artifactSHA
	}
	catHash := zeroHash
	if strictSHA256Re.MatchString(catalogSHA) {
		catHash = catalogSHA
	}
	if len(instances) == 0 {
		instances = []any{map[string]any{
			"instanceId": "case-1", "interfaceId": "fox-empty", "caseRevision": "1",
			"dependencies": []any{}, "bindings": []any{}, "requiredOutputs": []any{},
		}}
	}
	if deadlineMs <= 0 {
		deadlineMs = 1
	}
	planFailurePolicy := "continue_independent"
	if policy == FailurePolicyStopOnFail {
		planFailurePolicy = "stop_collection"
	}
	goVer := nonEmptyOr(runtime.Version(), "go1.26")
	goOS := sanitizeSafeID(runtime.GOOS, "linux")
	goArch := sanitizeSafeID(runtime.GOARCH, "amd64")

	return map[string]any{
		"schema":     "fox.request-hash-projection/v1",
		"sourceMode": "local_development",
		"scope":      map[string]any{"tenantId": nil},
		"source": map[string]any{
			"entrypoint":          "main.go",
			"runtime":             "go",
			"sourceTreeSha256":    zeroHash,
			"sourceInputsSha256":  zeroHash,
			"buildManifestSha256": zeroHash,
			"artifactSha256":      artHash,
			"catalogSha256":       catHash,
			"sdk":                 map[string]any{"module": "github.com/eastsheen-dev/fox-runner", "version": "v0.0.0-fox.1", "archiveSha256": zeroHash},
			"toolchain":           map[string]any{"version": goVer, "binarySha256": zeroHash, "treeSha256": zeroHash, "goos": goOS, "goarch": goArch, "cgoEnabled": false, "tags": []any{}, "flags": []any{}},
		},
		"profile":        map[string]any{"id": "fox-local", "revision": "1", "identitySha256": zeroHash, "rawProfileSha256": zeroHash, "runtimeBudgetSha256": zeroHash},
		"businessConfig": map[string]any{"revision": "local", "businessLineId": "fox", "clientEndpointId": "local"},
		"policy":         map[string]any{"id": "fox-local", "revision": "1", "snapshotSha256": zeroHash},
		"plan": map[string]any{
			"suiteId":       nil,
			"suiteRevision": nil,
			"failurePolicy": planFailurePolicy,
			"concurrency":   1,
			"protocol":      "auto",
			"environments":  []any{map[string]any{"id": envID, "revision": "1", "baseUrl": baseURL, "protocol": "auto", "bindings": []any{}}},
			"rows":          []any{map[string]any{"id": rowID, "revision": "1", "bindings": []any{}}},
			"collections": []any{map[string]any{
				"collectionId":  collectionID,
				"environmentId": envID,
				"rowId":         rowID,
				"instances":     instances,
			}},
			"bindings": []any{},
		},
		"budget": map[string]any{
			"clusterEnabled":   false,
			"automaticRetries": 0,
			"deadlines": map[string]any{
				"dns": "5s", "connect": "5s", "tls": "5s", "header": "10s", "body": "30s",
				"request": "30s", "interface": "60s", "collection": "300s", "cleanup": "5s", "processStop": "1s", "ipc": "1s",
			},
			"resources": map[string]any{
				"maxRequests": 100, "maxSteps": 100, "maxIPCFrames": 1000, "maxCookieMutations": 100,
				"maxIPCFrameBytes": 65536, "maxIPCDepth": 32, "maxSelectorBytes": 65536, "maxSelectorDepth": 32,
				"maxSelectorNodes": 10000, "maxCookieCountPerOrigin": 50, "maxCookieCountPerCollection": 100,
				"maxCookieBytesPerOrigin": 4096, "maxCookieBytesPerCollection": 16384, "maxPendingCookieBytes": 16384,
				"maxPendingOutputBytes": 1048576, "maxOutputHandles": 100, "maxDiagnosticBytes": 65536,
				"maxRequestHeaderBytes": 65536, "maxResponseHeaderBytes": 65536, "maxEncodedBodyBytes": 4194304,
				"maxDecodedBodyBytes": 4194304, "maxPreviewBytes": 65536, "maxExpansionRatio": 10,
			},
		},
		"deadlineMs":     deadlineMs,
		"secretBindings": []any{},
		"localIdentity":  map[string]any{"workspaceId": workspaceID, "identityId": identityID},
	}
}
