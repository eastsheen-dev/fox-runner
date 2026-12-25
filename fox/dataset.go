package fox

import (
	"bytes"
	"encoding/csv"
	"errors"
	"fmt"
	"math"
	"os"
	"strconv"
	"strings"
	"unicode/utf8"
)

const maxRangeDataSetRows = 100000

// parameterSource resolves data-driven rows dynamically against an active variable scope.
type parameterSource interface {
	resolveRows(scope *varScope, sourcePath, baseDir, allowedRoot string) ([]ParameterRow, string, error)
}

// CSVDataSetBuilder configures a JMeter-style CSV data source (`CSV Data Set Config`).
//
// By default, CSV cell values are bound as literal strings (`ParameterRow.Literal = true`)
// so free-text values containing `$` (e.g. "$USD50" or "$token") are never misinterpreted
// as variable expressions unless EvalExpressions(true) is opted into.
type CSVDataSetBuilder struct {
	path            string
	sourcePath      string
	variableNames   []string
	ignoreFirstLine bool
	skipEmpty       []string
	rowID           string
	filterIDs       string
	limit           any
	evalExpressions bool
}

// CSVDataSet creates a JMeter-style CSV data-driven parameter source reading from path.
func CSVDataSet(path string) *CSVDataSetBuilder {
	return &CSVDataSetBuilder{path: path}
}

// VariableNames binds CSV columns by 0-based position to the given variable names
// (matching JMeter's `Variable Names`). Pass "" or "_" to skip unused columns.
// When omitted, the first row of the CSV is treated as the variable header line.
func (b *CSVDataSetBuilder) VariableNames(names ...string) *CSVDataSetBuilder {
	b.variableNames = append([]string(nil), names...)
	return b
}

// IgnoreFirstLine controls whether line 1 of the CSV is skipped when VariableNames
// is set (matching JMeter's `Ignore first line`). When VariableNames is empty, line 1
// is always consumed as column headers.
func (b *CSVDataSetBuilder) IgnoreFirstLine(ignore bool) *CSVDataSetBuilder {
	b.ignoreFirstLine = ignore
	return b
}

// SkipEmpty skips any CSV row where any of the specified variable names is empty
// after trimming whitespace (useful for ignoring blank Excel padding rows and footer notes).
func (b *CSVDataSetBuilder) SkipEmpty(varNames ...string) *CSVDataSetBuilder {
	for _, n := range varNames {
		if t := strings.TrimSpace(n); t != "" {
			b.skipEmpty = append(b.skipEmpty, t)
		}
	}
	return b
}

// RowID selects the variable name used as each row's display name in reports
// (e.g. "caseId" -> "TC-004"). Rows with an empty RowID receive a "ROW_0001" fallback.
func (b *CSVDataSetBuilder) RowID(varName string) *CSVDataSetBuilder {
	b.rowID = strings.TrimSpace(varName)
	return b
}

// FilterIDs filters rows whose RowID (or caseId/id) matches a comma-separated list
// of IDs (supports runtime expressions like "$ids"). Empty or "*" selects all rows.
func (b *CSVDataSetBuilder) FilterIDs(idsOrExpr string) *CSVDataSetBuilder {
	b.filterIDs = strings.TrimSpace(idsOrExpr)
	return b
}

// Limit caps the maximum number of selected rows (supports int or "$limit" runtime expression;
// 0 means unlimited).
func (b *CSVDataSetBuilder) Limit(limitOrExpr any) *CSVDataSetBuilder {
	b.limit = limitOrExpr
	return b
}

// EvalExpressions controls whether `$var` / `${func()}` templates inside CSV cell values
// are evaluated (default false: CSV cells are bound as literal strings).
func (b *CSVDataSetBuilder) EvalExpressions(enable bool) *CSVDataSetBuilder {
	b.evalExpressions = enable
	return b
}

func (b *CSVDataSetBuilder) resolveRows(scope *varScope, sourcePath, baseDir, allowedRoot string) ([]ParameterRow, string, error) {
	if b == nil {
		return nil, "", newFoxErrf(ErrConfig, "", "CSVDataSet must not be nil")
	}
	rawPath := strings.TrimSpace(b.path)
	if rawPath == "" {
		return nil, "", newFoxErrf(ErrConfig, "", "CSVDataSet path must not be empty")
	}
	if scope != nil {
		expanded, err := scope.expandPathExpr(rawPath)
		if err != nil {
			return nil, "", wrapFoxErr(ErrConfig, "", err)
		}
		rawPath = strings.TrimSpace(expanded)
	} else if strings.Contains(rawPath, "{env}") || strings.Contains(rawPath, "$") {
		placeholder := make(map[string]any, len(b.variableNames))
		for _, n := range b.variableNames {
			if t := strings.TrimSpace(n); t != "" && t != "_" {
				placeholder[t] = ""
			}
		}
		return []ParameterRow{{Name: "dynamic", Vars: placeholder, Literal: !b.evalExpressions}}, "", nil
	}
	effSource := sourcePath
	if effSource == "" {
		effSource = b.sourcePath
	}
	resolved := resolveParameterFilePath(rawPath, effSource, baseDir, allowedRoot)
	if allowedRoot != "" {
		if err := enforceWorkspaceBoundary(allowedRoot, resolved); err != nil {
			return nil, "", err
		}
	}

	rawBytes, err := readFileInWorkspace(allowedRoot, resolved)
	if err != nil {
		if scope == nil && errors.Is(err, os.ErrNotExist) && len(b.variableNames) > 0 {
			placeholder := make(map[string]any, len(b.variableNames))
			for _, n := range b.variableNames {
				if t := strings.TrimSpace(n); t != "" && t != "_" {
					placeholder[t] = ""
				}
			}
			return []ParameterRow{{Name: "dynamic", Vars: placeholder, Literal: !b.evalExpressions}}, "", nil
		}
		return nil, "", newFoxErrf(ErrConfig, "", "open CSVDataSet %q: %w", resolved, err)
	}
	if bytes.HasPrefix(rawBytes, []byte{0xFF, 0xFE}) || bytes.HasPrefix(rawBytes, []byte{0xFE, 0xFF}) {
		return nil, "", newFoxErrf(ErrConfig, "", "CSVDataSet %q is UTF-16 encoded; please save as UTF-8 CSV", resolved)
	}
	if !utf8.Valid(rawBytes) {
		return nil, "", newFoxErrf(ErrConfig, "", "CSVDataSet %q contains non-UTF-8 bytes (e.g. GBK); please save as UTF-8 CSV", resolved)
	}
	cleanBytes := bytes.TrimPrefix(rawBytes, []byte("\xEF\xBB\xBF"))
	reader := csv.NewReader(bytes.NewReader(cleanBytes))
	reader.FieldsPerRecord = -1
	records, err := reader.ReadAll()
	if err != nil {
		return nil, "", newFoxErrf(ErrConfig, "", "parse CSVDataSet %q: %w", resolved, err)
	}
	if len(records) == 0 {
		return nil, "", newFoxErrf(ErrConfig, "", "CSVDataSet %q is empty", resolved)
	}

	var varNames []string
	startIdx := 0
	if len(b.variableNames) > 0 {
		varNames = make([]string, len(b.variableNames))
		for i, n := range b.variableNames {
			t := strings.TrimSpace(n)
			if t == "_" {
				t = ""
			}
			varNames[i] = t
		}
		if b.ignoreFirstLine {
			startIdx = 1
		}
	} else {
		varNames = make([]string, len(records[0]))
		for i, h := range records[0] {
			varNames[i] = strings.TrimSpace(strings.TrimPrefix(h, "\uFEFF"))
		}
		startIdx = 1
	}
	hasBoundCol := false
	for _, n := range varNames {
		if n != "" {
			hasBoundCol = true
			break
		}
	}
	if !hasBoundCol {
		return nil, "", newFoxErrf(ErrConfig, "", "CSVDataSet %q defines no variable names", resolved)
	}
	if startIdx >= len(records) {
		return nil, "", newFoxErrf(ErrConfig, "", "CSVDataSet %q contains no data rows", resolved)
	}

	// Verify SkipEmpty columns exist in varNames so typos fail loudly instead of skipping 100% of rows.
	if len(b.skipEmpty) > 0 {
		known := make(map[string]bool, len(varNames))
		for _, n := range varNames {
			if n != "" {
				known[n] = true
			}
		}
		for _, req := range b.skipEmpty {
			if !known[req] {
				return nil, "", newFoxErrf(ErrConfig, "", "CSVDataSet %q SkipEmpty(%q) does not match any bound variable name %v", resolved, req, varNames)
			}
		}
	}
	if b.rowID != "" {
		foundID := false
		for _, n := range varNames {
			if n == b.rowID {
				foundID = true
				break
			}
		}
		if !foundID {
			return nil, "", newFoxErrf(ErrConfig, "", "CSVDataSet %q RowID(%q) does not match any bound variable name %v", resolved, b.rowID, varNames)
		}
	}

	rows := make([]ParameterRow, 0, len(records)-startIdx)
	for i, rec := range records[startIdx:] {
		dataRowNum := i + 1
		// Skip completely blank lines (`,,,,`) automatically.
		allBlank := true
		for _, cell := range rec {
			if strings.TrimSpace(cell) != "" {
				allBlank = false
				break
			}
		}
		if allBlank {
			continue
		}

		vars := make(map[string]any, len(varNames))
		for cIdx, vName := range varNames {
			if vName == "" {
				continue
			}
			val := ""
			if cIdx < len(rec) {
				val = rec[cIdx]
			}
			vars[vName] = val
		}

		skipRow := false
		for _, reqCol := range b.skipEmpty {
			s, _ := vars[reqCol].(string)
			if strings.TrimSpace(s) == "" {
				skipRow = true
				break
			}
		}
		if skipRow {
			continue
		}

		rowName := ""
		if b.rowID != "" {
			if rawID, ok := vars[b.rowID].(string); ok {
				rowName = strings.TrimSpace(rawID)
			}
			if rowName == "" {
				rowName = fmt.Sprintf("ROW_%04d", dataRowNum)
				vars[b.rowID] = rowName
			}
		} else {
			rowName = deriveParameterRowName(vars, fmt.Sprintf("row-%d", len(rows)+1))
		}
		rows = append(rows, ParameterRow{
			Name:    rowName,
			Vars:    vars,
			Literal: !b.evalExpressions,
		})
	}
	if len(rows) == 0 {
		return nil, "", newFoxErrf(ErrConfig, "", "CSVDataSet %q produced 0 non-empty rows", resolved)
	}
	if err := validateUniqueParameterRows(rows); err != nil {
		return nil, "", err
	}

	// Apply dynamic FilterIDs (when scope is nil during static LoadTestCaseFile, skip runtime $var evaluation).
	if b.filterIDs != "" {
		filterSpec := b.filterIDs
		unresolvedStatic := scope == nil && strings.Contains(filterSpec, "$")
		if scope != nil && strings.Contains(filterSpec, "$") {
			ev, evalErr := scope.evalValue(filterSpec)
			if evalErr != nil {
				return nil, "", wrapFoxErr(ErrConfig, "", evalErr)
			}
			filterSpec = strings.TrimSpace(formatScalar(ev))
		}
		if !unresolvedStatic && filterSpec != "" && filterSpec != "*" && !strings.EqualFold(filterSpec, "all") {
			want := make(map[string]bool)
			for _, part := range strings.Split(filterSpec, ",") {
				if t := strings.ToLower(strings.TrimSpace(part)); t != "" {
					want[t] = true
				}
			}
			if len(want) > 0 {
				filtered := make([]ParameterRow, 0, len(want))
				for _, r := range rows {
					key := strings.ToLower(strings.TrimSpace(r.Name))
					if want[key] {
						filtered = append(filtered, r)
						continue
					}
					if b.rowID != "" {
						if idStr, ok := r.Vars[b.rowID].(string); ok && want[strings.ToLower(strings.TrimSpace(idStr))] {
							filtered = append(filtered, r)
						}
					} else {
						for _, idKey := range []string{"caseId", "case_id", "id", "ID"} {
							if idStr, ok := r.Vars[idKey].(string); ok && want[strings.ToLower(strings.TrimSpace(idStr))] {
								filtered = append(filtered, r)
								break
							}
						}
					}
				}
				if len(filtered) == 0 {
					return nil, "", newFoxErrf(ErrConfig, "", "CSVDataSet %q: filter IDs %q matched 0 rows", b.path, filterSpec)
				}
				rows = filtered
			}
		}
	}

	// Apply dynamic Limit.
	if b.limit != nil {
		if s, isStr := b.limit.(string); isStr && strings.TrimSpace(s) == "" {
			return nil, "", newFoxErrf(ErrConfig, "", "CSVDataSet %q: limit must be a non-negative integer (use 0 for unlimited), got empty string", b.path)
		}
		limVal, ok, lErr := resolveDynamicInt64(scope, b.limit, "CSVDataSet.Limit")
		if lErr != nil {
			return nil, "", lErr
		}
		if !ok && scope != nil {
			return nil, "", newFoxErrf(ErrConfig, "", "CSVDataSet %q: dynamic limit resolved to empty value (use 0 for unlimited)", b.path)
		}
		if ok {
			if limVal < 0 {
				return nil, "", newFoxErrf(ErrConfig, "", "CSVDataSet %q: limit must be >= 0 (got %d)", b.path, limVal)
			}
			if limVal > 0 && int64(len(rows)) > limVal {
				rows = rows[:int(limVal)]
			}
		}
	}

	return rows, resolved, nil
}

// RangeDataSetBuilder generates a JMeter Counter-style integer sequence `[start, end]` (inclusive),
// ideal for seeding sequential test accounts/phones (e.g. `77806000001..77806000010`).
type RangeDataSetBuilder struct {
	varName   string
	start     any
	end       any
	step      int64
	asInt     bool
	extraVars map[string]any
}

// RangeDataSet creates an inclusive integer sequence `[start, end]` bound to varName.
// start and end accept int, int64, numeric string, or runtime "$var" expressions.
func RangeDataSet(varName string, start, end any) *RangeDataSetBuilder {
	return &RangeDataSetBuilder{
		varName: strings.TrimSpace(varName),
		start:   start,
		end:     end,
		step:    1,
	}
}

// Step sets the positive increment between consecutive integers (defaults to 1).
func (r *RangeDataSetBuilder) Step(step int64) *RangeDataSetBuilder {
	r.step = step
	return r
}

// AsInt emits int64 values instead of the default decimal string representation.
func (r *RangeDataSetBuilder) AsInt() *RangeDataSetBuilder {
	r.asInt = true
	return r
}

// WithVar attaches an additional static variable (e.g. `WithVar("vcode", "446455")`) to every generated row.
func (r *RangeDataSetBuilder) WithVar(name string, value any) *RangeDataSetBuilder {
	if r.extraVars == nil {
		r.extraVars = make(map[string]any)
	}
	r.extraVars[strings.TrimSpace(name)] = value
	return r
}

func (r *RangeDataSetBuilder) resolveRows(scope *varScope, _, _, _ string) ([]ParameterRow, string, error) {
	if r == nil || r.varName == "" {
		return nil, "", newFoxErrf(ErrConfig, "", "RangeDataSet variable name must not be empty")
	}
	if r.step <= 0 {
		return nil, "", newFoxErrf(ErrConfig, "", "RangeDataSet(%q) step must be > 0 (got %d)", r.varName, r.step)
	}
	if r.start == nil || r.end == nil {
		return nil, "", newFoxErrf(ErrConfig, "", "RangeDataSet(%q) requires non-nil start and end", r.varName)
	}
	if s, isStr := r.start.(string); isStr && strings.TrimSpace(s) == "" {
		return nil, "", newFoxErrf(ErrConfig, "", "RangeDataSet(%q) start must not be empty", r.varName)
	}
	if s, isStr := r.end.(string); isStr && strings.TrimSpace(s) == "" {
		return nil, "", newFoxErrf(ErrConfig, "", "RangeDataSet(%q) end must not be empty", r.varName)
	}
	startVal, ok1, err1 := resolveDynamicInt64(scope, r.start, "RangeDataSet.start")
	if err1 != nil {
		return nil, "", err1
	}
	endVal, ok2, err2 := resolveDynamicInt64(scope, r.end, "RangeDataSet.end")
	if err2 != nil {
		return nil, "", err2
	}
	if !ok1 || !ok2 {
		if scope == nil {
			// Unresolved "$var" during static YAML validation without scope: return a placeholder row so schema validation succeeds.
			var zeroVal any = "0"
			if r.asInt {
				zeroVal = int64(0)
			}
			placeholder := map[string]any{r.varName: zeroVal}
			for k, v := range r.extraVars {
				placeholder[k] = v
			}
			return []ParameterRow{{Name: r.varName + "=0", Vars: placeholder, Literal: true}}, "", nil
		}
		return nil, "", newFoxErrf(ErrConfig, "", "RangeDataSet(%q) start/end resolved to empty value", r.varName)
	}
	if endVal < startVal {
		return nil, "", newFoxErrf(ErrConfig, "", "RangeDataSet(%q): end (%d) must be >= start (%d)", r.varName, endVal, startVal)
	}
	diff := uint64(endVal) - uint64(startVal)
	steps := diff / uint64(r.step)
	if steps >= uint64(maxRangeDataSetRows) {
		return nil, "", newFoxErrf(ErrConfig, "", "RangeDataSet(%q) exceeds max %d rows", r.varName, maxRangeDataSetRows)
	}
	count := int(steps + 1)
	out := make([]ParameterRow, 0, count)
	for i := 0; i < count; i++ {
		cur := startVal + int64(uint64(i)*uint64(r.step))
		curStr := strconv.FormatInt(cur, 10)
		vars := make(map[string]any, 1+len(r.extraVars))
		for k, v := range r.extraVars {
			vars[k] = v
		}
		if r.asInt {
			vars[r.varName] = cur
		} else {
			vars[r.varName] = curStr
		}
		out = append(out, ParameterRow{
			Name:    fmt.Sprintf("%s=%s", r.varName, curStr),
			Vars:    vars,
			Literal: true,
		})
	}
	return out, "", nil
}

func resolveDynamicInt64(scope *varScope, raw any, label string) (int64, bool, error) {
	if raw == nil {
		return 0, false, nil
	}
	val := raw
	if s, isStr := raw.(string); isStr {
		trimmed := strings.TrimSpace(s)
		if trimmed == "" {
			return 0, false, nil
		}
		if strings.Contains(trimmed, "$") {
			if scope == nil {
				return 0, false, nil
			}
			ev, err := scope.evalValue(trimmed)
			if err != nil {
				return 0, false, wrapFoxErr(ErrConfig, "", fmt.Errorf("%s: %w", label, err))
			}
			val = ev
		} else {
			val = trimmed
		}
	}
	switch v := val.(type) {
	case int:
		return int64(v), true, nil
	case int64:
		return v, true, nil
	case int32:
		return int64(v), true, nil
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) || v < -9223372036854775808.0 || v >= 9223372036854775808.0 || v != math.Trunc(v) {
			return 0, false, newFoxErrf(ErrConfig, "", "%s must be a 64-bit integer, got %v", label, raw)
		}
		return int64(v), true, nil
	default:
		s := strings.TrimSpace(formatScalar(v))
		if s == "" {
			return 0, false, nil
		}
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			return 0, false, newFoxErrf(ErrConfig, "", "%s must be an integer, got %q", label, s)
		}
		return n, true, nil
	}
}

func parseDeclarativeCSVDataSet(raw map[string]any) (*CSVDataSetBuilder, error) {
	allowed := map[string]bool{
		"csv": true, "variable_names": true, "ignore_first_line": true,
		"skip_empty": true, "row_id": true, "filter_ids": true,
		"limit": true, "eval_expressions": true,
	}
	for k := range raw {
		if !allowed[k] {
			return nil, newFoxErrf(ErrConfig, "", "parameters.csv unknown key %q", k)
		}
	}
	pathVal, ok := raw["csv"].(string)
	if !ok || strings.TrimSpace(pathVal) == "" {
		return nil, newFoxErrf(ErrConfig, "", "parameters.csv must be a non-empty file path string")
	}
	b := CSVDataSet(pathVal)
	if vnRaw, has := raw["variable_names"]; has && vnRaw != nil {
		names, err := toStringSlice(vnRaw, "parameters.variable_names")
		if err != nil {
			return nil, err
		}
		b.VariableNames(names...)
	}
	if igRaw, has := raw["ignore_first_line"]; has && igRaw != nil {
		ig, ok := igRaw.(bool)
		if !ok {
			return nil, newFoxErrf(ErrConfig, "", "parameters.ignore_first_line must be boolean, got %T", igRaw)
		}
		b.IgnoreFirstLine(ig)
	}
	if seRaw, has := raw["skip_empty"]; has && seRaw != nil {
		cols, err := toStringSlice(seRaw, "parameters.skip_empty")
		if err != nil {
			return nil, err
		}
		b.SkipEmpty(cols...)
	}
	if rid, has := raw["row_id"]; has && rid != nil {
		s, ok := rid.(string)
		if !ok {
			return nil, newFoxErrf(ErrConfig, "", "parameters.row_id must be string, got %T", rid)
		}
		b.RowID(s)
	}
	if fid, has := raw["filter_ids"]; has && fid != nil {
		s, ok := fid.(string)
		if !ok {
			return nil, newFoxErrf(ErrConfig, "", "parameters.filter_ids must be string, got %T", fid)
		}
		b.FilterIDs(s)
	}
	if lim, has := raw["limit"]; has && lim != nil {
		b.Limit(lim)
	}
	if evRaw, has := raw["eval_expressions"]; has && evRaw != nil {
		ev, ok := evRaw.(bool)
		if !ok {
			return nil, newFoxErrf(ErrConfig, "", "parameters.eval_expressions must be boolean, got %T", evRaw)
		}
		b.EvalExpressions(ev)
	}
	return b, nil
}

func parseDeclarativeRangeDataSet(raw map[string]any) (*RangeDataSetBuilder, error) {
	if len(raw) != 1 {
		return nil, newFoxErrf(ErrConfig, "", "parameters object containing `range` must not contain other keys")
	}
	rMap, ok := raw["range"].(map[string]any)
	if !ok {
		return nil, newFoxErrf(ErrConfig, "", "parameters.range must be an object, got %T", raw["range"])
	}
	allowed := map[string]bool{"var": true, "start": true, "end": true, "step": true, "vars": true}
	for k := range rMap {
		if !allowed[k] {
			return nil, newFoxErrf(ErrConfig, "", "parameters.range unknown key %q", k)
		}
	}
	vName, _ := rMap["var"].(string)
	if strings.TrimSpace(vName) == "" {
		return nil, newFoxErrf(ErrConfig, "", "parameters.range.var is required")
	}
	if rMap["start"] == nil || rMap["end"] == nil {
		return nil, newFoxErrf(ErrConfig, "", "parameters.range requires both `start` and `end`")
	}
	rb := RangeDataSet(vName, rMap["start"], rMap["end"])
	if stRaw, has := rMap["step"]; has && stRaw != nil {
		st, ok, err := resolveDynamicInt64(nil, stRaw, "parameters.range.step")
		if err != nil {
			return nil, err
		}
		if !ok || st <= 0 {
			return nil, newFoxErrf(ErrConfig, "", "parameters.range.step must be a positive integer literal, got %v", stRaw)
		}
		rb.Step(st)
	}
	if extra, has := rMap["vars"]; has && extra != nil {
		em, ok := extra.(map[string]any)
		if !ok {
			return nil, newFoxErrf(ErrConfig, "", "parameters.range.vars must be an object, got %T", extra)
		}
		for k, v := range em {
			rb.WithVar(k, v)
		}
	}
	return rb, nil
}

func toStringSlice(raw any, label string) ([]string, error) {
	switch v := raw.(type) {
	case []string:
		return append([]string(nil), v...), nil
	case []any:
		out := make([]string, len(v))
		for i, elem := range v {
			s, ok := elem.(string)
			if !ok {
				return nil, newFoxErrf(ErrConfig, "", "%s[%d] must be a string, got %T", label, i, elem)
			}
			out[i] = s
		}
		return out, nil
	default:
		return nil, newFoxErrf(ErrConfig, "", "%s must be a string array, got %T", label, raw)
	}
}
