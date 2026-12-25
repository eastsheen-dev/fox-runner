package fox

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// ParameterRow represents one data-driven test row with a display Name and
// variables injected into that execution.
type ParameterRow struct {
	Name    string
	Vars    map[string]any
	Literal bool
}

// ParametersFromMap converts a keyed map of row variables into sorted ParameterRows.
func ParametersFromMap(rows map[string]map[string]any) []ParameterRow {
	keys := make([]string, 0, len(rows))
	for k := range rows {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]ParameterRow, 0, len(keys))
	for _, k := range keys {
		cp := make(map[string]any, len(rows[k]))
		for vk, vv := range rows[k] {
			cp[vk] = vv
		}
		out = append(out, ParameterRow{Name: k, Vars: cp})
	}
	return out
}

func deriveParameterRowName(row map[string]any, fallback string) string {
	for _, k := range []string{"name", "caseName", "case_name", "desc", "id", "ID", "caseId", "case_id"} {
		if v, ok := row[k].(string); ok {
			if s := strings.TrimSpace(v); s != "" {
				return s
			}
		}
	}
	return fallback
}

// ParametersFromSlice converts a slice of variable maps into ParameterRows.
// If a row contains a non-empty string "name", "caseName", "case_name", or "desc"
// field, it is used as the row display name.
func ParametersFromSlice(rows []map[string]any) []ParameterRow {
	out := make([]ParameterRow, 0, len(rows))
	for i, row := range rows {
		name := deriveParameterRowName(row, fmt.Sprintf("row-%d", i+1))
		cp := make(map[string]any, len(row))
		for k, v := range row {
			cp[k] = v
		}
		out = append(out, ParameterRow{Name: name, Vars: cp})
	}
	return out
}

// ParametersFromTable parses an HttpRunner v5-compatible parameter table mapping
// hyphen-separated column headers (e.g. "caseName-sexTag-expectCode") to 2D value rows.
// When multiple keys exist in table, their rows are combined via a deterministic
// Cartesian product (sorted by key, capped at 10,000 rows).
func ParametersFromTable(table map[string][][]any) ([]ParameterRow, error) {
	if len(table) == 0 {
		return nil, newFoxErrf(ErrConfig, "", "parameters table must contain at least one key")
	}
	keys := make([]string, 0, len(table))
	for k := range table {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	type parsedGroup struct {
		key    string
		cols   []string
		matrix [][]any
	}
	groups := make([]parsedGroup, 0, len(keys))
	seenCols := make(map[string]string)
	total := 1

	for _, key := range keys {
		trimmedKey := strings.TrimSpace(key)
		if trimmedKey == "" {
			return nil, newFoxErrf(ErrConfig, "", "parameters table column key must not be empty")
		}
		rawCols := strings.Split(trimmedKey, "-")
		cols := make([]string, 0, len(rawCols))
		for _, rc := range rawCols {
			col := strings.TrimSpace(rc)
			if col == "" {
				return nil, newFoxErrf(ErrConfig, "", "parameters key %q contains an empty column name", key)
			}
			if prevKey, dup := seenCols[col]; dup {
				return nil, newFoxErrf(ErrConfig, "", "duplicate parameter column %q across keys %q and %q", col, prevKey, key)
			}
			seenCols[col] = key
			cols = append(cols, col)
		}
		matrix := table[key]
		if len(matrix) == 0 {
			return nil, newFoxErrf(ErrConfig, "", "parameters[%q] must contain at least one row", key)
		}
		for rowIdx, r := range matrix {
			if len(r) != len(cols) {
				return nil, newFoxErrf(ErrConfig, "", "parameters[%q] row %d has %d values, want %d columns (%s)", key, rowIdx+1, len(r), len(cols), strings.Join(cols, ", "))
			}
		}
		if total > maxParametersProductRows/len(matrix) {
			return nil, newFoxErrf(ErrConfig, "", "parameters table Cartesian product exceeds max %d rows", maxParametersProductRows)
		}
		total *= len(matrix)
		groups = append(groups, parsedGroup{key: key, cols: cols, matrix: matrix})
	}

	if len(groups) == 1 {
		g := groups[0]
		out := make([]ParameterRow, 0, len(g.matrix))
		for i, r := range g.matrix {
			vars := make(map[string]any, len(g.cols))
			for ci, col := range g.cols {
				vars[col] = r[ci]
			}
			fallback := fmt.Sprintf("row-%d", i+1)
			if len(g.cols) == 1 {
				fallback = fmt.Sprintf("%s=%s", g.cols[0], formatScalar(r[0]))
			}
			out = append(out, ParameterRow{
				Name: deriveParameterRowName(vars, fallback),
				Vars: vars,
			})
		}
		if err := validateUniqueParameterRows(out); err != nil {
			return nil, err
		}
		return out, nil
	}

	out := make([]ParameterRow, 0, total)
	curVars := make(map[string]any, len(seenCols))
	curLabels := make([]string, len(groups))
	rowCounter := 0

	var build func(gIdx int)
	build = func(gIdx int) {
		if gIdx == len(groups) {
			rowCounter++
			cp := make(map[string]any, len(curVars))
			for k, v := range curVars {
				cp[k] = v
			}
			fallback := strings.Join(curLabels, "_")
			if fallback == "" {
				fallback = fmt.Sprintf("row-%d", rowCounter)
			}
			out = append(out, ParameterRow{
				Name: fallback,
				Vars: cp,
			})
			return
		}
		g := groups[gIdx]
		for rIdx, r := range g.matrix {
			gRow := make(map[string]any, len(g.cols))
			for ci, col := range g.cols {
				curVars[col] = r[ci]
				gRow[col] = r[ci]
			}
			var defLabel string
			if len(g.cols) == 1 {
				defLabel = fmt.Sprintf("%s=%s", g.cols[0], formatScalar(r[0]))
			} else {
				defLabel = fmt.Sprintf("%s#%d", g.key, rIdx+1)
			}
			curLabels[gIdx] = deriveParameterRowName(gRow, defLabel)
			build(gIdx + 1)
		}
	}
	build(0)
	if err := validateUniqueParameterRows(out); err != nil {
		return nil, err
	}
	return out, nil
}

// ParametersFromJSONFile loads data-driven rows from a JSON file.
// Supports both:
//   - JSON array of objects: [{"name":"row1","tel":"..."}, ...]
//   - JSON object keyed by row ID (matching validation_rows.json):
//     {"empty_tel": {"desc": "...", "params": {...}, "expect": {...}}, ...}
func ParametersFromJSONFile(path string) ([]ParameterRow, error) {
	return parametersFromJSONFileIn("", path)
}

func parametersFromJSONFileIn(allowedRoot, path string) ([]ParameterRow, error) {
	raw, err := readFileInWorkspace(allowedRoot, path)
	if err != nil {
		return nil, fmt.Errorf("read parameters json %q: %w", path, err)
	}
	trimmed := bytes.TrimSpace(bytes.TrimPrefix(raw, []byte("\xef\xbb\xbf")))
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("empty parameters json %q", path)
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	if trimmed[0] == '[' {
		var list []map[string]any
		if err := dec.Decode(&list); err != nil {
			return nil, fmt.Errorf("decode parameters array %q: %w", path, err)
		}
		return ParametersFromSlice(list), nil
	}
	if trimmed[0] == '{' {
		var keyed map[string]map[string]any
		if err := dec.Decode(&keyed); err != nil {
			return nil, fmt.Errorf("decode parameters object %q: %w", path, err)
		}
		return ParametersFromMap(keyed), nil
	}
	return nil, fmt.Errorf("parameters json %q must be an object or array", path)
}

// ParametersFromCSVFile loads data-driven rows from a CSV file whose first row
// contains column names (automatically stripping any leading UTF-8 BOM).
func ParametersFromCSVFile(path string) ([]ParameterRow, error) {
	return parametersFromCSVFileIn("", path)
}

func parametersFromCSVFileIn(allowedRoot, path string) ([]ParameterRow, error) {
	raw, err := readFileInWorkspace(allowedRoot, path)
	if err != nil {
		return nil, fmt.Errorf("open parameters csv %q: %w", path, err)
	}
	raw = bytes.TrimPrefix(raw, []byte("\xef\xbb\xbf"))
	records, err := csv.NewReader(bytes.NewReader(raw)).ReadAll()
	if err != nil {
		return nil, fmt.Errorf("read parameters csv %q: %w", path, err)
	}
	if len(records) < 2 {
		return nil, fmt.Errorf("parameters csv %q requires header row and at least one data row", path)
	}
	headers := records[0]
	for i := range headers {
		headers[i] = strings.TrimSpace(strings.TrimPrefix(headers[i], "\ufeff"))
	}
	out := make([]ParameterRow, 0, len(records)-1)
	for rowIdx, rec := range records[1:] {
		vars := make(map[string]any, len(headers))
		for colIdx, h := range headers {
			if h == "" || colIdx >= len(rec) {
				continue
			}
			vars[h] = rec[colIdx]
		}
		name := deriveParameterRowName(vars, fmt.Sprintf("row-%d", rowIdx+1))
		out = append(out, ParameterRow{Name: name, Vars: vars})
	}
	return out, nil
}

const maxParametersProductRows = 10000

// ParameterAxis defines one variable dimension for Cartesian-product parameterization.
type ParameterAxis struct {
	Name   string
	Values []any
}

// ParametersProduct generates the Cartesian product of the provided parameter axes
// in deterministic order (capped at 10,000 combinations).
func ParametersProduct(axes ...ParameterAxis) ([]ParameterRow, error) {
	if len(axes) == 0 {
		return nil, newFoxErrf(ErrConfig, "", "ParametersProduct requires at least one axis")
	}
	seenAxes := make(map[string]bool, len(axes))
	total := 1
	for _, ax := range axes {
		name := strings.TrimSpace(ax.Name)
		if name == "" {
			return nil, newFoxErrf(ErrConfig, "", "ParametersProduct axis name must not be empty")
		}
		if seenAxes[name] {
			return nil, newFoxErrf(ErrConfig, "", "ParametersProduct has duplicate axis %q", name)
		}
		seenAxes[name] = true
		if len(ax.Values) == 0 {
			return nil, newFoxErrf(ErrConfig, "", "ParametersProduct axis %q must have at least one value", name)
		}
		if total > maxParametersProductRows/len(ax.Values) {
			return nil, newFoxErrf(ErrConfig, "", "ParametersProduct exceeds max %d rows", maxParametersProductRows)
		}
		total *= len(ax.Values)
	}

	rows := make([]ParameterRow, 0, total)
	curVars := make(map[string]any, len(axes))
	curParts := make([]string, len(axes))

	var build func(idx int)
	build = func(idx int) {
		if idx == len(axes) {
			cp := make(map[string]any, len(curVars))
			for k, v := range curVars {
				cp[k] = v
			}
			rows = append(rows, ParameterRow{
				Name: strings.Join(curParts, "_"),
				Vars: cp,
			})
			return
		}
		ax := axes[idx]
		name := strings.TrimSpace(ax.Name)
		for _, v := range ax.Values {
			curVars[name] = v
			curParts[idx] = fmt.Sprintf("%s=%s", name, formatScalar(v))
			build(idx + 1)
		}
	}
	build(0)
	return rows, nil
}

// ParametersProductMap generates a deterministic Cartesian product from a map
// of variable names to value slices (axes sorted alphabetically by key).
func ParametersProductMap(axesMap map[string][]any) ([]ParameterRow, error) {
	if len(axesMap) == 0 {
		return nil, newFoxErrf(ErrConfig, "", "parameters.product requires at least one axis")
	}
	keys := make([]string, 0, len(axesMap))
	for k := range axesMap {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	axes := make([]ParameterAxis, 0, len(keys))
	for _, k := range keys {
		axes = append(axes, ParameterAxis{Name: k, Values: axesMap[k]})
	}
	return ParametersProduct(axes...)
}

func validateUniqueParameterRows(rows []ParameterRow) error {
	seen := make(map[string]int, len(rows))
	for idx, r := range rows {
		if r.Name == "" {
			continue
		}
		if firstIdx, dup := seen[r.Name]; dup {
			cols := make([]string, 0, len(r.Vars))
			for k := range r.Vars {
				cols = append(cols, k)
			}
			sort.Strings(cols)
			if len(cols) > 0 {
				return newFoxErrf(ErrConfig, "", "duplicate parameter row name at rows %d and %d (columns: %s)", firstIdx, idx+1, strings.Join(cols, ", "))
			}
			return newFoxErrf(ErrConfig, "", "duplicate parameter row name at rows %d and %d", firstIdx, idx+1)
		}
		seen[r.Name] = idx + 1
	}
	return nil
}

// resolveParametersSpec normalizes any supported parameter input (Go DSL or YAML/JSON):
//   - map[string][][]any ("col1-col2": {{v1, v2}, ...})
//   - map[string]any (HttpRunner v5 compact table, multi-axis arrays, or `{product: {...}}`)
//   - []map[string]any / []any of map[string]any
//   - []ParameterRow
//   - map[string][]any (Cartesian product axes)
//   - map[string]map[string]any (keyed row map)
//   - string (.csv or .json file path relative to sourcePath or baseDir)
func resolveParametersSpec(raw any, sourcePath, baseDir, allowedRoot string) ([]ParameterRow, string, error) {
	return resolveParametersSpecWithScope(raw, nil, sourcePath, baseDir, allowedRoot)
}

func resolveParametersSpecWithScope(raw any, scope *varScope, sourcePath, baseDir, allowedRoot string) ([]ParameterRow, string, error) {
	if raw == nil {
		return nil, "", newFoxErrf(ErrConfig, "", "parameters must not be nil")
	}
	if ps, ok := raw.(parameterSource); ok {
		return ps.resolveRows(scope, sourcePath, baseDir, allowedRoot)
	}
	switch v := raw.(type) {
	case []ParameterRow:
		if len(v) == 0 {
			return nil, "", newFoxErrf(ErrConfig, "", "parameters must contain at least one row")
		}
		out := make([]ParameterRow, 0, len(v))
		for i, r := range v {
			cp := make(map[string]any, len(r.Vars))
			for k, val := range r.Vars {
				cp[k] = val
			}
			name := strings.TrimSpace(r.Name)
			if name == "" {
				name = deriveParameterRowName(cp, fmt.Sprintf("row-%d", i+1))
			}
			out = append(out, ParameterRow{Name: name, Vars: cp, Literal: r.Literal})
		}
		if err := validateUniqueParameterRows(out); err != nil {
			return nil, "", err
		}
		return out, "", nil

	case []map[string]any:
		if len(v) == 0 {
			return nil, "", newFoxErrf(ErrConfig, "", "parameters must contain at least one row")
		}
		rows := ParametersFromSlice(v)
		if err := validateUniqueParameterRows(rows); err != nil {
			return nil, "", err
		}
		return rows, "", nil

	case []any:
		if len(v) == 0 {
			return nil, "", newFoxErrf(ErrConfig, "", "parameters array must contain at least one row")
		}
		maps := make([]map[string]any, 0, len(v))
		for i, item := range v {
			m, ok := item.(map[string]any)
			if !ok {
				return nil, "", newFoxErrf(ErrConfig, "", "parameters[%d] must be an object, got %T", i, item)
			}
			maps = append(maps, m)
		}
		rows := ParametersFromSlice(maps)
		if err := validateUniqueParameterRows(rows); err != nil {
			return nil, "", err
		}
		return rows, "", nil

	case map[string][][]any:
		rows, err := ParametersFromTable(v)
		return rows, "", err

	case map[string][]any:
		rows, err := ParametersProductMap(v)
		if err != nil {
			return nil, "", err
		}
		if err := validateUniqueParameterRows(rows); err != nil {
			return nil, "", err
		}
		return rows, "", nil

	case map[string]map[string]any:
		if len(v) == 0 {
			return nil, "", newFoxErrf(ErrConfig, "", "parameters map must contain at least one row")
		}
		rows := ParametersFromMap(v)
		if err := validateUniqueParameterRows(rows); err != nil {
			return nil, "", err
		}
		return rows, "", nil

	case map[string]any:
		if len(v) == 0 {
			return nil, "", newFoxErrf(ErrConfig, "", "parameters object must contain at least one entry")
		}
		if _, hasCSV := v["csv"]; hasCSV {
			b, err := parseDeclarativeCSVDataSet(v)
			if err != nil {
				return nil, "", err
			}
			return b.resolveRows(scope, sourcePath, baseDir, allowedRoot)
		}
		if _, hasRange := v["range"]; hasRange {
			rb, err := parseDeclarativeRangeDataSet(v)
			if err != nil {
				return nil, "", err
			}
			return rb.resolveRows(scope, sourcePath, baseDir, allowedRoot)
		}
		if prodRaw, hasProd := v["product"]; hasProd {
			if len(v) != 1 {
				return nil, "", newFoxErrf(ErrConfig, "", "parameters object containing `product` must not contain other keys")
			}
			prodMap, ok := prodRaw.(map[string]any)
			if !ok {
				return nil, "", newFoxErrf(ErrConfig, "", "parameters.product must be an object mapping axis names to value arrays, got %T", prodRaw)
			}
			axesMap := make(map[string][]any, len(prodMap))
			for axisName, rawVals := range prodMap {
				vals, ok := rawVals.([]any)
				if !ok {
					return nil, "", newFoxErrf(ErrConfig, "", "parameters.product[%q] must be an array, got %T", axisName, rawVals)
				}
				axesMap[axisName] = vals
			}
			rows, err := ParametersProductMap(axesMap)
			if err != nil {
				return nil, "", err
			}
			if err := validateUniqueParameterRows(rows); err != nil {
				return nil, "", err
			}
			return rows, "", nil
		}

		table := make(map[string][][]any, len(v))
		for k, rawVal := range v {
			switch tv := rawVal.(type) {
			case [][]any:
				table[k] = tv
			case []any:
				if len(tv) == 0 {
					return nil, "", newFoxErrf(ErrConfig, "", "parameters[%q] must contain at least one row", k)
				}
				if _, firstIsRow := tv[0].([]any); firstIsRow {
					matrix := make([][]any, 0, len(tv))
					for i, elem := range tv {
						rowSlice, ok := elem.([]any)
						if !ok {
							return nil, "", newFoxErrf(ErrConfig, "", "parameters[%q][%d] must be a row array, got %T", k, i, elem)
						}
						matrix = append(matrix, rowSlice)
					}
					table[k] = matrix
				} else {
					if strings.Contains(k, "-") {
						return nil, "", newFoxErrf(ErrConfig, "", "parameters[%q] specifies multiple columns and requires a 2D array of rows, got 1D element %T", k, tv[0])
					}
					matrix := make([][]any, len(tv))
					for i, elem := range tv {
						matrix[i] = []any{elem}
					}
					table[k] = matrix
				}
			default:
				return nil, "", newFoxErrf(ErrConfig, "", "parameters[%q] must be a 2D row table or value array, got %T", k, rawVal)
			}
		}
		rows, err := ParametersFromTable(table)
		return rows, "", err

	case string:
		p := strings.TrimSpace(v)
		if p == "" {
			return nil, "", newFoxErrf(ErrConfig, "", "parameters file path must not be empty")
		}
		resolved := resolveParameterFilePath(p, sourcePath, baseDir, allowedRoot)
		if allowedRoot != "" {
			if err := enforceWorkspaceBoundary(allowedRoot, resolved); err != nil {
				return nil, "", err
			}
		}
		var (
			rows []ParameterRow
			err  error
		)
		if strings.HasSuffix(strings.ToLower(resolved), ".csv") {
			rows, err = parametersFromCSVFileIn(allowedRoot, resolved)
		} else {
			rows, err = parametersFromJSONFileIn(allowedRoot, resolved)
		}
		if err != nil {
			return nil, "", wrapFoxErr(ErrConfig, "", err)
		}
		if len(rows) == 0 {
			return nil, "", newFoxErrf(ErrConfig, "", "parameters file %q produced 0 rows", p)
		}
		if err := validateUniqueParameterRows(rows); err != nil {
			return nil, "", err
		}
		return rows, resolved, nil

	default:
		return nil, "", newFoxErrf(ErrConfig, "", "unsupported parameters type %T", raw)
	}
}

func resolveParameterFilePath(relPath, sourcePath, baseDir, allowedRoot string) string {
	if filepath.IsAbs(relPath) {
		return filepath.Clean(relPath)
	}
	if sourcePath != "" {
		return resolveRelativeSupportFileBounded(relPath, sourcePath, allowedRoot)
	}
	startDir := baseDir
	if startDir == "" {
		if cwd, err := os.Getwd(); err == nil {
			startDir = cwd
		}
	}
	if startDir != "" {
		direct := filepath.Join(startDir, relPath)
		if fileExistsBounded(direct, allowedRoot) {
			return direct
		}
		for _, root := range findAncestorRootsBounded(startDir, allowedRoot, "data", "config", "testdata") {
			candidate := filepath.Join(root, relPath)
			if fileExistsBounded(candidate, allowedRoot) {
				return candidate
			}
		}
		if modRoot := findModuleRootBounded(startDir, allowedRoot); modRoot != "" {
			candidate := filepath.Join(modRoot, relPath)
			if fileExistsBounded(candidate, allowedRoot) {
				return candidate
			}
		}
		if baseDir != "" {
			return direct
		}
	}
	return relPath
}
