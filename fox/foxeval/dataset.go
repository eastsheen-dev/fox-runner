package foxeval

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/eastsheen-dev/fox-runner/fox"
)

// DatasetRow represents a normalized evaluation case loaded from either a manual QA
// spreadsheet CSV (e.g. `ID,场景,前置条件,问题内容,预期结果,备注,实际结果`) or a JSONL file.
type DatasetRow struct {
	RowIndex     int               `json:"row_index,omitempty"`
	CaseID       string            `json:"case_id"`
	Scenario     string            `json:"scenario,omitempty"`
	Precondition string            `json:"precondition,omitempty"`
	InputContent string            `json:"input_content"`
	Expected     string            `json:"expected_output,omitempty"`
	Remark       string            `json:"remark,omitempty"`
	Actual       string            `json:"actual_output,omitempty"`
	Meta         map[string]string `json:"meta,omitempty"`
}

// FilterOptions slices or selects a subset of DatasetRows (e.g. `--smoke`, `--ids`, `--limit 5`).
type FilterOptions struct {
	IDs   []string
	Limit int
}

// LoadDataset loads evaluation cases from a `.csv` or `.jsonl`/`.ndjson` file.
func LoadDataset(path string) ([]DatasetRow, error) {
	ext := strings.ToLower(filepath.Ext(path))
	if ext == ".jsonl" || ext == ".ndjson" {
		return loadDatasetJSONL(path)
	}
	return loadDatasetCSV(path)
}

func loadDatasetJSONL(path string) ([]DatasetRow, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var rows []DatasetRow
	seenIDs := make(map[string]int)
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	idx := 0
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		idx++
		var raw map[string]any
		if err := json.Unmarshal([]byte(line), &raw); err != nil {
			return nil, fmt.Errorf("parse dataset jsonl line %d: %w", idx, err)
		}
		strVal := func(keys ...string) string {
			for _, k := range keys {
				if v, ok := raw[k]; ok && v != nil {
					if s := strings.TrimSpace(fmt.Sprint(v)); s != "" {
						return s
					}
				}
			}
			return ""
		}
		input := strVal("input_content", "question", "content", "input", "问题内容", "输入内容")
		if input == "" {
			continue
		}
		id := strVal("case_id", "id", "ID")
		if id == "" {
			id = fmt.Sprintf("CASE_%04d", idx)
		}
		normID := normalizeCaseKey(id)
		if prevLine, dup := seenIDs[normID]; dup {
			return nil, fmt.Errorf("duplicate case_id %q at jsonl line %d (first seen at line %d)", id, idx, prevLine)
		}
		seenIDs[normID] = idx
		meta := make(map[string]string)
		for k, v := range raw {
			lk := strings.ToLower(strings.TrimSpace(k))
			switch lk {
			case "case_id", "id", "scenario", "precondition", "input_content", "question", "content", "input", "expected_output", "expected", "remark", "actual_output", "actual":
			default:
				if v != nil {
					if s := strings.TrimSpace(fmt.Sprint(v)); s != "" {
						meta[lk] = s
					}
				}
			}
		}
		if len(meta) == 0 {
			meta = nil
		}
		rows = append(rows, DatasetRow{
			RowIndex:     idx,
			CaseID:       id,
			Scenario:     strVal("scenario", "场景"),
			Precondition: strVal("precondition", "前置条件"),
			InputContent: input,
			Expected:     strVal("expected_output", "expected", "预期结果", "期望结果"),
			Remark:       strVal("remark", "备注"),
			Actual:       strVal("actual_output", "actual", "实际结果"),
			Meta:         meta,
		})
	}
	return rows, sc.Err()
}

var (
	idAliases     = []string{"case_id", "id", "编号", "用例编号", "用例id"}
	scenAliases   = []string{"scenario", "场景", "测试场景", "模块", "分类"}
	preAliases    = []string{"precondition", "前置条件", "前提条件"}
	inputAliases  = []string{"input_content", "question", "content", "input", "问题内容", "输入内容", "用户输入", "提问内容"}
	expectAliases = []string{"expected_output", "expected", "预期结果", "期望结果", "期望的结果"}
	remarkAliases = []string{"remark", "note", "备注"}
	actualAliases = []string{"actual_output", "actual", "实际结果"}
)

func normalizeCaseKey(id string) string {
	return strings.ToLower(strings.TrimSpace(id))
}

func decodeUTF8CSVText(path string, raw []byte) (string, error) {
	if bytes.HasPrefix(raw, []byte{0xFF, 0xFE}) || bytes.HasPrefix(raw, []byte{0xFE, 0xFF}) {
		return "", fmt.Errorf("csv %q is UTF-16 encoded; please save as UTF-8 CSV", path)
	}
	if !utf8.Valid(raw) {
		return "", fmt.Errorf("csv %q contains non-UTF-8 bytes (e.g. GBK/ANSI); please save as UTF-8 CSV", path)
	}
	return strings.TrimPrefix(string(raw), "\xEF\xBB\xBF"), nil
}

func loadDatasetCSV(path string) ([]DatasetRow, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	content, err := decodeUTF8CSVText(path, raw)
	if err != nil {
		return nil, err
	}
	r := csv.NewReader(strings.NewReader(content))
	r.FieldsPerRecord = -1

	records, err := r.ReadAll()
	if err != nil {
		return nil, fmt.Errorf("read dataset csv %q: %w", path, err)
	}
	if len(records) < 2 {
		return nil, fmt.Errorf("dataset csv %q has no data rows", path)
	}

	colIdx := make(map[string]int)
	knownCols := make(map[int]bool)
	for i, h := range records[0] {
		key := strings.ToLower(strings.TrimSpace(h))
		if key != "" {
			if _, exists := colIdx[key]; !exists {
				colIdx[key] = i
			}
		}
	}
	hasInputCol := false
	for _, a := range inputAliases {
		if _, ok := colIdx[a]; ok {
			hasInputCol = true
			break
		}
	}
	if !hasInputCol {
		return nil, fmt.Errorf("dataset csv %q is missing a recognized input/question column (expected one of %v)", path, inputAliases)
	}
	markKnown := func(aliases []string) {
		for _, a := range aliases {
			if idx, ok := colIdx[a]; ok {
				knownCols[idx] = true
			}
		}
	}
	for _, grp := range [][]string{idAliases, scenAliases, preAliases, inputAliases, expectAliases, remarkAliases, actualAliases} {
		markKnown(grp)
	}

	getCol := func(rec []string, aliases ...string) string {
		for _, a := range aliases {
			if idx, ok := colIdx[a]; ok && idx < len(rec) {
				return strings.TrimSpace(rec[idx])
			}
		}
		return ""
	}

	var rows []DatasetRow
	seenIDs := make(map[string]int)
	for i, rec := range records[1:] {
		rowNum := i + 1
		input := getCol(rec, inputAliases...)
		if input == "" {
			continue
		}
		id := getCol(rec, idAliases...)
		if id == "" {
			id = fmt.Sprintf("ROW_%04d", rowNum)
		}
		normID := normalizeCaseKey(id)
		if prevRow, dup := seenIDs[normID]; dup {
			return nil, fmt.Errorf("dataset csv %q has duplicate case_id %q at data row %d (first seen at row %d)", path, id, rowNum, prevRow)
		}
		seenIDs[normID] = rowNum
		var meta map[string]string
		for cIdx, h := range records[0] {
			key := strings.ToLower(strings.TrimSpace(h))
			if key == "" || knownCols[cIdx] || cIdx >= len(rec) {
				continue
			}
			if val := strings.TrimSpace(rec[cIdx]); val != "" {
				if meta == nil {
					meta = make(map[string]string)
				}
				meta[key] = val
			}
		}
		rows = append(rows, DatasetRow{
			RowIndex:     rowNum,
			CaseID:       id,
			Scenario:     getCol(rec, scenAliases...),
			Precondition: getCol(rec, preAliases...),
			InputContent: input,
			Expected:     getCol(rec, expectAliases...),
			Remark:       getCol(rec, remarkAliases...),
			Actual:       getCol(rec, actualAliases...),
			Meta:         meta,
		})
	}
	return rows, nil
}

// FilterRows selects rows matching opts.IDs (case-insensitively) and caps at opts.Limit.
func FilterRows(rows []DatasetRow, opts FilterOptions) []DatasetRow {
	out := rows
	if len(opts.IDs) > 0 {
		want := make(map[string]bool, len(opts.IDs))
		for _, raw := range opts.IDs {
			for _, part := range strings.Split(raw, ",") {
				if t := strings.ToLower(strings.TrimSpace(part)); t != "" {
					want[t] = true
				}
			}
		}
		if len(want) > 0 {
			filtered := make([]DatasetRow, 0, len(want))
			for _, r := range rows {
				if want[strings.ToLower(strings.TrimSpace(r.CaseID))] {
					filtered = append(filtered, r)
				}
			}
			out = filtered
		}
	}
	if opts.Limit > 0 && len(out) > opts.Limit {
		out = out[:opts.Limit]
	}
	return append([]DatasetRow(nil), out...)
}

// CSVRowUpdate holds updated cell values to populate back into `实际结果` and `备注`
// (plus optional extra diagnostic columns when exporting a non-in-place result CSV).
type CSVRowUpdate struct {
	CaseID      string
	RowIndex    int
	Actual      string
	Remark      string
	ExtraFields []string
}

// WriteUpdatedCSV reads srcCSVPath (or creates a clean 7-column QA table when srcCSVPath
// is empty or not a `.csv` file), updates the `实际结果` and `备注` columns for matching rows
// while leaving unexecuted rows untouched, trims trailing blank Excel padding columns, and
// atomically writes the result to dstCSVPath with UTF-8 BOM and formula-injection sanitization.
func WriteUpdatedCSV(srcCSVPath, dstCSVPath string, rows []DatasetRow, updates []CSVRowUpdate, extraHeaders []string) error {
	rowIdxByCaseID := make(map[string]int, len(rows))
	for _, r := range rows {
		if k := normalizeCaseKey(r.CaseID); k != "" && r.RowIndex > 0 {
			if _, exists := rowIdxByCaseID[k]; !exists {
				rowIdxByCaseID[k] = r.RowIndex
			}
		}
	}
	byID := make(map[string]CSVRowUpdate, len(updates))
	byRowIdx := make(map[int]CSVRowUpdate, len(updates))
	for _, u := range updates {
		k := normalizeCaseKey(u.CaseID)
		if k != "" {
			byID[k] = u
		}
		rIdx := u.RowIndex
		if rIdx <= 0 && k != "" {
			rIdx = rowIdxByCaseID[k]
		}
		if rIdx > 0 {
			byRowIdx[rIdx] = u
		}
	}

	if strings.TrimSpace(srcCSVPath) != "" && strings.EqualFold(filepath.Ext(srcCSVPath), ".csv") {
		raw, err := os.ReadFile(srcCSVPath)
		if err != nil {
			return DeliveryError("read source CSV", err)
		}
		content, decErr := decodeUTF8CSVText(srcCSVPath, raw)
		if decErr != nil {
			return DeliveryError("validate source CSV encoding", decErr)
		}
		r := csv.NewReader(strings.NewReader(content))
		r.FieldsPerRecord = -1
		records, rErr := r.ReadAll()
		if rErr != nil {
			return DeliveryError("parse source CSV", rErr)
		}
		if len(records) < 1 {
			return DeliveryError("parse source CSV", fmt.Errorf("source CSV %q is empty", srcCSVPath))
		}
		return writeMergedSourceCSV(dstCSVPath, records, byID, byRowIdx, extraHeaders)
	}

	header := append([]string{"ID", "场景", "前置条件", "问题内容", "预期结果", "备注", "实际结果"}, extraHeaders...)
	outRows := make([][]string, 0, len(rows))
	for _, row := range rows {
		rem := row.Remark
		act := row.Actual
		var extra []string
		matched := false
		var u CSVRowUpdate
		if row.RowIndex > 0 {
			u, matched = byRowIdx[row.RowIndex]
		}
		if !matched {
			u, matched = byID[normalizeCaseKey(row.CaseID)]
		}
		if matched {
			rem = u.Remark
			act = u.Actual
			extra = u.ExtraFields
		}
		rec := []string{row.CaseID, row.Scenario, row.Precondition, row.InputContent, row.Expected, rem, act}
		for i := range extraHeaders {
			if i < len(extra) {
				rec = append(rec, extra[i])
			} else {
				rec = append(rec, "")
			}
		}
		outRows = append(outRows, rec)
	}
	return WriteUTF8BOMCSV(dstCSVPath, header, outRows)
}

func writeMergedSourceCSV(dstCSVPath string, records [][]string, byID map[string]CSVRowUpdate, byRowIdx map[int]CSVRowUpdate, extraHeaders []string) error {
	rawHdr := records[0]
	effectiveCols := len(rawHdr)
	for effectiveCols > 0 && strings.TrimSpace(rawHdr[effectiveCols-1]) == "" {
		effectiveCols--
	}
	if effectiveCols == 0 {
		effectiveCols = len(rawHdr)
	}
	header := make([]string, effectiveCols)
	copy(header, rawHdr[:effectiveCols])

	findCol := func(aliases []string) int {
		for _, a := range aliases {
			for i, h := range header {
				if strings.EqualFold(strings.TrimSpace(h), a) {
					return i
				}
			}
		}
		return -1
	}
	idCol := findCol(idAliases)
	remCol := findCol(remarkAliases)
	actCol := findCol(actualAliases)
	if remCol < 0 {
		remCol = len(header)
		header = append(header, "备注")
	}
	if actCol < 0 {
		actCol = len(header)
		header = append(header, "实际结果")
	}
	baseWidth := len(header)
	fullHeader := append(append([]string(nil), header...), extraHeaders...)

	outRows := make([][]string, 0, len(records)-1)
	for i, rec := range records[1:] {
		rowNum := i + 1
		row := make([]string, baseWidth)
		for c := 0; c < baseWidth && c < len(rec); c++ {
			row[c] = rec[c]
		}
		var matched *CSVRowUpdate
		if u, ok := byRowIdx[rowNum]; ok {
			matched = &u
		} else if idCol >= 0 && idCol < len(row) {
			if k := normalizeCaseKey(row[idCol]); k != "" {
				if u, ok := byID[k]; ok {
					matched = &u
				}
			}
		}
		if matched != nil {
			row[remCol] = matched.Remark
			row[actCol] = matched.Actual
		}
		for eIdx := range extraHeaders {
			if matched != nil && eIdx < len(matched.ExtraFields) {
				row = append(row, matched.ExtraFields[eIdx])
			} else {
				row = append(row, "")
			}
		}
		outRows = append(outRows, row)
	}
	return WriteUTF8BOMCSV(dstCSVPath, fullHeader, outRows)
}

// ItemResult is returned by a domain-specific CollectOne handler for one DatasetRow.
type ItemResult struct {
	RouteSummary  string
	ActualSummary string
	PollAttempts  int
	Payload       any
}

// RawRecord is one checkpointed execution record persisted to `raw_results.jsonl`.
type RawRecord struct {
	Env             string          `json:"env,omitempty"`
	InputSHA256     string          `json:"input_sha256,omitempty"`
	SessionID       string          `json:"session_id,omitempty"`
	SessionLabel    string          `json:"session_label,omitempty"`
	DatasetRow      DatasetRow      `json:"dataset_row"`
	CollectStatus   string          `json:"collect_status"` // "ok" | "error"
	CollectError    string          `json:"collect_error,omitempty"`
	PollAttempts    int             `json:"poll_attempts,omitempty"`
	DurationMs      int64           `json:"duration_ms"`
	RouteSummary    string          `json:"route_summary,omitempty"`
	ActualSummary   string          `json:"actual_summary,omitempty"`
	Payload         json.RawMessage `json:"payload,omitempty"`
	CollectedAtUnix int64           `json:"collected_at_unix"`
}

// SessionInfo identifies the authenticated test account/session for checkpoint isolation.
type SessionInfo struct {
	ID            string   // opaque hash (e.g. SHA-256 of account) for checkpoint consistency
	Label         string   // masked display label (e.g. "138****8000")
	ScrubLiterals []string // sensitive raw strings (e.g. raw phone/token) scrubbed from error logs
	State         any      // arbitrary domain session state passed to CollectOne
}

// CollectorConfig configures concurrent dataset execution with `raw_results.jsonl` resume.
type CollectorConfig struct {
	Env          string
	ConfirmEnv   string
	WorkDir      string
	Concurrency  int
	RawJSONLPath string
	ForceRerun   bool
	SessionID    string // optional pre-known account/session hash validated even on 100% checkpoint cache hit
	Logf         func(format string, args ...any)
	InitSession  func(ctx context.Context, env string) (SessionInfo, error)
	CollectOne   func(ctx context.Context, sess SessionInfo, row DatasetRow) (ItemResult, error)
}

func sha256Hex(s string) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(s)))
}

// CollectDataset executes dataset rows concurrently with environment-gate checks
// and incremental `raw_results.jsonl` checkpoint persistence.
func CollectDataset(ctx context.Context, cfg CollectorConfig, dataset []DatasetRow) ([]RawRecord, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	env, err := fox.ValidateEnvGate(cfg.Env, cfg.ConfirmEnv, cfg.WorkDir)
	if err != nil {
		return nil, err
	}
	cfg.Env = env
	if cfg.CollectOne == nil {
		return nil, &fox.FoxError{Kind: fox.ErrConfig, Err: errors.New("CollectorConfig.CollectOne is required")}
	}
	if cfg.Concurrency <= 0 {
		cfg.Concurrency = 3
	}
	seenInputIDs := make(map[string]bool, len(dataset))
	for _, row := range dataset {
		key := normalizeCaseKey(row.CaseID)
		if key == "" {
			return nil, &fox.FoxError{Kind: fox.ErrConfig, Err: errors.New("dataset row has empty CaseID")}
		}
		if seenInputIDs[key] {
			return nil, &fox.FoxError{Kind: fox.ErrConfig, Err: fmt.Errorf("duplicate CaseID %q in dataset", row.CaseID)}
		}
		seenInputIDs[key] = true
	}
	logf := SerializedLog(cfg.Logf)

	var sess SessionInfo
	var sessReady bool
	ensureSession := func() error {
		if sessReady {
			return nil
		}
		if cfg.InitSession != nil {
			s, sErr := cfg.InitSession(ctx, cfg.Env)
			if sErr != nil {
				return sErr
			}
			sess = s
		}
		if sess.ID == "" && cfg.SessionID != "" {
			sess.ID = cfg.SessionID
		}
		sessReady = true
		return nil
	}

	completed := make(map[string]RawRecord)
	if !cfg.ForceRerun && strings.TrimSpace(cfg.RawJSONLPath) != "" {
		existing, loadErr := LoadRawRecords(cfg.RawJSONLPath)
		if loadErr != nil && !errors.Is(loadErr, os.ErrNotExist) {
			return nil, DeliveryError("read checkpoint", loadErr)
		}
		if len(existing) > 0 {
			for _, rec := range existing {
				if rec.Env != "" && rec.Env != cfg.Env {
					return nil, DeliveryError("validate checkpoint", fmt.Errorf("checkpoint environment %q differs from %q; choose a separate output directory", rec.Env, cfg.Env))
				}
				if cfg.SessionID != "" && rec.SessionID != "" && rec.SessionID != cfg.SessionID {
					return nil, DeliveryError("validate checkpoint", errors.New("checkpoint account/session differs; choose a separate output directory"))
				}
				completed[normalizeCaseKey(rec.DatasetRow.CaseID)] = rec
			}
		}
	}

	var pending []DatasetRow
	for _, row := range dataset {
		key := normalizeCaseKey(row.CaseID)
		rec, exists := completed[key]
		if exists && !cfg.ForceRerun && rec.CollectStatus == "ok" &&
			rec.DatasetRow.InputContent == row.InputContent &&
			rec.InputSHA256 == sha256Hex(row.InputContent) {
			rec.DatasetRow = row
			completed[key] = rec
			continue
		}
		delete(completed, key)
		pending = append(pending, row)
	}
	if len(pending) == 0 {
		return orderRawRecords(dataset, completed), nil
	}

	runWorkers := func(outWriter io.Writer, beforeWrite func() error) error {
		if err := ensureSession(); err != nil {
			return err
		}
		for _, rec := range completed {
			if sess.ID != "" && rec.SessionID != "" && rec.SessionID != sess.ID {
				return DeliveryError("validate checkpoint", errors.New("checkpoint account/session differs; choose a separate output directory"))
			}
		}
		if beforeWrite != nil {
			if err := beforeWrite(); err != nil {
				return err
			}
		}

		runCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		var enc *json.Encoder
		if outWriter != nil {
			enc = json.NewEncoder(outWriter)
		}
		var writeMu sync.Mutex
		var persistErr error
		var panicErr error
		var doneCnt atomic.Int32
		total := len(pending)
		jobs := make(chan DatasetRow, total)
		for _, r := range pending {
			jobs <- r
		}
		close(jobs)

		scrubSessionMsg := func(msg string) string {
			for _, secret := range sess.ScrubLiterals {
				if secret != "" {
					msg = strings.ReplaceAll(msg, secret, sess.Label)
				}
			}
			return msg
		}

		workers := min(cfg.Concurrency, total)
		var wg sync.WaitGroup
		for range workers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for row := range jobs {
					if runCtx.Err() != nil {
						return
					}
					func() {
						defer func() {
							if p := recover(); p != nil {
								stack := TruncateRunes(strings.TrimSpace(string(debug.Stack())), 1500)
								safeMsg := scrubSessionMsg(fmt.Sprintf("panic collecting case %q: %v\n%s", row.CaseID, p, stack))
								writeMu.Lock()
								if panicErr == nil {
									panicErr = &fox.FoxError{Kind: fox.ErrInternal, Err: fmt.Errorf("%s", safeMsg)}
								}
								writeMu.Unlock()
								cancel()
							}
						}()
						started := time.Now()
						itemRes, cErr := cfg.CollectOne(runCtx, sess, row)
						var payloadRaw json.RawMessage
						if itemRes.Payload != nil {
							b, mErr := json.Marshal(itemRes.Payload)
							if mErr != nil {
								if cErr == nil {
									cErr = fmt.Errorf("marshal collected payload: %w", mErr)
								}
							} else {
								payloadRaw = b
							}
						}
						rec := RawRecord{
							Env:             cfg.Env,
							InputSHA256:     sha256Hex(row.InputContent),
							SessionID:       sess.ID,
							SessionLabel:    sess.Label,
							DatasetRow:      row,
							CollectStatus:   "ok",
							PollAttempts:    itemRes.PollAttempts,
							DurationMs:      time.Since(started).Milliseconds(),
							RouteSummary:    itemRes.RouteSummary,
							ActualSummary:   itemRes.ActualSummary,
							Payload:         payloadRaw,
							CollectedAtUnix: time.Now().Unix(),
						}
						if cErr != nil {
							rec.CollectStatus = "error"
							rec.CollectError = scrubSessionMsg(cErr.Error())
						}
						cur := doneCnt.Add(1)
						if logf != nil {
							logf("[Collect %d/%d] %s status=%s route=%s polls=%d cost=%dms err=%s",
								cur, total, row.CaseID, rec.CollectStatus, rec.RouteSummary, rec.PollAttempts, rec.DurationMs, rec.CollectError)
						}
						writeMu.Lock()
						if persistErr == nil && panicErr == nil {
							if enc != nil {
								if wErr := enc.Encode(rec); wErr != nil {
									persistErr = DeliveryError("append raw record", wErr)
									cancel()
									writeMu.Unlock()
									return
								}
							}
							completed[normalizeCaseKey(row.CaseID)] = rec
						}
						writeMu.Unlock()
					}()
				}
			}()
		}
		wg.Wait()
		if panicErr != nil {
			return panicErr
		}
		if persistErr != nil {
			return persistErr
		}
		return ctx.Err()
	}

	if strings.TrimSpace(cfg.RawJSONLPath) == "" {
		if err := runWorkers(nil, nil); err != nil {
			if len(completed) > 0 {
				return orderRawRecords(dataset, completed), err
			}
			return nil, err
		}
		return orderRawRecords(dataset, completed), nil
	}

	// Open without O_TRUNC first so output path writability is verified immediately while
	// preserving any existing checkpoint if InitSession fails under ForceRerun.
	err = WriteOutputFile(cfg.RawJSONLPath, os.O_RDWR|os.O_APPEND, func(outFile *os.File) error {
		return runWorkers(outFile, func() error {
			if cfg.ForceRerun {
				if tErr := outFile.Truncate(0); tErr != nil {
					return DeliveryError("truncate checkpoint", tErr)
				}
				if _, sErr := outFile.Seek(0, io.SeekStart); sErr != nil {
					return DeliveryError("seek checkpoint", sErr)
				}
				return nil
			}
			info, statErr := outFile.Stat()
			if statErr != nil {
				return DeliveryError("stat checkpoint", statErr)
			}
			if size := info.Size(); size > 0 {
				var last [1]byte
				if _, rErr := outFile.ReadAt(last[:], size-1); rErr != nil {
					return DeliveryError("read checkpoint terminator", rErr)
				}
				if last[0] != '\n' {
					if _, wErr := outFile.WriteString("\n"); wErr != nil {
						return DeliveryError("terminate checkpoint record", wErr)
					}
				}
			}
			return nil
		})
	})
	if err != nil {
		if len(completed) > 0 {
			return orderRawRecords(dataset, completed), err
		}
		return nil, err
	}
	return orderRawRecords(dataset, completed), nil
}

// LoadRawRecords reads persisted `raw_results.jsonl` records, keeping the latest record per CaseID.
func LoadRawRecords(path string) ([]RawRecord, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var order []string
	byID := make(map[string]RawRecord)
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 8*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var rec RawRecord
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			return nil, err
		}
		key := normalizeCaseKey(rec.DatasetRow.CaseID)
		if _, seen := byID[key]; !seen {
			order = append(order, key)
		}
		byID[key] = rec
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	out := make([]RawRecord, 0, len(order))
	for _, key := range order {
		out = append(out, byID[key])
	}
	return out, nil
}

func orderRawRecords(dataset []DatasetRow, byID map[string]RawRecord) []RawRecord {
	out := make([]RawRecord, 0, len(dataset))
	for _, row := range dataset {
		if rec, ok := byID[normalizeCaseKey(row.CaseID)]; ok {
			out = append(out, rec)
		}
	}
	return out
}
