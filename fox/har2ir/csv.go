package har2ir

import (
	"bufio"
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"

	"github.com/eastsheen-dev/fox-runner/fox"
)

type CSVOptions struct {
	Keyword, Priority, Format string
	Limit                     int
}
type row struct {
	ID            string `json:"id"`
	Module        string `json:"module"`
	Title         string `json:"title"`
	Priority      string `json:"priority"`
	Preconditions string `json:"preconditions,omitempty"`
	Steps         string `json:"steps,omitempty"`
	Expected      string `json:"expected,omitempty"`
}

var privateCSV = regexp.MustCompile(`(?i)(?:token|bearer|api[-_ ]?key|password|passwd|验证码|密码|口令|短信码|vcode|otp)\s*(?:为|是|[:=：])?\s*[^\s,，。;；]+|[A-Za-z0-9+/_=-]{24,}|[0-9]{6,}|[^\s@]+@[^\s@]+`)

func includes(filters, text string, exact bool) bool {
	if filters == "" {
		return true
	}
	text = strings.ToLower(text)
	for _, word := range strings.Split(strings.ToLower(filters), ",") {
		word = strings.TrimSpace(word)
		if word != "" && (text == word || !exact && strings.Contains(text, word)) {
			return true
		}
	}
	return false
}

// SliceCSV filters rows as they are read, with a single shared field mapping
// for both Markdown and JSON outputs.
func SliceCSV(src io.Reader, opts CSVOptions) ([]byte, error) {
	if opts.Limit < 0 || (opts.Format != "" && opts.Format != "md" && opts.Format != "json") {
		return nil, errors.New("invalid CSV format or limit")
	}
	input := bufio.NewReader(src)
	if prefix, _ := input.Peek(3); string(prefix) == "\ufeff" {
		_, _ = input.Discard(3)
	}
	r := csv.NewReader(input)
	r.FieldsPerRecord = -1
	header, err := r.Read()
	if err != nil {
		return nil, errors.New("invalid CSV header")
	}
	aliases := [][]string{{"用例编号", "编号", "id", "用例id", "case id", "用例编号/id"}, {"模块", "所属模块", "模块名称", "module"}, {"用例标题", "用例名称", "标题", "名称", "title", "name"}, {"优先级", "等级", "priority"}, {"前置条件", "前提条件", "preconditions"}, {"操作步骤", "测试步骤", "步骤", "steps"}, {"预期结果", "期望结果", "预期", "expected"}}
	columns := map[int]int{}
	for i, col := range header {
		col = strings.ToLower(strings.TrimSpace(col))
		for n, names := range aliases {
			for _, alias := range names {
				if col == alias {
					columns[n] = i
				}
			}
		}
	}
	if len(columns) == 0 {
		return nil, errors.New("no recognized CSV columns")
	}
	red := fox.NewRedactor(fox.RedactStrict, true)
	rows := []row{}
	for opts.Limit == 0 || len(rows) < opts.Limit {
		rec, e := r.Read()
		if e == io.EOF {
			break
		}
		if e != nil {
			return nil, errors.New("invalid CSV row")
		}
		var f [7]string
		for n, i := range columns {
			if i < len(rec) {
				f[n] = strings.TrimSpace(rec[i])
			}
		}
		if !includes(opts.Keyword, f[1]+"\n"+f[2], false) || !includes(opts.Priority, f[3], true) {
			continue
		}
		for i, v := range f {
			f[i] = red.ScrubText(privateCSV.ReplaceAllString(v, "[REDACTED]"))
		}
		rows = append(rows, row{f[0], f[1], f[2], f[3], f[4], f[5], f[6]})
	}
	if opts.Format == "json" {
		return json.Marshal(rows)
	}
	var md bytes.Buffer
	md.WriteString("| ID | 模块 | 用例标题 | 优先级 | 前置条件 | 操作步骤 | 预期结果 |\n|---|---|---|---|---|---|---|\n")
	esc := strings.NewReplacer("\\", "\\\\", "|", "\\|", "\r\n", "<br>", "\n", "<br>", "\r", "<br>", "<", "&lt;", ">", "&gt;")
	for _, item := range rows {
		for _, v := range []string{item.ID, item.Module, item.Title, item.Priority, item.Preconditions, item.Steps, item.Expected} {
			fmt.Fprintf(&md, "| %s ", esc.Replace(v))
		}
		md.WriteString("|\n")
	}
	return md.Bytes(), nil
}
