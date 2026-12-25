// Package foxeval provides reusable, business-agnostic building blocks for
// LLM-as-a-Judge batch API evaluation: UTF-8 BOM-safe CSV writing, OpenAI /
// DeepSeek compatible JSON chat-completion calls, and standalone interactive
// HTML human-review dashboards.
//
// Restricted strictly to the Go standard library and github.com/tidwall/gjson.
package foxeval

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/tidwall/gjson"

	"github.com/eastsheen-dev/fox-runner/fox"
	"github.com/eastsheen-dev/fox-runner/fox/internal/scorecard"
)

// Default LLM judge endpoint constants (OpenAI-compatible DeepSeek API).
const (
	DefaultDeepSeekBaseURL = "https://api.deepseek.com"
	DefaultDeepSeekModel   = "deepseek-chat"
)

// Standard verdict labels for threshold-based human-in-the-loop triage.
const (
	VerdictAutoPass    = "AUTO_PASS"
	VerdictHumanReview = "HUMAN_REVIEW"
)

// JudgeOutput captures structured rubric scoring from an LLM judge.
type JudgeOutput struct {
	Score           int      `json:"score"`
	RouteReasonable bool     `json:"route_reasonable"`
	KeyPointsHit    []string `json:"key_points_hit,omitempty"`
	KeyPointsMissed []string `json:"key_points_missed,omitempty"`
	Contradiction   bool     `json:"contradiction"`
	Reason          string   `json:"reason"`
}

// JudgeClientConfig configures an OpenAI-compatible Chat Completions judge endpoint.
type JudgeClientConfig struct {
	BaseURL    string
	APIKey     string
	Model      string
	Timeout    time.Duration
	HTTPClient *http.Client
}

func (c *JudgeClientConfig) applyDefaults() {
	if strings.TrimSpace(c.BaseURL) == "" {
		c.BaseURL = DefaultDeepSeekBaseURL
	}
	if strings.TrimSpace(c.Model) == "" {
		c.Model = DefaultDeepSeekModel
	}
	if c.Timeout <= 0 {
		c.Timeout = 60 * time.Second
	}
}

const maxLLMResponseBytes = 2 * 1024 * 1024 // 2 MiB

// ValidateJudgeClientConfig checks upfront whether the judge client has required credentials
// (returning a fox.ErrConfig error suitable for CLI exit code 2 when missing).
func ValidateJudgeClientConfig(cfg JudgeClientConfig) error {
	cfg.applyDefaults()
	if strings.TrimSpace(cfg.APIKey) == "" && isDeepSeekOfficialHost(cfg.BaseURL) {
		return &fox.FoxError{
			Kind: fox.ErrConfig,
			Err:  fmt.Errorf("missing DEEPSEEK_API_KEY (or FOX_LLM_API_KEY) environment variable"),
		}
	}
	return nil
}

func isDeepSeekOfficialHost(rawURL string) bool {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return false
	}
	return strings.EqualFold(u.Hostname(), "api.deepseek.com")
}

func scrubEvalString(cfg JudgeClientConfig, text string) string {
	if text == "" {
		return ""
	}
	evalRed := fox.NewRedactor(fox.RedactStrict, false)
	k := strings.TrimSpace(cfg.APIKey)
	if k != "" {
		evalRed.TrackCredential(k)
	}
	msg := evalRed.ScrubText(text)
	if u, uErr := url.Parse(strings.TrimSpace(cfg.BaseURL)); uErr == nil && u.User != nil {
		msg = strings.ReplaceAll(msg, u.String(), evalRed.RedactURL(u.String()))
	}
	if k != "" {
		if strings.Contains(msg, k) {
			msg = strings.ReplaceAll(msg, k, "[REDACTED]")
		}
		if esc := url.QueryEscape(k); esc != "" && esc != k && strings.Contains(msg, esc) {
			msg = strings.ReplaceAll(msg, esc, "[REDACTED]")
		}
	}
	return msg
}

func scrubJudgeLists(cfg JudgeClientConfig, lists ...[]string) {
	for _, values := range lists {
		for i, value := range values {
			values[i] = scrubEvalString(cfg, value)
		}
	}
}

func isolatedJudgeHTTPClient(cfg JudgeClientConfig) *http.Client {
	var cp http.Client
	if cfg.HTTPClient != nil {
		cp = *cfg.HTTPClient
	}
	if cp.Timeout <= 0 {
		cp.Timeout = cfg.Timeout
	}
	// Never forward business session cookies or follow redirects from LLM judge calls.
	cp.Jar = nil
	cp.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &cp
}

// CallChatCompletionsJSON invokes an OpenAI-compatible `/chat/completions` endpoint
// with `temperature=0` and `response_format={"type":"json_object"}` and returns the
// extracted JSON object payload stripped of any surrounding Markdown fences.
func CallChatCompletionsJSON(ctx context.Context, cfg JudgeClientConfig, sysPrompt, usrPrompt string) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	cfg.applyDefaults()
	if err := ValidateJudgeClientConfig(cfg); err != nil {
		return "", err
	}

	endpoint, epErr := buildChatCompletionsEndpoint(cfg.BaseURL)
	if epErr != nil {
		return "", &fox.FoxError{Kind: fox.ErrConfig, Err: epErr}
	}
	scrubEvalErr := func(err error) error {
		if err == nil {
			return nil
		}
		return errors.New(scrubEvalString(cfg, err.Error()))
	}
	reqPayload := map[string]any{
		"model":       cfg.Model,
		"temperature": 0,
		"response_format": map[string]string{
			"type": "json_object",
		},
		"messages": []map[string]string{
			{"role": "system", "content": sysPrompt},
			{"role": "user", "content": usrPrompt},
		},
	}
	bodyBytes, err := json.Marshal(reqPayload)
	if err != nil {
		return "", err
	}

	reqCtx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return "", scrubEvalErr(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if strings.TrimSpace(cfg.APIKey) != "" {
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(cfg.APIKey))
	}

	client := isolatedJudgeHTTPClient(cfg)
	resp, err := client.Do(req)
	if err != nil {
		return "", &fox.FoxError{Kind: fox.ErrTransport, Err: scrubEvalErr(err)}
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
		_ = resp.Body.Close()
	}()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxLLMResponseBytes+1))
	if err != nil {
		return "", &fox.FoxError{Kind: fox.ErrTransport, Err: scrubEvalErr(err)}
	}
	if len(respBytes) > maxLLMResponseBytes {
		return "", &fox.FoxError{
			Kind: fox.ErrTransport,
			Err:  fmt.Errorf("LLM response exceeds maximum allowed size (%d bytes)", maxLLMResponseBytes),
		}
	}
	if resp.StatusCode != http.StatusOK {
		return "", &fox.FoxError{
			Kind: fox.ErrTransport,
			Err:  scrubEvalErr(fmt.Errorf("HTTP %d: %s", resp.StatusCode, TruncateRunes(string(respBytes), 300))),
		}
	}
	if !gjson.ValidBytes(respBytes) {
		return "", fmt.Errorf("invalid chat completions JSON response (%d bytes)", len(respBytes))
	}
	content := strings.TrimSpace(gjson.GetBytes(respBytes, "choices.0.message.content").String())
	if content == "" {
		return "", fmt.Errorf("LLM returned empty choices[0].message.content")
	}
	return StripJSONFence(content), nil
}

// EvaluateWithLLM sends (sysPrompt, usrPrompt) to the configured LLM judge and
// unmarshals the response into JudgeOutput.
func EvaluateWithLLM(ctx context.Context, cfg JudgeClientConfig, sysPrompt, usrPrompt string) (JudgeOutput, error) {
	rawJSON, err := CallChatCompletionsJSON(ctx, cfg, sysPrompt, usrPrompt)
	if err != nil {
		return JudgeOutput{}, err
	}
	var parsed JudgeOutput
	parsed.RouteReasonable = true
	if err := scorecard.DecodeSingleJSON(rawJSON, &parsed); err != nil {
		safeErr := scrubEvalString(cfg, err.Error())
		safePreview := scrubEvalString(cfg, TruncateRunes(rawJSON, 200))
		return JudgeOutput{}, fmt.Errorf("parse LLM judge JSON (%s): %s", safeErr, safePreview)
	}
	parsed.Reason = scrubEvalString(cfg, parsed.Reason)
	scrubJudgeLists(cfg, parsed.KeyPointsHit, parsed.KeyPointsMissed)
	return parsed, nil
}

func buildChatCompletionsEndpoint(baseURL string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(baseURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", fmt.Errorf("invalid LLM judge base URL %q", baseURL)
	}
	u.Path = strings.TrimRight(u.Path, "/") + "/chat/completions"
	u.RawPath = ""
	return u.String(), nil
}

// StripJSONFence extracts a JSON object from an LLM reply, scanning all fenced
// ``` ... ``` blocks (supporting both multi-line and single-line fences) so
// leading example fences or trailing commentary braces never corrupt parsing.
func StripJSONFence(s string) string {
	return scorecard.StripJSONFence(s)
}

// TruncateRunes truncates s to at most maxRunes Unicode code points.
func TruncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 {
		if s == "" {
			return ""
		}
		return "...(truncated)"
	}
	r := []rune(s)
	if len(r) <= maxRunes {
		return s
	}
	return string(r[:maxRunes]) + "...(truncated)"
}

// SerializedLog wraps logf with a mutex so concurrent evaluation workers never
// interleave log lines or race on non-thread-safe writers.
func SerializedLog(logf func(string, ...any)) func(string, ...any) {
	if logf == nil {
		return nil
	}
	var mu sync.Mutex
	return func(format string, args ...any) {
		mu.Lock()
		defer mu.Unlock()
		logf(format, args...)
	}
}

// DeliveryError wraps err as a fox.ErrDelivery error (CLI exit code 4).
func DeliveryError(op string, err error) error {
	if err == nil {
		return nil
	}
	return &fox.FoxError{Kind: fox.ErrDelivery, Err: fmt.Errorf("%s: %w", op, err)}
}

// WriteOutputFile opens path with 0700 parent directory permissions and 0600 file
// permissions, invokes write, and enforces fsync + close error checking.
func WriteOutputFile(path string, flags int, write func(*os.File) error) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return DeliveryError("create output directory", err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|flags, 0o600)
	if err != nil {
		return DeliveryError("open output", err)
	}
	if err = f.Chmod(0o600); err == nil {
		err = write(f)
	} else {
		err = DeliveryError("set output permissions", err)
	}
	syncErr := f.Sync()
	closeErr := f.Close()
	if syncErr != nil || closeErr != nil {
		return DeliveryError("finalize output", errors.Join(syncErr, closeErr, err))
	}
	return err
}

// SanitizeCSVCell neutralizes spreadsheet formula / DDE injection (CWE-1236) in
// untrusted strings before writing spreadsheet CSV files, while leaving plain
// finite negative numbers (e.g. "-12.5") intact.
func SanitizeCSVCell(s string) string {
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

// WriteOutputFileAtomic writes output atomically via a same-directory temp file,
// preserving existing file permissions when path already exists (defaulting to 0600
// for newly created files) and enforcing fsync + close error checking.
func WriteOutputFileAtomic(path string, write func(*os.File) error) error {
	if st, statErr := os.Stat(path); statErr == nil && st.IsDir() {
		return DeliveryError("open output", fmt.Errorf("%q is a directory", path))
	}
	perm := os.FileMode(0o600)
	if st, statErr := os.Lstat(path); statErr == nil && st.Mode().IsRegular() {
		if p := st.Mode().Perm(); p != 0 {
			perm = p
		}
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return DeliveryError("create output directory", err)
	}
	tmp, err := os.CreateTemp(dir, ".foxeval-*.tmp")
	if err != nil {
		return DeliveryError("create temp output", err)
	}
	tmpPath := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}
	if err := tmp.Chmod(perm); err != nil {
		cleanup()
		return DeliveryError("set output permissions", err)
	}
	if err := write(tmp); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return DeliveryError("sync temp output", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return DeliveryError("close temp output", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return DeliveryError("atomic rename output", err)
	}
	return nil
}

// WriteUTF8BOMCSV atomically writes a CSV file prefixed with a UTF-8 BOM (`\xEF\xBB\xBF`),
// sanitizes data cells against spreadsheet formula injection, preserves existing file
// permissions on overwrite (0600 for new files), and enforces fsync persistence verification.
func WriteUTF8BOMCSV(path string, header []string, rows [][]string) error {
	return WriteOutputFileAtomic(path, func(f *os.File) error {
		if _, err := f.WriteString("\xEF\xBB\xBF"); err != nil {
			return DeliveryError("write BOM", err)
		}
		w := csv.NewWriter(f)
		if len(header) > 0 {
			safeHeader := make([]string, len(header))
			for i, h := range header {
				safeHeader[i] = SanitizeCSVCell(h)
			}
			if err := w.Write(safeHeader); err != nil {
				return DeliveryError("write CSV header", err)
			}
		}
		for _, rec := range rows {
			safeRow := make([]string, len(rec))
			for i, cell := range rec {
				safeRow[i] = SanitizeCSVCell(cell)
			}
			if err := w.Write(safeRow); err != nil {
				return DeliveryError("write CSV row", err)
			}
		}
		w.Flush()
		if err := w.Error(); err != nil {
			return DeliveryError("flush CSV", err)
		}
		return nil
	})
}

// DashboardBranchStat summarizes per-route or per-branch pass rates.
type DashboardBranchStat struct {
	BranchKey string
	Total     int
	AutoPass  int
	Review    int
	PassRate  string
}

// DashboardRow is one display row in the interactive HTML evaluation dashboard.
type DashboardRow struct {
	CaseID           string
	Verdict          string
	Category         string
	Score            int
	PrimaryTag       string
	SecondaryTag     string
	SubTag           string
	FallbackDegraded bool
	InputContent     string
	ExpectedOutput   string
	ActualSummary    string
	Reason           string
}

// DashboardData feeds WriteDashboardHTML.
type DashboardData struct {
	Title           string
	GeneratedAt     string
	PassThreshold   int
	Total           int
	AutoPassCount   int
	HumanReviewCnt  int
	RouteMismatch   int
	APIErrorCount   int
	FallbackCount   int
	AutoPassRatePct string
	BranchStats     []DashboardBranchStat
	Rows            []DashboardRow
}

const dashboardHTMLTpl = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<title>{{.Title}}</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; margin: 24px; background: #f6f8fa; color: #1f2328; }
  h1 { font-size: 22px; margin-bottom: 6px; }
  .meta { color: #57606a; font-size: 13px; margin-bottom: 18px; }
  .cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px; margin-bottom: 20px; }
  .card { background: #fff; border: 1px solid #d0d7de; border-radius: 8px; padding: 14px 16px; }
  .card .label { font-size: 12px; color: #57606a; }
  .card .val { font-size: 24px; font-weight: 700; margin-top: 4px; }
  .pass { color: #1a7f37; }
  .review { color: #cf222e; }
  .warn { color: #9a6700; }
  .toolbar { display: flex; gap: 8px; align-items: center; margin: 16px 0; flex-wrap: wrap; }
  .btn { padding: 6px 12px; border-radius: 6px; border: 1px solid #d0d7de; background: #fff; cursor: pointer; font-size: 13px; }
  .btn.active { background: #0969da; color: #fff; border-color: #0969da; }
  input[type="search"] { padding: 6px 10px; border: 1px solid #d0d7de; border-radius: 6px; min-width: 260px; font-size: 13px; }
  table { width: 100%; border-collapse: collapse; background: #fff; border: 1px solid #d0d7de; font-size: 13px; margin-bottom: 24px; }
  th, td { border-bottom: 1px solid #d8dee4; padding: 10px; text-align: left; vertical-align: top; }
  th { background: #f0f3f6; font-weight: 600; }
  .badge { display: inline-block; padding: 2px 8px; border-radius: 12px; font-size: 12px; font-weight: 600; }
  .badge-pass { background: #dafbe1; color: #1a7f37; }
  .badge-review { background: #ffebe9; color: #cf222e; }
  .pre { white-space: pre-wrap; word-break: break-word; max-width: 340px; max-height: 140px; overflow-y: auto; font-size: 12px; }
</style>
</head>
<body>
  <h1>{{.Title}}</h1>
  <div class="meta">生成时间：{{.GeneratedAt}} ｜ 自动通过阈值：&gt; {{.PassThreshold}}%（≤ {{.PassThreshold}}% 或硬规则不符自动转人工分析）</div>

  <div class="cards">
    <div class="card"><div class="label">评测总语料数</div><div class="val">{{.Total}}</div></div>
    <div class="card"><div class="label">自动通过 (&gt;{{.PassThreshold}}%)</div><div class="val pass">{{.AutoPassCount}} ({{.AutoPassRatePct}})</div></div>
    <div class="card"><div class="label">待人工分析 (≤{{.PassThreshold}}% / 异常)</div><div class="val review">{{.HumanReviewCnt}}</div></div>
    <div class="card"><div class="label">路由/规则不匹配</div><div class="val warn">{{.RouteMismatch}}</div></div>
    <div class="card"><div class="label">触发兜底降级</div><div class="val warn">{{.FallbackCount}}</div></div>
    <div class="card"><div class="label">接口/轮询报错</div><div class="val review">{{.APIErrorCount}}</div></div>
  </div>

  <table>
    <thead><tr><th>路由分支</th><th>总数</th><th>自动通过</th><th>待人工分析</th><th>自动通过率</th></tr></thead>
    <tbody>
      {{range .BranchStats}}
      <tr><td><code>{{.BranchKey}}</code></td><td>{{.Total}}</td><td class="pass">{{.AutoPass}}</td><td class="review">{{.Review}}</td><td>{{.PassRate}}</td></tr>
      {{end}}
    </tbody>
  </table>

  <div class="toolbar">
    <button class="btn active" onclick="filterRows('ALL', this)">全部 ({{.Total}})</button>
    <button class="btn" onclick="filterRows('HUMAN_REVIEW', this)">仅看待人工分析 ({{.HumanReviewCnt}})</button>
    <button class="btn" onclick="filterRows('ROUTE_ERR', this)">仅看路由错误 ({{.RouteMismatch}})</button>
    <button class="btn" onclick="filterRows('AUTO_PASS', this)">仅看自动通过 ({{.AutoPassCount}})</button>
    <input type="search" id="kw" placeholder="搜索用例ID / 输入语料 / 路由 / 扣分原因..." oninput="applyFilter()">
  </div>

  <table id="detailTable">
    <thead>
      <tr>
        <th>ID</th><th>分流结论</th><th>评分</th><th>实际路由</th><th>用户输入</th><th>期望结果</th><th>实际返回摘要</th><th>AI 判定理由</th>
      </tr>
    </thead>
    <tbody>
      {{range .Rows}}
      <tr data-verdict="{{.Verdict}}" data-cat="{{.Category}}">
        <td><code>{{.CaseID}}</code></td>
        <td>
          {{if eq .Verdict "AUTO_PASS"}}<span class="badge badge-pass">自动通过</span>
          {{else}}<span class="badge badge-review">待人工分析</span><br><small>{{.Category}}</small>{{end}}
        </td>
        <td><strong>{{.Score}}</strong></td>
        <td>
          <code>{{.PrimaryTag}}</code><br>
          <code>{{.SecondaryTag}}</code><br>
          <small>{{.SubTag}}{{if .FallbackDegraded}} ⚠️兜底{{end}}</small>
        </td>
        <td><div class="pre">{{.InputContent}}</div></td>
        <td><div class="pre">{{.ExpectedOutput}}</div></td>
        <td><div class="pre">{{.ActualSummary}}</div></td>
        <td><div class="pre">{{.Reason}}</div></td>
      </tr>
      {{end}}
    </tbody>
  </table>

<script>
let currentMode = 'ALL';
function filterRows(mode, btn) {
  currentMode = mode;
  document.querySelectorAll('.toolbar .btn').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  applyFilter();
}
function applyFilter() {
  const kw = document.getElementById('kw').value.toLowerCase();
  document.querySelectorAll('#detailTable tbody tr').forEach(tr => {
    const v = tr.dataset.verdict;
    const c = tr.dataset.cat;
    let modeOK = (currentMode === 'ALL') ||
                 (currentMode === v) ||
                 (currentMode === 'ROUTE_ERR' && (c === 'ROUTE_MISMATCH' || c === 'PROTOCOL_ERROR'));
    let kwOK = !kw || tr.innerText.toLowerCase().includes(kw);
    tr.style.display = (modeOK && kwOK) ? '' : 'none';
  });
}
</script>
</body>
</html>`

// WriteDashboardHTML renders a standalone, zero-dependency interactive HTML evaluation dashboard.
func WriteDashboardHTML(path string, data DashboardData) error {
	if strings.TrimSpace(data.Title) == "" {
		data.Title = "AI 语义评测与人工复核看板"
	}
	tpl, err := template.New("foxeval_dashboard").Parse(dashboardHTMLTpl)
	if err != nil {
		return err
	}
	return WriteOutputFile(path, os.O_WRONLY|os.O_TRUNC, func(f *os.File) error {
		if err := tpl.Execute(f, data); err != nil {
			return DeliveryError("render HTML dashboard", err)
		}
		return nil
	})
}
