package foxeval_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/eastsheen-dev/fox-runner/fox"
	"github.com/eastsheen-dev/fox-runner/fox/foxeval"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestFoxEvalToolkit(t *testing.T) {
	mockClient := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			rec.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(rec, "```json\ninvalid_outer\n```")
			rec = httptest.NewRecorder()
			rec.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(rec, `{"choices":[{"message":{"content":"`+"```json\\n{\\\"score\\\":88,\\\"route_reasonable\\\":true,\\\"contradiction\\\":false,\\\"reason\\\":\\\"语义高度一致\\\"}\\n```"+`"}}]}`)
			resp := rec.Result()
			resp.Request = r
			return resp, nil
		}),
	}

	out, err := foxeval.EvaluateWithLLM(context.Background(), foxeval.JudgeClientConfig{
		BaseURL:    "https://mock-llm.example.invalid",
		APIKey:     "sk-test",
		Model:      "deepseek-chat",
		HTTPClient: mockClient,
	}, "sys", "user")
	if err != nil {
		t.Fatalf("EvaluateWithLLM failed: %v", err)
	}
	if out.Score != 88 || !out.RouteReasonable || out.Reason != "语义高度一致" {
		t.Fatalf("unexpected JudgeOutput: %+v", out)
	}

	dir := t.TempDir()
	csvPath := filepath.Join(dir, "report.csv")
	if err := foxeval.WriteUTF8BOMCSV(csvPath, []string{"ID", "结论"}, [][]string{{"C1", "通过"}}); err != nil {
		t.Fatalf("WriteUTF8BOMCSV: %v", err)
	}
	rawCSV, err := os.ReadFile(csvPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(rawCSV), "\xEF\xBB\xBFID,结论") {
		t.Fatalf("expected UTF-8 BOM prefix, got %q", string(rawCSV))
	}
	st, _ := os.Stat(csvPath)
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 file perm, got %o", st.Mode().Perm())
	}

	htmlPath := filepath.Join(dir, "dashboard.html")
	err = foxeval.WriteDashboardHTML(htmlPath, foxeval.DashboardData{
		Title:         "测试看板",
		PassThreshold: 80,
		Total:         1,
		Rows: []foxeval.DashboardRow{
			{CaseID: "C1", Verdict: foxeval.VerdictHumanReview, Score: 60, InputContent: "<script>alert(1)</script>"},
		},
	})
	if err != nil {
		t.Fatalf("WriteDashboardHTML: %v", err)
	}
	rawHTML, _ := os.ReadFile(htmlPath)
	if strings.Contains(string(rawHTML), "<script>alert(1)</script>") {
		t.Fatal("HTML template did not XSS-escape user input")
	}

	// Writing onto a directory path must return fox.ErrDelivery
	if err := foxeval.WriteUTF8BOMCSV(dir, []string{"a"}, nil); fox.KindOf(err) != fox.ErrDelivery {
		t.Fatalf("expected ErrDelivery when writing onto directory, got %v", err)
	}
}

func TestCSVFormulaInjectionSanitization(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"=CMD|' /C calc'!A0", "'=CMD|' /C calc'!A0"},
		{"+SUM(A1:A2)", "'+SUM(A1:A2)"},
		{"@SUM(A1)", "'@SUM(A1)"},
		{"\t=1+1", "'\t=1+1"},
		{"\r-危险", "'\r-危险"},
		{"- 缺少超时预警提醒", "'- 缺少超时预警提醒"},
		{"-12.5", "-12.5"},
		{"0", "0"},
		{"正常中文结论", "正常中文结论"},
	}
	for _, tc := range cases {
		if got := foxeval.SanitizeCSVCell(tc.in); got != tc.want {
			t.Errorf("SanitizeCSVCell(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	csvPath := filepath.Join(t.TempDir(), "formula.csv")
	if err := foxeval.WriteUTF8BOMCSV(csvPath, []string{"col"}, [][]string{{"=1+1"}, {"-6.5"}}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(csvPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "'=1+1") || !strings.Contains(string(raw), "-6.5") {
		t.Fatalf("unexpected sanitized CSV output: %q", string(raw))
	}
}

func TestStripJSONFenceAndJudgeClientValidation(t *testing.T) {
	fencedWithTrailingBraces := "Here is my evaluation:\n```json\n{\"score\":91,\"route_reasonable\":true}\n```\nNote: {extra commentary}"
	got := foxeval.StripJSONFence(fencedWithTrailingBraces)
	if got != `{"score":91,"route_reasonable":true}` {
		t.Fatalf("StripJSONFence picked wrong span: %q", got)
	}

	// Official DeepSeek hostname requires API key -> fox.ErrConfig
	if err := foxeval.ValidateJudgeClientConfig(foxeval.JudgeClientConfig{BaseURL: "https://api.deepseek.com"}); fox.KindOf(err) != fox.ErrConfig {
		t.Fatalf("expected ErrConfig for missing DeepSeek API key, got %v", err)
	}
	// Local proxy whose path happens to contain api.deepseek.com is allowed without API key
	if err := foxeval.ValidateJudgeClientConfig(foxeval.JudgeClientConfig{BaseURL: "http://127.0.0.1:8080/proxy/api.deepseek.com"}); err != nil {
		t.Fatalf("expected local proxy URL without API key to pass validation, got %v", err)
	}

	// nil context & >2 MiB response rejection
	hugeClient := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			rec.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(rec, strings.Repeat("x", (2<<20)+64))
			resp := rec.Result()
			resp.Request = r
			return resp, nil
		}),
	}
	//nolint:staticcheck // intentionally passing nil context to verify defensive fallback
	_, err := foxeval.EvaluateWithLLM(nil, foxeval.JudgeClientConfig{
		BaseURL:    "http://127.0.0.1:18080",
		HTTPClient: hugeClient,
	}, "sys", "usr")
	if fox.KindOf(err) != fox.ErrTransport || !strings.Contains(err.Error(), "exceeds maximum allowed size") {
		t.Fatalf("expected ErrTransport for >2 MiB LLM response, got %v", err)
	}

	// Single-line fence, multi-fence, negative TruncateRunes, control-char CSV cell, and APIKey error scrubbing.
	singleFence := "```json {\"score\":95,\"route_reasonable\":true}```\nNote: {extra}"
	if got := foxeval.StripJSONFence(singleFence); got != `{"score":95,"route_reasonable":true}` {
		t.Fatalf("StripJSONFence single-line failed: %q", got)
	}
	multiFence := "Example:\n```text\nnot json {foo}\n```\nResult:\n```json\n{\"score\":88,\"route_reasonable\":true}\n```"
	if got := foxeval.StripJSONFence(multiFence); got != `{"score":88,"route_reasonable":true}` {
		t.Fatalf("StripJSONFence multi-fence failed: %q", got)
	}
	if got := foxeval.TruncateRunes("hello", -1); got != "...(truncated)" {
		t.Fatalf("TruncateRunes(-1) unexpected result: %q", got)
	}
	if got := foxeval.TruncateRunes("", 0); got != "" {
		t.Fatalf("TruncateRunes empty unexpected result: %q", got)
	}
	for _, cell := range []string{"\v=1+1", "\f+cmd", "\uFEFF@SUM(A1)", "|calc"} {
		if sanitized := foxeval.SanitizeCSVCell(cell); !strings.HasPrefix(sanitized, "'") {
			t.Errorf("SanitizeCSVCell(%q) = %q; expected leading quote neutralization", cell, sanitized)
		}
	}

	var seenEndpoint string
	leakKey := "sk_live_judge_secret_key_998877"
	errClient := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			seenEndpoint = r.URL.String()
			rec := httptest.NewRecorder()
			rec.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(rec, `{"error":"invalid api key `+leakKey+`"}`)
			resp := rec.Result()
			resp.Request = r
			return resp, nil
		}),
	}
	_, err = foxeval.CallChatCompletionsJSON(nil, foxeval.JudgeClientConfig{
		BaseURL:    "https://judge.example.invalid/openai/v1?api-version=2024-08-01",
		APIKey:     leakKey,
		HTTPClient: errClient,
	}, "sys", "usr")
	if seenEndpoint != "https://judge.example.invalid/openai/v1/chat/completions?api-version=2024-08-01" {
		t.Errorf("unexpected endpoint with query param BaseURL: %q", seenEndpoint)
	}
	if err == nil || strings.Contains(err.Error(), leakKey) {
		t.Errorf("401 error leaked raw judge APIKey: %v", err)
	}
}
