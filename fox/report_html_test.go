package fox_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/eastsheen-dev/fox-runner/fox"
)

func TestHTMLReportStepListScrollURLBarAndRawLog(t *testing.T) {
	now := time.Now()
	steps := make([]fox.StepReport, 0, 20)
	for i := 1; i <= 20; i++ {
		st := fox.StepReport{
			StepID:      fmt.Sprintf("step-%d", i),
			Name:        fmt.Sprintf("save_user_detail_info-N%02d", i),
			Type:        fox.StepTypeRequest,
			State:       "passed",
			StartedAtMs: now.Add(time.Duration(i*100) * time.Millisecond).UnixMilli(),
			EndedAtMs:   now.Add(time.Duration(i*100+45) * time.Millisecond).UnixMilli(),
			DurationMs:  45,
			Warnings:    []string{"sample warning note"},
			Attempts: []fox.AttemptRecord{
				{Attempt: 1, Wrote: false, DurationMs: 12, Error: "temporary reset"},
			},
			Redirects: []fox.RedirectHop{
				{StatusCode: 302, Method: "POST", FromURL: "https://sit.example.invalid/old", ToURL: "https://sit.example.invalid/new"},
			},
			Request: &fox.RequestRecord{
				Method:  "POST",
				URL:     fmt.Sprintf("https://sit.example.invalid/shop/app/save?idx=%d", i),
				Headers: map[string]string{"Content-Type": "application/json", "X-Auth-Token": "tok-demo-123"},
				Body:    `{"data":{"sex_tag":1},"echo":"123456"}`,
			},
			Response: &fox.ResponseRecord{
				StatusCode: 200,
				Proto:      "HTTP/2.0",
				Headers:    http.Header{"Content-Type": []string{"application/json"}, "X-Trace-Id": []string{"trace-xyz-001"}},
				Body:       `{"code":0,"message":"","data":{"msg":"保存成功"}}`,
				Size:       53,
				DurationMs: 45,
			},
			Extractions: []fox.ExtractionRecord{
				{Name: "msgText", Expr: "$.data.msg", Type: "string", Value: "保存成功"},
			},
			Assertions: []fox.AssertionRecord{
				{Field: "status_code", Kind: "equal", Expected: 200, Actual: 200, Passed: true, Description: "HTTP 200"},
				{Field: "$.code", Kind: "equal", Expected: 0, Actual: 0, Passed: true, Description: "业务码为0"},
			},
		}
		if i == 20 {
			st.State = "failed"
			st.Error = "assertion failed on $.code"
			st.Assertions[1] = fox.AssertionRecord{
				Field:       "$.code",
				Kind:        "equal",
				Expected:    16012,
				Actual:      0,
				Passed:      false,
				Description: "性别越界业务码",
				Message:     "expected 16012, got 0",
			}
		}
		steps = append(steps, st)
	}

	rep := &fox.RunReport{
		RunID:      "2026-12-10_20-08-00.000",
		Env:        "sit",
		StartedAt:  now,
		EndedAt:    now.Add(2 * time.Second),
		DurationMs: 2000,
		Success:    false,
		Cases: []fox.CaseReport{
			{
				ID:          "SHOP_long_list",
				Name:        "长列表与原始日志报告验证",
				State:       "failed",
				StartedAtMs: now.UnixMilli(),
				EndedAtMs:   now.Add(1500 * time.Millisecond).UnixMilli(),
				DurationMs:  1500,
				Steps:       steps,
			},
			{
				ID:          "SHOP_skipped_case",
				Name:        "跳过用例日志验证",
				State:       "skipped",
				SkipReason:  "FOX_ENV not set",
				StartedAtMs: now.UnixMilli(),
				EndedAtMs:   now.UnixMilli(),
			},
		},
	}

	rawHTML, err := rep.MarshalHTML()
	if err != nil {
		t.Fatalf("MarshalHTML failed: %v", err)
	}
	html := string(rawHTML)

	// 1. Verify scrollable left step list + sticky positioning + dynamic height sync.
	for _, want := range []string{
		`id="af-step-list"`,
		`id="af-step-items"`,
		`overflow-y: auto;`,
		`position: sticky;`,
		`function syncStepListHeight()`,
		`::-webkit-scrollbar {`,
		`@supports not selector(::-webkit-scrollbar)`,
		`.af-raw-log-pre`,
		`targetLabel: '日志'`,
		`findPlaceholder: '查找日志'`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("expected HTML report to contain %q", want)
		}
	}

	// 2. Verify bash/pwsh URL bar switch and raw/expand-JSON log sub-switch are completely removed,
	//    while the Copy cURL button remains intact.
	for _, forbidden := range []string{
		`id="curl-shell-switch"`,
		`data-shell="bash"`,
		`data-shell="pwsh"`,
		`curl.exe`,
		`展开 JSON`,
		`版本快照与完整性元数据`,
	} {
		if strings.Contains(html, forbidden) {
			t.Errorf("expected HTML report NOT to contain %q", forbidden)
		}
	}
	if !strings.Contains(html, `id="btn-copy-curl"`) {
		t.Error("expected Copy cURL icon button (#btn-copy-curl) to remain in URL bar")
	}

	// 3. Verify embedded JSON payload has rich non-empty rawLog for both HTTP steps and skipped/0-step cases.
	const marker = `<script id="fox-report-data" type="application/json">`
	start := strings.Index(html, marker)
	if start < 0 {
		t.Fatal("missing #fox-report-data")
	}
	rest := html[start+len(marker):]
	end := strings.Index(rest, `</script>`)
	if end < 0 {
		t.Fatal("unterminated #fox-report-data")
	}
	var payload struct {
		Steps []struct {
			Title  string `json:"title"`
			State  string `json:"state"`
			RawLog string `json:"rawLog"`
		} `json:"steps"`
	}
	if err := json.Unmarshal([]byte(rest[:end]), &payload); err != nil {
		t.Fatalf("decode embedded JSON: %v", err)
	}
	if len(payload.Steps) != 21 {
		t.Fatalf("expected 21 steps (20 HTTP + 1 skipped case), got %d", len(payload.Steps))
	}

	firstLog := payload.Steps[0].RawLog
	for _, token := range []string{
		"[STEP] #1",
		"[WARN] sample warning note",
		"[REQUEST] POST https://sit.example.invalid/shop/app/save?idx=1",
		"> X-Auth-Token: tok-demo-123",
		"[Request Body]",
		`"sex_tag": 1`,
		"[RETRY #1]",
		"[REDIRECT #1]",
		"[RESPONSE] HTTP/2.0 200",
		"< X-Trace-Id: trace-xyz-001",
		"[Response Body]",
		`"msg": "保存成功"`,
		"[EXTRACT] msgText (expr=$.data.msg, type=string) = 保存成功",
		"[ASSERT PASS] HTTP 200 | status_code (equal): actual=200 expected=200",
	} {
		if !strings.Contains(firstLog, token) {
			t.Errorf("step[0].rawLog missing %q;\ngot:\n%s", token, firstLog)
		}
	}

	failedLog := payload.Steps[19].RawLog
	for _, token := range []string{
		"[ASSERT FAIL] 性别越界业务码 | $.code (equal): actual=0 expected=16012 (expected 16012, got 0)",
		"[ERROR] assertion_failed",
	} {
		if !strings.Contains(failedLog, token) {
			t.Errorf("step[19].rawLog missing %q;\ngot:\n%s", token, failedLog)
		}
	}

	skippedLog := payload.Steps[20].RawLog
	if !strings.Contains(skippedLog, "[SKIP]") || !strings.Contains(skippedLog, "FOX_ENV not set") {
		t.Errorf("skipped step rawLog missing skip reason, got:\n%s", skippedLog)
	}

	// 4. Verify unified collapsible case tree controls (no endpoint switcher) & grouping metadata.
	for _, want := range []string{
		`id="af-step-search"`,
		`id="btn-expand-all"`,
		`id="btn-collapse-all"`,
		`function renderStepTree()`,
		`用例列表（`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("expected collapsible case tree HTML report to contain %q", want)
		}
	}
	if strings.Contains(html, `id="af-group-mode"`) {
		t.Error("expected endpoint/case switcher (#af-group-mode) to be hidden")
	}
	if strings.Contains(html, `<div class="af-banner bad">`) || strings.Contains(html, `<dt>发生阶段</dt>`) {
		t.Error("expected top summary error banner and phase metadata (<dl class=\"af-kv\">) to be hidden in HTML report")
	}

	var groupPayload struct {
		Steps []struct {
			EndpointMethod string `json:"endpointMethod"`
			EndpointPath   string `json:"endpointPath"`
			EndpointKey    string `json:"endpointKey"`
			CaseKey        string `json:"caseKey"`
			CaseBaseName   string `json:"caseBaseName"`
		} `json:"steps"`
	}
	if err := json.Unmarshal([]byte(rest[:end]), &groupPayload); err != nil {
		t.Fatalf("decode grouping metadata: %v", err)
	}
	// All 20 HTTP steps share normalized endpointKey "POST /shop/app/save" despite distinct ?idx=1..20 queries.
	for i := 0; i < 20; i++ {
		if groupPayload.Steps[i].EndpointKey != "POST /shop/app/save" || groupPayload.Steps[i].EndpointMethod != "POST" || groupPayload.Steps[i].EndpointPath != "/shop/app/save" {
			t.Fatalf("step[%d] unexpected endpoint metadata: %+v", i, groupPayload.Steps[i])
		}
		if groupPayload.Steps[i].CaseKey != "SHOP_long_list" || groupPayload.Steps[i].CaseBaseName != "长列表与原始日志报告验证" {
			t.Fatalf("step[%d] unexpected case grouping metadata: %+v", i, groupPayload.Steps[i])
		}
	}
	// Step 20 (skipped non-HTTP case) should have empty endpointKey and valid caseKey.
	if groupPayload.Steps[20].EndpointKey != "" || groupPayload.Steps[20].CaseKey != "SHOP_skipped_case" {
		t.Fatalf("skipped step unexpected grouping metadata: %+v", groupPayload.Steps[20])
	}

	// 5. If `node` is installed in test environment, verify inline <script> has zero JS syntax errors.
	if nodeBin, lookErr := exec.LookPath("node"); lookErr == nil {
		const jsOpen = "</script>\n<script>\n"
		jsIdx := strings.Index(html, jsOpen)
		if jsIdx < 0 {
			t.Fatal("missing inline <script> block")
		}
		jsBody := html[jsIdx+len(jsOpen):]
		jsEnd := strings.Index(jsBody, "</script>")
		if jsEnd < 0 {
			t.Fatal("unterminated inline <script> block")
		}
		jsPath := filepath.Join(t.TempDir(), "report.js")
		if err := os.WriteFile(jsPath, []byte(jsBody[:jsEnd]), 0o600); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command(nodeBin, "--check", jsPath).CombinedOutput(); err != nil {
			t.Fatalf("inline report JS syntax check failed: %v\n%s", err, string(out))
		}
	}
}

func TestHTMLReportParameterizedCaseBaseNameGrouping(t *testing.T) {
	now := time.Now()
	rep := &fox.RunReport{
		RunID:     "param-group-01",
		Env:       "sit",
		StartedAt: now,
		EndedAt:   now.Add(200 * time.Millisecond),
		Success:   true,
		Cases: []fox.CaseReport{
			{
				ID:      "SHOP_login_param",
				RowName: "row1",
				Name:    "登录校验[row1]",
				State:   "passed",
				Steps: []fox.StepReport{{
					StepID:  "s1",
					Name:    "login",
					Type:    fox.StepTypeRequest,
					State:   "passed",
					Request: &fox.RequestRecord{Method: "POST", URL: "https://sit.invalid/shop/app/login_by_tel?t=1"},
				}},
			},
			{
				ID:      "SHOP_login_param",
				RowName: "row2",
				Name:    "登录校验[row2]",
				State:   "passed",
				Steps: []fox.StepReport{{
					StepID:  "s1",
					Name:    "login",
					Type:    fox.StepTypeRequest,
					State:   "passed",
					Request: &fox.RequestRecord{Method: "POST", URL: "https://sit.invalid/shop/app/login_by_tel?t=2"},
				}},
			},
		},
	}
	rawHTML, err := rep.MarshalHTML()
	if err != nil {
		t.Fatalf("MarshalHTML failed: %v", err)
	}
	html := string(rawHTML)
	const marker = `<script id="fox-report-data" type="application/json">`
	s := strings.Index(html, marker)
	rest := html[s+len(marker):]
	e := strings.Index(rest, `</script>`)
	var payload struct {
		Steps []struct {
			CaseKey      string `json:"caseKey"`
			CaseBaseName string `json:"caseBaseName"`
			EndpointKey  string `json:"endpointKey"`
		} `json:"steps"`
	}
	if err := json.Unmarshal([]byte(rest[:e]), &payload); err != nil {
		t.Fatal(err)
	}
	if len(payload.Steps) != 2 {
		t.Fatalf("expected 2 steps, got %d", len(payload.Steps))
	}
	for i, st := range payload.Steps {
		if st.CaseKey != "SHOP_login_param" || st.CaseBaseName != "登录校验" || st.EndpointKey != "POST /shop/app/login_by_tel" {
			t.Fatalf("row %d unexpected grouping fields: %+v", i, st)
		}
	}
}

func TestReReviewFix_P2_05_HTMLCaseTreeDefaultCollapseAndFilterIsolation(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node not installed; skipping HTML embedded JS state test")
	}
	now := time.Now()
	rep := &fox.RunReport{
		RunID:     "html-tree-state-01",
		Env:       "sit",
		StartedAt: now,
		EndedAt:   now.Add(10 * time.Millisecond),
		Success:   true,
		Cases: []fox.CaseReport{
			{
				ID:    "SINGLE_PASS",
				Name:  "单项全过",
				State: "passed",
				Steps: []fox.StepReport{{
					StepID:  "s1",
					Name:    "ping",
					Type:    fox.StepTypeRequest,
					State:   "passed",
					Request: &fox.RequestRecord{Method: "GET", URL: "https://sit.invalid/ping"},
				}},
			},
		},
	}
	rawHTML, err := rep.MarshalHTML()
	if err != nil {
		t.Fatal(err)
	}
	html := string(rawHTML)
	scriptStartTag := "\n<script>\n(function () {"
	s := strings.Index(html, scriptStartTag)
	if s < 0 {
		t.Fatalf("embedded main <script> block not found")
	}
	rest := html[s+len("\n<script>\n"):]
	e := strings.Index(rest, "\n</script>")
	if e < 0 {
		t.Fatalf("closing </script> not found")
	}
	jsBody := rest[:e]

	// Replace the terminal IIFE invocation and instrument the real internal functions
	// (isFilteredView, isGroupExpanded, filterMode, expandedState, filterExpandedOverride)
	// against synthetic DOM stubs.
	const marker = "const filterModePassedBtn"
	_ = marker
	driverJS := `
const assert = require('assert');
function makeStubEl(id) {
  const _set = new Set();
  let _text = '';
  const obj = {
    id,
    style: {},
    classList: {
      add(...cs) { cs.forEach((c) => _set.add(c)); },
      remove(...cs) { cs.forEach((c) => _set.delete(c)); },
      toggle(c, force) { if (force === undefined) { if (_set.has(c)) _set.delete(c); else _set.add(c); } else if (force) _set.add(c); else _set.delete(c); },
      contains(c) { return _set.has(c); },
    },
    children: [],
    listeners: {},
    attrs: {},
    setAttribute(k, v) { this.attrs[k] = String(v); },
    getAttribute(k) { return this.attrs[k] ?? null; },
    addEventListener(ev, fn) { (this.listeners[ev] = this.listeners[ev] || []).push(fn); },
    append(...xs) { this.children.push(...xs); },
    appendChild(x) { this.children.push(x); },
    getBoundingClientRect() { return { top: 0 }; },
    scrollIntoView() {},
    querySelector(s) { return makeStubEl(s); },
    querySelectorAll() { return []; },
    remove() {},
    title: '',
    value: '',
  };
  Object.defineProperty(obj, 'textContent', {
    get() { return _text; },
    set(val) {
      _text = String(val ?? '');
      if (_text === '') obj.children.length = 0;
    },
  });
  Object.defineProperty(obj, 'className', {
    get() { return Array.from(_set).join(' '); },
    set(val) {
      _set.clear();
      String(val || '').split(/\s+/).filter(Boolean).forEach((c) => _set.add(c));
    },
  });
  return obj;
}
const allPassedSingleData = {
  summary: {},
  steps: [{ index: 1, title: 'step1', state: 'passed', skipped: false, method: 'GET', url: 'https://sit.invalid/a', caseKey: 'C1', caseBaseName: '用例1', caseName: '用例1' }],
};
const multiMixedData = {
  summary: {},
  steps: [
    { index: 1, title: 'p1', state: 'passed', skipped: false, method: 'GET', url: 'https://sit.invalid/a', caseKey: 'C1', caseBaseName: '全通过1', caseName: '全通过1' },
    { index: 2, title: 'p2', state: 'passed', skipped: false, method: 'GET', url: 'https://sit.invalid/b', caseKey: 'C2', caseBaseName: '全通过2', caseName: '全通过2' },
    { index: 3, title: 'f1', state: 'failed', skipped: false, method: 'GET', url: 'https://sit.invalid/c', caseKey: 'C3', caseBaseName: '有失败3', caseName: '有失败3' },
  ],
};
const allPassedMultiData = {
  summary: {},
  steps: [
    { index: 1, title: 'p1', state: 'passed', skipped: false, method: 'GET', url: 'https://sit.invalid/a', caseKey: 'C1', caseBaseName: '全通过1', caseName: '全通过1' },
    { index: 2, title: 'p2', state: 'passed', skipped: false, method: 'GET', url: 'https://sit.invalid/b', caseKey: 'C2', caseBaseName: '全通过2', caseName: '全通过2' },
  ],
};
function runWithData(dataObj) {
  const byId = new Map();
  const filterBtns = ['all', 'passed', 'failed'].map((f) => {
    const b = makeStubEl('filter-' + f);
    b.setAttribute('data-filter', f);
    if (f === 'all') b.classList.toggle('active', true);
    return b;
  });
  global.window = { innerWidth: 1200, addEventListener: () => {} };
  global.URL = { createObjectURL: () => '', revokeObjectURL: () => {} };
  global.Blob = function () {};
  global.document = {
    getElementById(id) {
      if (id === 'fox-report-data') return { textContent: JSON.stringify(dataObj) };
      if (!byId.has(id)) byId.set(id, makeStubEl(id));
      return byId.get(id);
    },
    querySelectorAll(sel) {
      if (sel.startsWith('#af-step-filters')) return filterBtns;
      return [];
    },
    createElement(tag) { return makeStubEl(tag); },
    body: makeStubEl('body'),
  };
  let instrumented = ` + jsonStringLiteral(jsBody) + `;
  // Remove leading IIFE wrapper so template runs directly inside runWithData
  const groupWraps = () => byId.get('af-step-items').children;
  eval(instrumented);
  return { byId, filterBtns, groupWraps };
}

// Case 1: Single all-passed group defaults to collapsed.
{
  const { groupWraps } = runWithData(allPassedSingleData);
  const wraps = groupWraps();
  assert.strictEqual(wraps.length, 1);
  assert.ok(wraps[0].classList.contains('collapsed'), 'single all-passed group must default to collapsed');
}

// Case 2: Multiple all-passed groups ALL default to collapsed (including selectedIdx group).
{
  const { groupWraps } = runWithData(allPassedMultiData);
  const wraps = groupWraps();
  assert.strictEqual(wraps.length, 2);
  assert.ok(wraps[0].classList.contains('collapsed'), 'all-passed group 0 must default to collapsed');
  assert.ok(wraps[1].classList.contains('collapsed'), 'all-passed group 1 must default to collapsed');
}

// Case 3: Failed group defaults to expanded while all-passed groups stay collapsed, and 'passed' filter collapse state MUST NOT leak back to 'all'.
{
  const { byId, filterBtns, groupWraps } = runWithData(multiMixedData);
  let wraps = groupWraps();
  assert.ok(wraps[0].classList.contains('collapsed'), 'passed group 0 collapsed in all view');
  assert.ok(wraps[1].classList.contains('collapsed'), 'passed group 1 collapsed in all view');
  assert.ok(wraps[2].classList.contains('expanded'), 'failed group 2 expanded in all view');

  // Switch to 'passed' filter -> auto-expanded under filter; collapse passed group 0 inside filter.
  filterBtns[1].listeners.click[0]();
  wraps = groupWraps();
  assert.strictEqual(wraps.length, 2);
  assert.ok(wraps[0].classList.contains('expanded'), 'filtered view expands matching groups');
  // Toggle group 0 via its header button inside filtered view.
  wraps[0].children[0].listeners.click[0]();
  assert.ok(groupWraps()[0].classList.contains('collapsed') || wraps[0].classList.contains('collapsed'));
  // Expand C1 explicitly via filter-mode Expand All, then check 'all' view stays collapsed.
  byId.get('btn-expand-all').listeners.click[0]();
  filterBtns[0].listeners.click[0]();
  wraps = groupWraps();
  assert.ok(wraps[0].classList.contains('collapsed'), 'filter-view expand/collapse must not leak into all view');
  assert.ok(wraps[2].classList.contains('expanded'), 'failed group remains expanded in all view');
}
console.log('HTML_TREE_OK');
`
	tmpJS := filepath.Join(t.TempDir(), "tree_check.js")
	if err := os.WriteFile(tmpJS, []byte(driverJS), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("node", tmpJS).CombinedOutput()
	if err != nil || !strings.Contains(string(out), "HTML_TREE_OK") {
		t.Fatalf("HTML tree JS behavioral verification failed: err=%v out=%s", err, string(out))
	}
}

func jsonStringLiteral(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}
