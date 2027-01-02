package har2ir

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/eastsheen-dev/fox-runner/fox"
	"github.com/eastsheen-dev/fox-runner/fox/catalog"
	"github.com/eastsheen-dev/fox-runner/fox/internal/contracttest"
	"github.com/eastsheen-dev/fox-runner/fox/internal/fsident"
	"github.com/eastsheen-dev/fox-runner/fox/internal/rootfile"
	"gopkg.in/yaml.v3"
)

func requireHarSchemaWriteSupport(t *testing.T) {
	t.Helper()
	if !rootfile.SupportsAtomicWrite {
		t.Skip("skipping --emit-schemas write test on Go < 1.25")
	}
}

func file(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	return p
}

func capture(entries ...string) string {
	return `{"log":{"creator":{"name":"Yaklang"},"entries":[` + strings.Join(entries, ",") + `],"version":"1.2"}}`
}
func convert(t *testing.T, raw string, opts Options) *IR {
	t.Helper()
	ir, err := Convert(strings.NewReader(raw), opts)
	if err != nil {
		t.Fatal(err)
	}
	return ir
}
func hint(t *testing.T, s Step, name string) FieldHint {
	t.Helper()
	for _, h := range s.FieldHints {
		if strings.EqualFold(h.Field, name) {
			return h
		}
	}
	t.Fatalf("missing hint for %s", name)
	return FieldHint{}
}
func assertDraft(t *testing.T, b []byte) {
	t.Helper()
	var doc any
	if yaml.Unmarshal(b, &doc) != nil {
		t.Fatal("draft is not YAML")
	}
	schema, n, e := contracttest.LoadSingleSchema("../../docs/fox-case.schema.json")
	if e != nil {
		t.Fatal(e)
	}
	raw, e := json.Marshal(doc)
	if e != nil || schema.ValidateBytes(n, raw) != nil {
		t.Fatal("draft schema mismatch")
	}
	name := file(t, t.TempDir(), "case.yaml", string(b))
	if _, e = fox.LoadTestCaseFile(name); e != nil {
		t.Fatal("draft failed to load")
	}
}

func TestYakitMultipartAndStandardHAR(t *testing.T) {
	const size = 1 << 20
	multi := `{"metaData":{"id":5,"duration":3250000},"request":{"method":"POST","url":"https://api.test/files","postData":{"mimeType":"multipart/form-data; boundary=sample","text":"--sample\r\nContent-Disposition: form-data; name=\"file\"; filename=\"photo.png\"\r\nContent-Type: image/png\r\n\r\n` + strings.Repeat(`\u00ff`, size) + `\r\n--sample\r\nContent-Disposition: form-data; name=\"b\"; filename=\"other.zip\"\r\nContent-Type: application/zip\r\n\r\nabc\r\n--sample--\r\n"}},"response":{"status":200,"content":{"mimeType":"image/png","text":"` + strings.Repeat("a", maxString*2) + `"}}}`
	first := `{"metaData":{"id":3,"duration":500000},"request":{"method":"GET","url":"https://api.test/start"}}`
	ir := convert(t, capture(multi, first), Options{})
	steps := ir.Flows[0].Steps
	if len(steps) != 2 || steps[0].Path != "/start" || steps[0].DurationMS != 0.5 || steps[1].DurationMS != 3.25 {
		t.Fatal("incorrect Yakit order or timing")
	}
	if got := steps[1].Uploads; len(got) != 2 || got[0] != (Upload{"file", "photo.png", "image/png", size}) || got[1].ByteSize != 3 {
		t.Fatal("incorrect multipart metadata")
	}
	if b, e := ir.Encode(true); e != nil || len(b) > 2048 {
		t.Fatal("binary data in IR")
	}
	draft, e := ir.Draft()
	if e != nil {
		t.Fatal(e)
	}
	assertDraft(t, draft)
	raw := capture(
		`{"startedDateTime":"2025-04-07T00:10:00Z","time":22.5,"request":{"method":"GET","url":"https://api.test/end"}}`,
		`{"startedDateTime":"2025-04-07T00:00:00Z","request":{"method":"GET","url":"https://api.test/start"}}`,
		`{"request":{"method":"OPTIONS","url":"https://api.test/start"}}`,
		`{"request":{"method":"GET","url":"https://api.test/static.CSS?x=1"}}`,
		`{"request":{"method":"GET","url":"https://ignore.test/home"}}`,
		`{"request":{"method":"GET","url":"https://other.test/also"}}`)
	ir = convert(t, raw, Options{SplitGap: time.Minute, IncludeHost: "api.test,ignore.test", ExcludeHost: "ignore.test"})
	if len(ir.Flows) != 2 || ir.TotalRequests != 6 || ir.Flows[1].Steps[0].DurationMS != 22.5 || ir.CoverageSummary.TotalUniqueEndpoints != 2 {
		t.Fatal("standard HAR order or filtering failed")
	}
}

func TestLineageAndForcedRedaction(t *testing.T) {
	phone := "13800" + "138000"
	pin := "123" + "456"
	tok := strings.Repeat("aB9x", 8)
	pass := "sample-only"
	mail := "private@example.test"
	uid := "81273468"
	payload, _ := json.Marshal(map[string]any{"tel": phone, "vcode": pin, "password": pass, "email": mail, "country_code": "86", "page_size": 20, "uuid": "01234567-89ab-4cde-abcd-000102030405", "ts": 1735689600000})
	res := base64.StdEncoding.EncodeToString([]byte(fmt.Sprintf(`{"data":{"base_info":{"uid":"%s"},"token":"%s","low":"ok","n":200,"success":true,"echo":"abcde"}}`, uid, tok)))
	first := fmt.Sprintf(`{"metaData":{"id":1,"updated_at":"2025-01-01T00:00:00Z"},"request":{"method":"POST","url":"https://api.test/login","headers":[{"name":"X-App","value":"fox"},{"name":"sec-fetch-mode","value":"cors"}],"postData":{"mimeType":"application/json","text":%q}},"response":{"status":200,"headers":[{"name":"Set-Cookie","value":"sid=%s; HttpOnly"}],"content":{"encoding":"base64","mimeType":"application/json","text":"%s"}}}`, payload, tok, res)
	encoded := base64.StdEncoding.EncodeToString([]byte(uid))
	second := fmt.Sprintf(`{"metaData":{"id":2},"request":{"method":"PUT","url":"https://api.test/users/%s?uid=%s&low=ok&n=200&success=true","headers":[{"name":"Authorization","value":"Bearer %s"},{"name":"X-Client-Account","value":"%s"},{"name":"Cookie","value":"sid=%s"},{"name":":authority","value":"api.test"},{"name":"X-App","value":"fox"}],"postData":{"mimeType":"application/json","text":"{\"user_id\":\"userXYZ\",\"sign\":\"%s\"}"}},"response":{"status":201,"content":{"mimeType":"application/json","text":"{\"data\":{\"id\":\"userXYZ\"}}"}}}`, uid, uid, tok, encoded, tok, strings.Repeat("Z", 32))
	raw := capture(second, first)
	if _, e := Convert(strings.NewReader(raw), Options{Redact: fox.RedactOff}); e == nil {
		t.Fatal("allowed off without consent")
	}
	for _, mode := range []fox.RedactMode{fox.RedactMask, fox.RedactStrict} {
		ir := convert(t, raw, Options{Redact: mode})
		a, b := ir.Flows[0].Steps[0], ir.Flows[0].Steps[1]
		if len(ir.CommonHeaders) != 1 || ir.CommonHeaders["X-App"] != "fox" || len(a.Headers) > 0 || len(b.Headers) != 2 {
			t.Fatal("noise or common header selection")
		}
		for field, origin := range map[string]string{"tel": "env_data", "password": "env_data", "email": "env_data", "vcode": "env_data", "country_code": "constant", "page_size": "constant", "ts": "client_dynamic", "uuid": "client_dynamic"} {
			if hint(t, a, "json."+field).Origin != origin {
				t.Errorf("wrong origin for %s", field)
			}
		}
		for field, enc := range map[string]string{"headers.X-Client-Account": "base64", "headers.Authorization": "bearer", "query.uid": "plain", "path[2]": "plain", "cookies.sid": "plain"} {
			h := hint(t, b, field)
			if h.Origin != "upstream_response" || h.FromStep == nil || *h.FromStep != 0 || h.Encoding != enc || h.Confidence != "high" {
				t.Errorf("bad upstream for %s", field)
			}
		}
		if hint(t, b, "cookies.sid").ManagedBy != "cookie_jar" || hint(t, b, "headers.X-Client-Account").FromExpr != "$.data.base_info.uid" || !hint(t, b, "json.user_id").UniquenessRisk || hint(t, b, "json.sign").Origin != "signature_or_opaque" {
			t.Fatal("cookie, selector, echo risk or opaque classification failed")
		}
		for _, field := range []string{"query.low", "query.n", "query.success"} {
			if hint(t, b, field).FromStep != nil {
				t.Error("spurious low entropy lineage")
			}
		}
		draft, e := ir.Draft()
		if e != nil {
			t.Fatal(e)
		}
		js, _ := ir.Encode(true)
		y, _ := ir.Encode(false)
		for _, secret := range []string{phone, mail, pin, pass, tok, encoded, uid} {
			for _, out := range [][]byte{js, y, draft} {
				if bytes.Contains(out, []byte(secret)) {
					t.Fatal("plaintext in generated artifact")
				}
			}
		}
		for _, frag := range []string{"# TODO(foxgen): confirm field origin", "extract:", "$s0_uid", "base64_encode", "Bearer $s0_token"} {
			if !bytes.Contains(draft, []byte(frag)) {
				t.Errorf("draft missing %s", frag)
			}
		}
		if bytes.Contains(draft, []byte("Set-Cookie")) {
			t.Error("manual cookie extract in draft")
		}
		assertDraft(t, draft)
		again := convert(t, raw, Options{Redact: mode})
		out, _ := again.Encode(true)
		if !bytes.Equal(js, out) {
			t.Error("IR was not deterministic")
		}
	}
}

func TestSemanticPollingAndSourcePriority(t *testing.T) {
	item := func(id int, path, body, response string) string {
		return fmt.Sprintf(`{"metaData":{"id":%d},"request":{"method":"POST","url":"https://api.test/%s","postData":{"mimeType":"application/json","text":%q}},"response":{"status":200,"content":{"mimeType":"application/json","text":%q}}}`, id, path, body, response)
	}
	raw := capture(item(1, "first", "{}", `{"uid":"valueA","old":"valueB"}`), item(2, "second", "{}", `{"other":"valueA","new":"valueB"}`), item(3, "poll", `{"uid":"valueA","key":"valueB"}`, "{}"), item(4, "poll", `{"key":"valueB","uid":"valueA"}`, "{}"), item(5, "poll", `{"key":"valueC","uid":"valueA"}`, "{}"))
	steps := convert(t, raw, Options{}).Flows[0].Steps
	if len(steps) != 4 || steps[2].Repeated != 2 || steps[2].Suggestion == "" {
		t.Fatal("semantic polling failed")
	}
	a, b := hint(t, steps[2], "json.uid"), hint(t, steps[2], "json.key")
	if a.FromStep == nil || *a.FromStep != 0 || b.FromStep == nil || *b.FromStep != 1 {
		t.Fatal("name or distance priority failed")
	}
}

func TestCatalogAndGeneratedRegistrations(t *testing.T) {
	dir := t.TempDir()
	file(t, dir, "go.mod", "module example.invalid/fixture\n\ngo 1.24\n")
	file(t, dir, "sample.go", `package testcase
import "github.com/eastsheen-dev/fox-runner/fox"
func NewScenario() *fox.TestCase {
 const endpoint="/write"
 return &fox.TestCase{Config:fox.NewConfig("Write").WithID("write_case"),
 TestSteps:[]fox.IStep{fox.NewStep("write").POST(endpoint),fox.NewStep("undo").AlwaysRun().DELETE("/undo").Validate().AssertEqual("status_code",200).AlwaysRun()}}
}
func NewHelper() *fox.TestCase{
 return &fox.TestCase{Config:fox.NewConfig("Helper").AsSubCase().WithID("helper_case"),
 TestSteps:[]fox.IStep{fox.NewStep("help").GET("/help").AlwaysRun()}}
}
`)
	file(t, dir, "case.yaml", `config: {name: flow, id: flow_case}
teststeps:
- request: {method: GET, url: /one}
- always_run: true
  request: {method: PUT, url: /two}
`)
	file(t, dir, "zz_register_gen.go", `package testcase
import "github.com/eastsheen-dev/fox-runner/fox"
func init(){fox.RegisterSubCaseE("fixture_login",nil);fox.RegisterSubCase("fixture_other",nil)}
`)
	p := file(t, dir, "fox.entrypoints.json", `{"interfaces":[{"interfaceId":"fixture_login","name":"Login","method":"POST","url_path":"/login","scriptEntry":{"path":"login.go","function":"Login"},"inputs":[{"name":"tel","sensitive":true,"required":true},{"name":"type","required":false}],"outputs":[{"name":"account","selector":"$.uid","sensitive":true}]},{"interfaceId":"read_case","name":"Read","method":"GET","url_path":"/read"}]}`)
	manifest, e := catalog.ScanEntrypoints(dir, catalog.CatalogOptions{})
	if e != nil {
		t.Fatal(e)
	}
	if len(manifest.Interfaces) != 3 {
		t.Fatal("expected 3 source cases")
	}
	for _, c := range manifest.Interfaces {
		if c.InterfaceID == "helper_case" && (!c.SubCase || c.Method != "GET" || c.URLPath != "/help") {
			t.Fatal("AlwaysRun broke subcase")
		}
		if c.InterfaceID == "write_case" && (len(c.Routes) != 2 || c.Routes[1].Path != "/undo" || c.Method != "POST") {
			t.Fatal("AlwaysRun broke routes")
		}
	}
	data, _ := manifest.MarshalCanonical()
	if bytes.Contains(data, []byte("Routes")) || bytes.Contains(data, []byte("/undo")) {
		t.Fatal("extended route metadata must not change manifest")
	}
	raw := capture(`{"request":{"method":"POST","url":"https://api.test/login"},"response":{"content":{"text":"{\"uid\":\"linked-user\"}"}}}`,
		`{"request":{"method":"GET","url":"https://api.test/read?uid=linked-user"}}`,
		`{"request":{"method":"DELETE","url":"https://api.test/undo"}}`,
		`{"request":{"method":"PUT","url":"https://api.test/two"}}`,
		`{"request":{"method":"POST","url":"https://api.test/new"}}`)
	fox.ReplaceSubCase("fixture_login", func() fox.ITestCase {
		return &fox.TestCase{Config: fox.NewConfig("helper").AsSubCase().ExportVars("account"), TestSteps: []fox.IStep{fox.NewStep("login").POST("/login")}}
	})
	for _, opts := range []Options{{Entrypoints: p}, {TestcaseDir: dir}} {
		ir := convert(t, raw, opts)
		steps := ir.Flows[0].Steps
		sub := steps[0].MatchedSubcase
		if sub == nil || sub.ID != "fixture_login" || strings.Join(sub.RequireVars, ",") != "tel" || strings.Join(sub.Exports, ",") != "account" {
			t.Fatal("bad subcase metadata")
		}
		if ir.CoverageSummary != (CoverageSummary{5, 1, 3, 1}) || strings.Join(ir.UncoveredEndpoints, ",") != "POST /new" {
			t.Fatalf("bad coverage %+v", ir.CoverageSummary)
		}
		for j, id := range []string{"read_case", "write_case", "flow_case"} {
			if strings.Join(steps[j+1].CoveredBy, ",") != id {
				t.Fatal("missing coverage")
			}
		}
		draft, e := ir.Draft()
		if e != nil {
			t.Fatal(e)
		}
		for _, part := range []string{"testcase: fixture_login", "export:", "$account"} {
			if !bytes.Contains(draft, []byte(part)) {
				t.Error("bad subcase draft")
			}
		}
		assertDraft(t, draft)
	}
}

func TestCSVAndCLI(t *testing.T) {
	dir := t.TempDir()
	in := file(t, dir, "case.csv", "\ufeff\"用例编号\",所属模块,用例名称,等级,前置条件,操作步骤,预期结果\nA,用户,Read,P1,ready,a|b,yes\nB,登录,write,P2,,,\nC,登录,other,P0,,,\nD,other,test,P1,,,\n")
	var out, errs bytes.Buffer
	if Main([]string{"csvslice", "--in", in, "--keyword", "READ,登录", "--priority", "P0,p1", "--format", "json"}, &out, &errs) != 0 {
		t.Fatal("csvslice failed")
	}
	var rows []row
	if json.Unmarshal(out.Bytes(), &rows) != nil || len(rows) != 2 || rows[0].ID != "A" || rows[1].ID != "C" {
		t.Fatal("CSV aliases or filters failed")
	}
	out.Reset()
	if Main([]string{"csvslice", "--in", in, "--limit", "1"}, &out, &errs) != 0 || !strings.Contains(out.String(), `a\|b`) || strings.Contains(out.String(), "write") {
		t.Fatal("Markdown or limit failed")
	}
	har := file(t, dir, "sample.har", capture(`{"request":{"method":"GET","url":"https://api.test/tasks"}}`))
	js, draft := filepath.Join(dir, "out.json"), filepath.Join(dir, "draft.yaml")
	if Main([]string{"har2ir", "--in", har, "--out", js, "--redact", "strict", "--emit-draft", draft}, &out, &errs) != 0 {
		t.Fatal("har2ir failed")
	}
	b, _ := os.ReadFile(js)
	if !json.Valid(b) {
		t.Error("missing JSON output")
	}
	b, _ = os.ReadFile(draft)
	assertDraft(t, b)
	if Main([]string{"har2ir", "--in", har, "--out", har}, &out, &errs) == 0 || Main([]string{"har2ir", "--in", har, "--redact", "off"}, &out, &errs) == 0 {
		t.Error("unsafe invocation allowed")
	}
}

func TestCompactFlow(t *testing.T) {
	// Expand each reference using only earlier step data. Check all fields,
	// including array replacements and changes to the origin of a value.
	var entries []string
	for i := range 90 {
		entries = append(entries, fmt.Sprintf(`{"time":%d,"request":{"method":"GET","url":"https://api.test/tasks?page=%d&id=%d"}}`, i, i, 9000+i))
	}
	ir := convert(t, capture(entries...), Options{})
	raw, e := ir.Encode(true)
	if e != nil || !bytes.Contains(raw, []byte("step_ref")) {
		t.Fatal("no step references")
	}
	var wire struct {
		Flows []struct {
			Steps []map[string]any
			Defs  []FieldHint `json:"hint_defs"`
		}
	}
	if json.Unmarshal(raw, &wire) != nil {
		t.Fatal("bad wire format")
	}
	flow := wire.Flows[0]
	for i, m := range flow.Steps {
		if ref, ok := m["step_ref"]; ok {
			var v map[string]any
			b, _ := json.Marshal(flow.Steps[int(ref.(float64))])
			_ = json.Unmarshal(b, &v)
			v["index"] = i
			v["duration_ms"] = m["duration_ms"]
			if set, ok := m["set"].(map[string]any); ok {
				for ptr, value := range set {
					var cur any = v
					parts := strings.Split(ptr, "/")[1:]
					for j, key := range parts {
						last := j == len(parts)-1
						switch a := cur.(type) {
						case map[string]any:
							if last {
								a[key] = value
							}
							cur = a[key]
						case []any:
							n, _ := strconv.Atoi(key)
							if last {
								a[n] = value
							}
							cur = a[n]
						}
					}
				}
			}
			m = v
			flow.Steps[i] = v
		}
		b, _ := json.Marshal(m)
		var got Step
		_ = json.Unmarshal(b, &got)
		for _, id := range m["hint_ids"].([]any) {
			got.FieldHints = append(got.FieldHints, flow.Defs[int(id.(float64))])
		}
		want := ir.Flows[0].Steps[i]
		var filtered []FieldHint
		for _, h := range want.FieldHints {
			if h.Origin != "constant" {
				filtered = append(filtered, h)
			}
		}
		want.FieldHints = filtered
		wb, _ := json.Marshal(want)
		gb, _ := json.Marshal(got)
		if !bytes.Equal(wb, gb) {
			t.Fatalf("lossy step %d", i)
		}
	}
}

func TestLongRoutesAndCredentialAliases(t *testing.T) {
	const pathA = "/api/get_detailed_shipping_information"
	const pathB = "/api/get_detailed_shipping_history"
	private := "abc" + "XYZ"
	raw := capture(
		fmt.Sprintf(`{"request":{"method":"POST","url":"https://api.test%s","postData":{"mimeType":"application/json","text":"{\"password\":{\"value\":\"%s\"}}"}}}`, pathA, private),
		fmt.Sprintf(`{"request":{"method":"POST","url":"https://api.test%s?note=%s"}}`, pathB, private),
		fmt.Sprintf(`{"request":{"method":"GET","url":"https://api.test/data/%s"}}`, private))
	ir := convert(t, raw, Options{})
	if ir.CoverageSummary.Uncovered != 3 || ir.Flows[0].Steps[0].Path != pathA || ir.Flows[0].Steps[1].Path != pathB {
		t.Fatal("distinct business routes collapsed")
	}
	out, _ := ir.Encode(true)
	draft, _ := ir.Draft()
	if bytes.Contains(out, []byte(private)) || bytes.Contains(draft, []byte(private)) {
		t.Fatal("credential escaped under another key")
	}
}

func TestMixedChronologyAndSmallUpload(t *testing.T) {
	raw := capture(
		`{"startedDateTime":"2025-01-03T00:00:00Z","metaData":{"id":1},"request":{"method":"GET","url":"https://api.test/latest"}}`,
		`{"metaData":{"id":2,"updated_at":"2025-01-02T00:00:00Z"},"request":{"method":"GET","url":"https://api.test/middle"}}`,
		`{"startedDateTime":"2025-01-01T00:00:00Z","metaData":{"id":3},"request":{"method":"POST","url":"https://api.test/first","postData":{"mimeType":"multipart/form-data; boundary=sample","text":"--sample\r\nContent-Disposition: form-data; name=\"data\"; filename=\"a.zip\"\r\nContent-Type: application/zip\r\n\r\n\u00fe\u00ff\r\n--sample--\r\n"}}}`,
		`{"request":{"method":"GET","url":"https://api.test/unknown"}}`)
	steps := convert(t, raw, Options{}).Flows[0].Steps
	for i, p := range []string{"/first", "/middle", "/latest", "/unknown"} {
		if steps[i].Path != p {
			t.Fatalf("incorrect sort at %d", i)
		}
	}
	if len(steps[0].Uploads) != 1 || steps[0].Uploads[0].ByteSize != 2 {
		t.Fatal("wrong octet count for short body")
	}
	for _, bad := range []string{"{}", raw + "{}", raw[:len(raw)-3]} {
		if _, e := Convert(strings.NewReader(bad), Options{}); e == nil {
			t.Error("malformed capture accepted")
		}
	}
}

func TestHar2IREmitSchemasAndDraftExecution(t *testing.T) {
	requireHarSchemaWriteSupport(t)
	dir := t.TempDir()
	secretVal := "secret_user_token_991122"
	respBody := fmt.Sprintf(`{"code":0,"data":{"uid":42,"token":%q,"tags":["vip"]}}`, secretVal)
	harPath := file(t, dir, "capture.har", capture(
		fmt.Sprintf(`{"request":{"method":"GET","url":"https://api.test/profile"},"response":{"status":200,"content":{"mimeType":"application/json","text":%q}}}`, respBody),
	))
	irOut := filepath.Join(dir, "flow.ir.json")
	draftOut := filepath.Join(dir, "cases", "profile.yaml")
	schemasOut := filepath.Join(dir, "cases", "schemas")
	if err := os.MkdirAll(filepath.Dir(draftOut), 0700); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	if code := Main([]string{
		"har2ir",
		"--in", harPath,
		"--out", irOut,
		"--emit-draft", draftOut,
		"--emit-schemas", schemasOut,
	}, &stdout, &stderr); code != 0 {
		t.Fatalf("foxgen har2ir failed with code %d: %s", code, stderr.String())
	}

	schemaFile := filepath.Join(schemasOut, "flow_1_step_1_get.schema.json")
	rawSchema, err := os.ReadFile(schemaFile)
	if err != nil {
		t.Fatalf("missing emitted schema file: %v", err)
	}
	if bytes.Contains(rawSchema, []byte(secretVal)) || bytes.Contains(rawSchema, []byte("vip")) || bytes.Contains(rawSchema, []byte("42")) {
		t.Fatalf("emitted schema leaked HAR response values:\n%s", string(rawSchema))
	}

	rawDraft, err := os.ReadFile(draftOut)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(rawDraft, []byte("schemas/flow_1_step_1_get.schema.json")) {
		t.Fatalf("draft did not wire relative schema_drift path:\n%s", string(rawDraft))
	}
	assertDraft(t, rawDraft)

	// Load and execute the generated draft against a drifted response to prove end-to-end drift detection.
	tc, err := fox.LoadTestCaseFile(draftOut)
	if err != nil {
		t.Fatal(err)
	}
	tc.GetConfig().SetBaseURL("https://api.test")
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		rec := &bytes.Buffer{}
		rec.WriteString(`{"code":0,"data":{"uid":"42_now_string","token":"other","tags":["vip"]}}`)
		return &http.Response{
			StatusCode: 200,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       ioNopCloser{rec},
			Request:    req,
		}, nil
	})}
	r := fox.NewRunner(nil).AllowWithoutEnv().WithWorkDir(filepath.Dir(draftOut)).WithOutput(&bytes.Buffer{}).WithHTTPClient(client).WithReportFormats(fox.ReportFormatNone)
	runErr := r.Run(tc)
	if fox.KindOf(runErr) != fox.ErrAssertion || !strings.Contains(runErr.Error(), "$.data.uid: type drift") {
		t.Fatalf("expected generated draft to catch $.data.uid type drift, got %v", runErr)
	}

	// Dynamic JSON key matching an observed credential + repeated polling response merge + symlink/collision protection.
	dynCred := "MyCustomSecret99"
	authReq := fmt.Sprintf(`{"password":%q}`, dynCred)
	poll1 := `{"status":"pending"}`
	poll2 := fmt.Sprintf(`{"status":"done","accounts":{%q:{"role":"admin"}}}`, dynCred)
	har2 := file(t, dir, "poll.har", capture(
		fmt.Sprintf(`{"metaData":{"id":1},"request":{"method":"POST","url":"https://api.test/auth","postData":{"mimeType":"application/json","text":%q}},"response":{"status":200,"content":{"mimeType":"application/json","text":"{\"ok\":true}"}}}`, authReq),
		fmt.Sprintf(`{"metaData":{"id":2},"request":{"method":"GET","url":"https://api.test/job"},"response":{"status":200,"content":{"mimeType":"application/json","text":%q}}}`, poll1),
		fmt.Sprintf(`{"metaData":{"id":3},"request":{"method":"GET","url":"https://api.test/job"},"response":{"status":200,"content":{"mimeType":"application/json","text":%q}}}`, poll2),
	))
	schemas2 := filepath.Join(dir, "schemas_poll")
	if code := Main([]string{"har2ir", "--in", har2, "--out", filepath.Join(dir, "poll.ir.json"), "--emit-schemas", schemas2}, &stdout, &stderr); code != 0 {
		t.Fatalf("poll har2ir failed: %d %s", code, stderr.String())
	}
	pollSchemaRaw, err := os.ReadFile(filepath.Join(schemas2, "flow_1_step_2_get.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(pollSchemaRaw, []byte(dynCred)) {
		t.Fatalf("HAR emitted schema leaked dynamic credential key %q:\n%s", dynCred, string(pollSchemaRaw))
	}
	if !bytes.Contains(pollSchemaRaw, []byte(`"values"`)) || !bytes.Contains(pollSchemaRaw, []byte(`"optional": true`)) {
		t.Fatalf("HAR emitted schema did not merge repeated polling responses or wildcard values:\n%s", string(pollSchemaRaw))
	}

	// Collision with input HAR path and symlink target inside schemasDir must both be rejected without overwriting!
	collideDir := filepath.Join(dir, "collide")
	if err := os.MkdirAll(collideDir, 0700); err != nil {
		t.Fatal(err)
	}
	inNamedLikeSchema := file(t, collideDir, "flow_1_step_1_get.schema.json", capture(
		`{"request":{"method":"GET","url":"https://api.test/x"},"response":{"status":200,"content":{"mimeType":"application/json","text":"{\"a\":1}"}}}`,
	))
	origHARBytes, _ := os.ReadFile(inNamedLikeSchema)
	if code := Main([]string{"har2ir", "--in", inNamedLikeSchema, "--out", filepath.Join(dir, "c.ir.json"), "--emit-schemas", collideDir}, &stdout, &stderr); code != 2 {
		t.Fatalf("expected exit 2 when emitted schema collides with --in, got %d", code)
	}
	afterCollide, _ := os.ReadFile(inNamedLikeSchema)
	if !bytes.Equal(origHARBytes, afterCollide) {
		t.Fatal("input HAR file was corrupted on schema collision")
	}

	symDir := filepath.Join(dir, "sym_schemas")
	if err := os.MkdirAll(symDir, 0700); err != nil {
		t.Fatal(err)
	}
	outsideFile := file(t, dir, "outside.txt", "KEEP_ME")
	if err := os.Symlink(outsideFile, filepath.Join(symDir, "flow_1_step_1_get.schema.json")); err == nil {
		if code := Main([]string{"har2ir", "--in", harPath, "--out", filepath.Join(dir, "s.ir.json"), "--emit-schemas", symDir}, &stdout, &stderr); code == 0 {
			t.Fatal("expected har2ir to reject symlink target inside --emit-schemas")
		}
		gotOutside, _ := os.ReadFile(outsideFile)
		if string(gotOutside) != "KEEP_ME" {
			t.Fatal("symlink target outside --emit-schemas was overwritten")
		}
	}
}

func TestHarEmitSchemasNoCredentialAcrossArtifacts(t *testing.T) {
	requireHarSchemaWriteSupport(t)
	dir := t.TempDir()
	const (
		dynCred   = "MyCustomSecret99"
		shortCred = "ap9"
	)
	authReq := fmt.Sprintf(`{"password":%q,"pin":%q}`, dynCred, shortCred)
	respWithCredKey := fmt.Sprintf(`{"accounts":{%q:{"role":"admin"},%q:{"role":"guest","token":"tok_abc123456789"}}}`, dynCred, shortCred)
	reqWithCredKey := fmt.Sprintf(`{%q:"val"}`, dynCred)
	harFile := file(t, dir, "cred.har", capture(
		fmt.Sprintf(`{"metaData":{"id":1},"request":{"method":"POST","url":"https://api.test/login","postData":{"mimeType":"application/json","text":%q}},"response":{"status":200,"content":{"mimeType":"application/json","text":"{\"ok\":true}"}}}`, authReq),
		fmt.Sprintf(`{"metaData":{"id":2},"request":{"method":"POST","url":"https://api.test/accounts","postData":{"mimeType":"application/json","text":%q}},"response":{"status":200,"content":{"mimeType":"application/json","text":%q}}}`, reqWithCredKey, respWithCredKey),
	))
	irJSON := filepath.Join(dir, "out.ir.json")
	irYAML := filepath.Join(dir, "out.ir.yaml")
	draftYAML := filepath.Join(dir, "draft.yaml")
	schemasDir := filepath.Join(dir, "schemas")

	var stdout, stderr bytes.Buffer
	if code := Main([]string{"har2ir", "--in", harFile, "--out", irJSON, "--emit-draft", draftYAML, "--emit-schemas", schemasDir}, &stdout, &stderr); code != 0 {
		t.Fatalf("har2ir json failed (%d): %s", code, stderr.String())
	}
	if code := Main([]string{"har2ir", "--in", harFile, "--out", irYAML}, &stdout, &stderr); code != 0 {
		t.Fatalf("har2ir yaml failed (%d): %s", code, stderr.String())
	}

	// Scan EVERY generated artifact (IR JSON, IR YAML, Draft YAML, all Schema files, stdout, stderr)
	// for both long credential `dynCred` and <4-char short credential `shortCred`.
	checkBytes := func(label string, b []byte) {
		for _, secret := range []string{dynCred, shortCred} {
			if bytes.Contains(b, []byte(secret)) {
				t.Fatalf("%s leaked credential %q:\n%s", label, secret, string(b))
			}
		}
	}
	checkBytes("stdout", stdout.Bytes())
	checkBytes("stderr", stderr.Bytes())
	for _, p := range []string{irJSON, irYAML, draftYAML, filepath.Join(schemasDir, "flow_1_step_1_post.schema.json"), filepath.Join(schemasDir, "flow_1_step_2_post.schema.json")} {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("read %s: %v", p, err)
		}
		checkBytes(filepath.Base(p), b)
	}
}

func TestHarSchemaInferenceLimitExceeded(t *testing.T) {
	requireHarSchemaWriteSupport(t)
	dir := t.TempDir()
	// Build a 66-deep JSON object exceeding maxSchemaDepth (64).
	deep := `"leaf"`
	for i := 0; i < 66; i++ {
		deep = `{"n":` + deep + `}`
	}
	harFile := file(t, dir, "deep.har", capture(
		fmt.Sprintf(`{"request":{"method":"GET","url":"https://api.test/deep"},"response":{"status":200,"content":{"mimeType":"application/json","text":%q}}}`, deep),
	))
	var stdout, stderr bytes.Buffer
	code := Main([]string{
		"har2ir", "--in", harFile,
		"--out", filepath.Join(dir, "deep.ir.json"),
		"--emit-draft", filepath.Join(dir, "deep.yaml"),
		"--emit-schemas", filepath.Join(dir, "schemas"),
	}, &stdout, &stderr)
	if code == 0 {
		t.Fatal("expected non-zero exit when JSON response exceeds schema depth limit under --emit-schemas")
	}
}

func TestHarCredentialOnlyAsMapKey(t *testing.T) {
	requireHarSchemaWriteSupport(t)
	dir := t.TempDir()
	// Credentials and PII appearing ONLY as JSON object keys (never as a field value)
	// alongside a downstream request referencing a nested field ("record0001") must
	// never leak into IR response_summary.fields, FieldHints.FromExpr, Draft extract, or Schema.
	const (
		respTokKey = "tok_abcdef987654"
		respSkKey  = "sk-onlykey123456"
		reqPatKey  = "ghp_reqkey1234567890"
		emailKey   = "secret.owner@example.test"
	)
	step1Resp := fmt.Sprintf(`{"accounts":{%q:{"id":"record0001"},%q:{"id":"record0002"},%q:{"active":true}}}`, respTokKey, respSkKey, emailKey)
	step2Req := fmt.Sprintf(`{"targetId":"record0001","keys":{%q:"enabled"}}`, reqPatKey)
	harFile := file(t, dir, "mapkey_only.har", capture(
		fmt.Sprintf(`{"metaData":{"id":1},"request":{"method":"GET","url":"https://api.test/accounts"},"response":{"status":200,"content":{"mimeType":"application/json","text":%q}}}`, step1Resp),
		fmt.Sprintf(`{"metaData":{"id":2},"request":{"method":"POST","url":"https://api.test/bind?id=record0001","postData":{"mimeType":"application/json","text":%q}},"response":{"status":200,"content":{"mimeType":"application/json","text":"{\"ok\":true}"}}}`, step2Req),
	))
	irJSON := filepath.Join(dir, "out.ir.json")
	irYAML := filepath.Join(dir, "out.ir.yaml")
	draftYAML := filepath.Join(dir, "draft.yaml")
	schemasDir := filepath.Join(dir, "nested", "sub", "schemas")

	var stdout, stderr bytes.Buffer
	if code := Main([]string{"har2ir", "--in", harFile, "--out", irJSON, "--emit-draft", draftYAML, "--emit-schemas", schemasDir}, &stdout, &stderr); code != 0 {
		t.Fatalf("har2ir json failed (%d): %s", code, stderr.String())
	}
	if code := Main([]string{"har2ir", "--in", harFile, "--out", irYAML}, &stdout, &stderr); code != 0 {
		t.Fatalf("har2ir yaml failed (%d): %s", code, stderr.String())
	}

	for _, artifact := range []string{
		irJSON,
		irYAML,
		draftYAML,
		filepath.Join(schemasDir, "flow_1_step_1_get.schema.json"),
		filepath.Join(schemasDir, "flow_1_step_2_post.schema.json"),
	} {
		raw, err := os.ReadFile(artifact)
		if err != nil {
			t.Fatalf("read %s: %v", artifact, err)
		}
		for _, secret := range []string{respTokKey, respSkKey, reqPatKey, emailKey} {
			if bytes.Contains(raw, []byte(secret)) {
				t.Fatalf("artifact %s leaked map-key credential %q:\n%s", filepath.Base(artifact), secret, string(raw))
			}
		}
	}
	draftBytes, _ := os.ReadFile(draftYAML)
	assertDraft(t, draftBytes)
}

func TestHarResponseHeaderCredentialAcrossArtifacts(t *testing.T) {
	// P0-2: Short credentials returned in non-cookie HAR response headers (X-API-Key,
	// Authorization) and identity fields (openid) that subsequently appear as plain-identifier
	// dynamic JSON keys must never leak into IR, Draft, or --emit-schemas baselines!
	dir := t.TempDir()
	const (
		respHdrKey = "violet"
		respBearer = "cobalt"
		openIDVal  = "jade_oid"
	)
	step1Resp := fmt.Sprintf(`{"openid":%q,"accounts":{%q:{"id":"rec1001"},%q:{"id":"rec1002"},%q:{"id":"rec1003"}}}`,
		openIDVal, respHdrKey, respBearer, openIDVal)
	step2Req := `{"ref":"rec1001"}`
	harFile := file(t, dir, "resphdr.har", capture(
		fmt.Sprintf(`{"metaData":{"id":1},"request":{"method":"POST","url":"https://api.test/session"},"response":{"status":200,"headers":[{"name":"X-API-Key","value":%q},{"name":"Authorization","value":"Bearer %s"}],"content":{"mimeType":"application/json","text":%q}}}`, respHdrKey, respBearer, step1Resp),
		fmt.Sprintf(`{"metaData":{"id":2},"request":{"method":"POST","url":"https://api.test/use?id=rec1001","postData":{"mimeType":"application/json","text":%q}},"response":{"status":200,"content":{"mimeType":"application/json","text":"{\"ok\":true}"}}}`, step2Req),
	))

	irJSON := filepath.Join(dir, "out.ir.json")
	irYAML := filepath.Join(dir, "out.ir.yaml")
	draftYAML := filepath.Join(dir, "draft.yaml")
	var stdout, stderr bytes.Buffer

	// Always verify IR + Draft on Go 1.24+; also verify --emit-schemas on Go 1.25+.
	args := []string{"har2ir", "--in", harFile, "--out", irJSON, "--emit-draft", draftYAML}
	schemasDir := filepath.Join(dir, "schemas")
	if rootfile.SupportsAtomicWrite {
		args = append(args, "--emit-schemas", schemasDir)
	}
	if code := Main(args, &stdout, &stderr); code != 0 {
		t.Fatalf("har2ir failed (%d): %s", code, stderr.String())
	}
	if code := Main([]string{"har2ir", "--in", harFile, "--out", irYAML}, &stdout, &stderr); code != 0 {
		t.Fatalf("har2ir yaml failed (%d): %s", code, stderr.String())
	}

	artifacts := []string{irJSON, irYAML, draftYAML}
	if rootfile.SupportsAtomicWrite {
		artifacts = append(artifacts,
			filepath.Join(schemasDir, "flow_1_step_1_post.schema.json"),
			filepath.Join(schemasDir, "flow_1_step_2_post.schema.json"),
		)
	}
	for _, p := range artifacts {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("read %s: %v", p, err)
		}
		for _, sec := range []string{respHdrKey, respBearer, openIDVal} {
			if bytes.Contains(raw, []byte(sec)) {
				t.Fatalf("artifact %s leaked response-header/openid secret %q:\n%s", filepath.Base(p), sec, string(raw))
			}
		}
	}
}

func TestHarCrossRecordIdentityMapKeysProtected(t *testing.T) {
	// Round 4 P0-03: Identity values (user_id, uid, login) returned in Exchange 1
	// and reused as plain-identifier JSON map keys in Exchange 2 must never leak
	// into IR response_summary.fields, Draft extract expressions, or emitted Schemas.
	dir := t.TempDir()
	const (
		uidVal    = "olive"
		userIDVal = "violet"
		loginVal  = "indigo"
	)
	ex1 := fmt.Sprintf(`{"user_id":%q,"uid":%q,"login":%q}`, userIDVal, uidVal, loginVal)
	ex2 := fmt.Sprintf(`{"profiles":{%q:{"active":true,"ref":"item9001"},%q:{"active":false},%q:{"active":true}}}`, userIDVal, uidVal, loginVal)
	ex3Req := `{"selected":"item9001"}`
	harFile := file(t, dir, "cross_id.har", capture(
		fmt.Sprintf(`{"metaData":{"id":1},"request":{"method":"GET","url":"https://api.test/me"},"response":{"status":200,"content":{"mimeType":"application/json","text":%q}}}`, ex1),
		fmt.Sprintf(`{"metaData":{"id":2},"request":{"method":"GET","url":"https://api.test/profiles"},"response":{"status":200,"content":{"mimeType":"application/json","text":%q}}}`, ex2),
		fmt.Sprintf(`{"metaData":{"id":3},"request":{"method":"POST","url":"https://api.test/select?ref=item9001","postData":{"mimeType":"application/json","text":%q}},"response":{"status":200,"content":{"mimeType":"application/json","text":"{\"ok\":true}"}}}`, ex3Req),
	))
	irJSON := filepath.Join(dir, "id.ir.json")
	irYAML := filepath.Join(dir, "id.ir.yaml")
	draftYAML := filepath.Join(dir, "id_draft.yaml")
	schemasDir := filepath.Join(dir, "schemas")
	var stdout, stderr bytes.Buffer

	args := []string{"har2ir", "--in", harFile, "--out", irJSON, "--emit-draft", draftYAML}
	if rootfile.SupportsAtomicWrite {
		args = append(args, "--emit-schemas", schemasDir)
	}
	if code := Main(args, &stdout, &stderr); code != 0 {
		t.Fatalf("har2ir failed (%d): %s", code, stderr.String())
	}
	if code := Main([]string{"har2ir", "--in", harFile, "--out", irYAML}, &stdout, &stderr); code != 0 {
		t.Fatalf("har2ir yaml failed (%d): %s", code, stderr.String())
	}

	artifacts := []string{irJSON, irYAML, draftYAML}
	if rootfile.SupportsAtomicWrite {
		artifacts = append(artifacts,
			filepath.Join(schemasDir, "flow_1_step_1_get.schema.json"),
			filepath.Join(schemasDir, "flow_1_step_2_get.schema.json"),
			filepath.Join(schemasDir, "flow_1_step_3_post.schema.json"),
		)
	}
	for _, p := range artifacts {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("read %s: %v", p, err)
		}
		for _, idSecret := range []string{uidVal, userIDVal, loginVal} {
			if bytes.Contains(raw, []byte(idSecret)) {
				t.Fatalf("artifact %s leaked cross-record identity value %q:\n%s", filepath.Base(p), idSecret, string(raw))
			}
		}
	}
}

func TestHarIdentityAcrossSplitFlows(t *testing.T) {
	// Round 5 P0-02: Identity values observed in Flow 1 must protect dynamic map
	// keys in Flow 2 even when --split-gap separates the exchanges into distinct flows.
	dir := t.TempDir()
	const splitIdentity = "violet"
	ex1 := fmt.Sprintf(`{"startedDateTime":"2026-01-01T00:00:00Z","time":10,"request":{"method":"GET","url":"https://api.test/me"},"response":{"status":200,"content":{"mimeType":"application/json","text":%q}}}`, fmt.Sprintf(`{"user_id":%q}`, splitIdentity))
	ex2 := fmt.Sprintf(`{"startedDateTime":"2026-01-01T01:00:00Z","time":10,"request":{"method":"GET","url":"https://api.test/profiles"},"response":{"status":200,"content":{"mimeType":"application/json","text":%q}}}`, fmt.Sprintf(`{"profiles":{%q:{"active":true}}}`, splitIdentity))
	harFile := file(t, dir, "split_id.har", capture(ex1, ex2))

	irJSON := filepath.Join(dir, "split.ir.json")
	draftYAML := filepath.Join(dir, "split_draft.yaml")
	schemasDir := filepath.Join(dir, "schemas")
	var stdout, stderr bytes.Buffer
	args := []string{"har2ir", "--in", harFile, "--out", irJSON, "--split-gap", "5m", "--emit-draft", draftYAML}
	if rootfile.SupportsAtomicWrite {
		args = append(args, "--emit-schemas", schemasDir)
	}
	if code := Main(args, &stdout, &stderr); code != 0 {
		t.Fatalf("har2ir split-gap failed (%d): %s", code, stderr.String())
	}

	var parsedIR IR
	rawIR, err := os.ReadFile(irJSON)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(rawIR, &parsedIR); err != nil {
		t.Fatal(err)
	}
	if len(parsedIR.Flows) != 2 {
		t.Fatalf("expected 2 split flows, got %d", len(parsedIR.Flows))
	}

	artifacts := []string{irJSON, draftYAML}
	if rootfile.SupportsAtomicWrite {
		artifacts = append(artifacts,
			filepath.Join(schemasDir, "flow_1_step_1_get.schema.json"),
			filepath.Join(schemasDir, "flow_2_step_1_get.schema.json"),
		)
	}
	for _, p := range artifacts {
		raw, rErr := os.ReadFile(p)
		if rErr != nil {
			t.Fatalf("read %s: %v", p, rErr)
		}
		if bytes.Contains(raw, []byte(splitIdentity)) {
			t.Fatalf("split-flow artifact %s leaked identity %q:\n%s", filepath.Base(p), splitIdentity, string(raw))
		}
	}
}

func TestHarIdentityFromPriorPollingResponse(t *testing.T) {
	// Round 5 P0-02: Identity values present only in an earlier polling response
	// that gets collapsed into a repeated polling step must still protect later
	// dynamic map keys across IR, Draft, and emitted Schemas.
	dir := t.TempDir()
	const pollIdentity = "olive"
	poll1 := fmt.Sprintf(`{"metaData":{"id":1},"request":{"method":"GET","url":"https://api.test/job"},"response":{"status":200,"content":{"mimeType":"application/json","text":%q}}}`, fmt.Sprintf(`{"status":"running","uid":%q}`, pollIdentity))
	poll2 := `{"metaData":{"id":2},"request":{"method":"GET","url":"https://api.test/job"},"response":{"status":200,"content":{"mimeType":"application/json","text":"{\"status\":\"done\"}"}}}`
	step2 := fmt.Sprintf(`{"metaData":{"id":3},"request":{"method":"GET","url":"https://api.test/result"},"response":{"status":200,"content":{"mimeType":"application/json","text":%q}}}`, fmt.Sprintf(`{"owners":{%q:{"ready":true}}}`, pollIdentity))
	harFile := file(t, dir, "poll_id.har", capture(poll1, poll2, step2))

	irJSON := filepath.Join(dir, "poll.ir.json")
	draftYAML := filepath.Join(dir, "poll_draft.yaml")
	schemasDir := filepath.Join(dir, "schemas")
	var stdout, stderr bytes.Buffer
	args := []string{"har2ir", "--in", harFile, "--out", irJSON, "--emit-draft", draftYAML}
	if rootfile.SupportsAtomicWrite {
		args = append(args, "--emit-schemas", schemasDir)
	}
	if code := Main(args, &stdout, &stderr); code != 0 {
		t.Fatalf("har2ir polling failed (%d): %s", code, stderr.String())
	}

	artifacts := []string{irJSON, draftYAML}
	if rootfile.SupportsAtomicWrite {
		artifacts = append(artifacts,
			filepath.Join(schemasDir, "flow_1_step_1_get.schema.json"),
			filepath.Join(schemasDir, "flow_1_step_2_get.schema.json"),
		)
	}
	for _, p := range artifacts {
		raw, rErr := os.ReadFile(p)
		if rErr != nil {
			t.Fatalf("read %s: %v", p, rErr)
		}
		if bytes.Contains(raw, []byte(pollIdentity)) {
			t.Fatalf("polling artifact %s leaked collapsed-response identity %q:\n%s", filepath.Base(p), pollIdentity, string(raw))
		}
	}
}

func TestHarEmitSchemasWithMatchedSubcase(t *testing.T) {
	requireHarSchemaWriteSupport(t)
	// Round 5 P1-09: When a captured step matches a registered SubCase via
	// --entrypoints, --emit-schemas must still emit its inferred schema baseline
	// file and annotate the generated `testcase:` step in the draft YAML.
	dir := t.TempDir()
	file(t, dir, "zz_register_gen.go", "package testcase\nimport \"github.com/eastsheen-dev/fox-runner/fox\"\nfunc init(){fox.RegisterSubCase(\"fixture_sub_login\",nil)}\n")
	epFile := file(t, dir, "fox.entrypoints.json", `{"interfaces":[{"interfaceId":"fixture_sub_login","name":"Login","method":"POST","url_path":"/login","scriptEntry":{"path":"login.go","function":"Login"},"outputs":[{"name":"account","selector":"$.account","sensitive":true}]}]}`)
	fox.ReplaceSubCase("fixture_sub_login", func() fox.ITestCase {
		return &fox.TestCase{
			Config:    fox.NewConfig("sub_login").AsSubCase().ExportVars("account"),
			TestSteps: []fox.IStep{fox.NewStep("login").POST("/login")},
		}
	})

	harFile := file(t, dir, "subcase_schema.har", capture(
		`{"metaData":{"id":1},"request":{"method":"POST","url":"https://api.test/login","postData":{"mimeType":"application/json","text":"{}"}},"response":{"status":200,"content":{"mimeType":"application/json","text":"{\"code\":0,\"account\":\"acc_99\"}"}}}`,
		`{"metaData":{"id":2},"request":{"method":"GET","url":"https://api.test/items"},"response":{"status":200,"content":{"mimeType":"application/json","text":"{\"code\":0,\"items\":[{\"id\":1}]}"}}}`,
	))
	irJSON := filepath.Join(dir, "sub.ir.json")
	draftYAML := filepath.Join(dir, "sub_draft.yaml")
	schemasDir := filepath.Join(dir, "schemas")
	var stdout, stderr bytes.Buffer
	if code := Main([]string{"har2ir", "--in", harFile, "--entrypoints", epFile, "--out", irJSON, "--emit-draft", draftYAML, "--emit-schemas", schemasDir}, &stdout, &stderr); code != 0 {
		t.Fatalf("har2ir subcase emit-schemas failed (%d): %s", code, stderr.String())
	}

	subSchemaPath := filepath.Join(schemasDir, "flow_1_step_1_post.schema.json")
	step2SchemaPath := filepath.Join(schemasDir, "flow_1_step_2_get.schema.json")
	for _, sp := range []string{subSchemaPath, step2SchemaPath} {
		raw, err := os.ReadFile(sp)
		if err != nil {
			t.Fatalf("expected schema file %s to be emitted: %v", filepath.Base(sp), err)
		}
		if _, err := fox.ParseResponseSchemaBytes(raw); err != nil {
			t.Fatalf("invalid emitted schema %s: %v", filepath.Base(sp), err)
		}
		if bytes.Contains(raw, []byte("acc_99")) {
			t.Fatalf("subcase schema leaked sensitive value: %s", string(raw))
		}
	}

	draftBytes, err := os.ReadFile(draftYAML)
	if err != nil {
		t.Fatal(err)
	}
	assertDraft(t, draftBytes)
	if !bytes.Contains(draftBytes, []byte("testcase: fixture_sub_login")) {
		t.Fatalf("expected testcase: fixture_sub_login in draft:\n%s", string(draftBytes))
	}
	if !bytes.Contains(draftBytes, []byte("flow_1_step_1_post.schema.json")) {
		t.Fatalf("expected TODO comment referencing emitted subcase schema in draft:\n%s", string(draftBytes))
	}
}

func TestHarDuplicateCookieAndAuthHeadersAndDanglingSymlinkCollision(t *testing.T) {
	// Round 6 P0-01 & P1-05:
	// 1. Overwritten duplicate-name cookies and duplicate request Authorization
	//    headers must all participate in credential/identity scrubbing across IR,
	//    Draft, and emitted Schemas.
	// 2. Dangling symlinks at --emit-draft or --out pointing to a not-yet-created
	//    schema file inside --emit-schemas must be rejected with exit code 2
	//    without overwriting or corrupting any schema file.
	dir := t.TempDir()
	const (
		firstCookieSec = "violet"
		secondCookie   = "cobalt"
		firstAuthSec   = "amberx"
		secondAuth     = "indigox"
	)
	body := fmt.Sprintf(`{"profiles":{%q:{"ok":true},%q:{"ok":true}}}`, firstCookieSec, firstAuthSec)
	entry := fmt.Sprintf(`{
		"metaData":{"id":1},
		"request":{
			"method":"GET",
			"url":"https://api.test/items",
			"headers":[
				{"name":"Authorization","value":"Bearer %s"},
				{"name":"Authorization","value":"Bearer %s"},
				{"name":"Cookie","value":"sid=%s"}
			],
			"cookies":[{"name":"sid","value":%q},{"name":"sid","value":%q}]
		},
		"response":{
			"status":200,
			"headers":[
				{"name":"Set-Cookie","value":"sid=%s; Path=/a"},
				{"name":"Set-Cookie","value":"sid=%s; Path=/"}
			],
			"content":{"mimeType":"application/json","text":%q}
		}
	}`, firstAuthSec, secondAuth, firstCookieSec, firstCookieSec, secondCookie, firstCookieSec, secondCookie, body)

	harFile := file(t, dir, "dup_cred.har", capture(entry))
	irJSON := filepath.Join(dir, "dup.ir.json")
	draftYAML := filepath.Join(dir, "dup_draft.yaml")
	schemasDir := filepath.Join(dir, "schemas")
	var stdout, stderr bytes.Buffer
	args := []string{"har2ir", "--in", harFile, "--out", irJSON, "--emit-draft", draftYAML}
	if rootfile.SupportsAtomicWrite {
		args = append(args, "--emit-schemas", schemasDir)
	}
	if code := Main(args, &stdout, &stderr); code != 0 {
		t.Fatalf("har2ir failed (%d): %s", code, stderr.String())
	}
	artifacts := []string{irJSON, draftYAML}
	if rootfile.SupportsAtomicWrite {
		artifacts = append(artifacts, filepath.Join(schemasDir, "flow_1_step_1_get.schema.json"))
	}
	for _, p := range artifacts {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		for _, sec := range []string{firstCookieSec, firstAuthSec} {
			if bytes.Contains(raw, []byte(sec)) {
				t.Fatalf("artifact %s leaked overwritten duplicate cookie/header secret %q:\n%s", filepath.Base(p), sec, string(raw))
			}
		}
	}

	// Dangling symlink collision check on Go 1.25+ where --emit-schemas writes files.
	if rootfile.SupportsAtomicWrite {
		colDir := t.TempDir()
		newSchemas := filepath.Join(colDir, "new_schemas")
		futureSchema := filepath.Join(newSchemas, "flow_1_step_1_get.schema.json")
		danglingDraft := filepath.Join(colDir, "dangling_draft.yaml")
		if err := os.Symlink(futureSchema, danglingDraft); err == nil {
			stdout.Reset()
			stderr.Reset()
			code := Main([]string{"har2ir", "--in", harFile, "--out", filepath.Join(colDir, "ok.ir.json"), "--emit-draft", danglingDraft, "--emit-schemas", newSchemas}, &stdout, &stderr)
			if code != 2 {
				t.Fatalf("expected exit code 2 for dangling symlink draft alias, got %d (%s)", code, stderr.String())
			}
			if _, sErr := os.Stat(futureSchema); !os.IsNotExist(sErr) {
				t.Fatalf("dangling symlink collision should abort before creating %s", futureSchema)
			}
		}
	}
}

func TestHarCrossRecordCompositeIdentityKeyProtected(t *testing.T) {
	// P0-04: Cross-record identity values (e.g. uid="violet" in Exchange 1) must
	// also protect composite JSON/request/response keys (e.g. "user_violet" in
	// Exchange 2 response and Exchange 3 request) across IR JSON, Draft YAML, and
	// emitted Schemas.
	dir := t.TempDir()
	const idVal = "violet"
	ex1 := fmt.Sprintf(`{"metaData":{"id":1},"request":{"method":"GET","url":"https://api.test/me"},"response":{"status":200,"content":{"mimeType":"application/json","text":%q}}}`, fmt.Sprintf(`{"uid":%q}`, idVal))
	ex2 := fmt.Sprintf(`{"metaData":{"id":2},"request":{"method":"GET","url":"https://api.test/profiles"},"response":{"status":200,"content":{"mimeType":"application/json","text":%q}}}`, fmt.Sprintf(`{"profiles":{"user_%s":{"ref":"item9001"}}}`, idVal))
	ex3Req := fmt.Sprintf(`{"user_%s":"item9001"}`, idVal)
	ex3 := fmt.Sprintf(`{"metaData":{"id":3},"request":{"method":"POST","url":"https://api.test/apply","postData":{"mimeType":"application/json","text":%q}},"response":{"status":200,"content":{"mimeType":"application/json","text":"{\"ok\":true}"}}}`, ex3Req)

	harFile := file(t, dir, "comp_id.har", capture(ex1, ex2, ex3))
	irJSON := filepath.Join(dir, "ir.json")
	draftYAML := filepath.Join(dir, "draft.yaml")
	schemasDir := filepath.Join(dir, "schemas")
	var stdout, stderr bytes.Buffer
	args := []string{"har2ir", "--redact", "strict", "--in", harFile, "--out", irJSON, "--emit-draft", draftYAML}
	if rootfile.SupportsAtomicWrite {
		args = append(args, "--emit-schemas", schemasDir)
	}
	if code := Main(args, &stdout, &stderr); code != 0 {
		t.Fatalf("har2ir composite identity failed (%d): %s", code, stderr.String())
	}

	artifacts := []string{irJSON, draftYAML}
	if rootfile.SupportsAtomicWrite {
		artifacts = append(artifacts,
			filepath.Join(schemasDir, "flow_1_step_1_get.schema.json"),
			filepath.Join(schemasDir, "flow_1_step_2_get.schema.json"),
			filepath.Join(schemasDir, "flow_1_step_3_post.schema.json"),
		)
	}
	for _, p := range artifacts {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(raw, []byte(idVal)) || bytes.Contains(raw, []byte("user_"+idVal)) {
			t.Fatalf("artifact %s leaked composite cross-record identity key:\n%s", filepath.Base(p), string(raw))
		}
	}
}

func TestHarLocationAndRefererCredentialHarvest(t *testing.T) {
	// T06 / P0-03: Credentials and identity values appearing only in Location,
	// Content-Location, Referer (filtered from emitted IR headers), or HAR
	// response.redirectURL must still be harvested so cross-record composite
	// JSON keys never leak into IR, Draft, or Schema files.
	dir := t.TempDir()
	const (
		locTok   = "violet"
		locUID   = "indigo"
		refTok   = "amberx"
		refUID   = "cobalt"
		redirTok = "crimson"
	)
	ex1 := fmt.Sprintf(`{
		"metaData":{"id":1},
		"request":{"method":"GET","url":"https://api.test/sso"},
		"response":{
			"status":302,
			"redirectURL":"https://api.test/cb?secret=%s",
			"headers":[{"name":"Location","value":"/landing?token=%s&uid=%s"}],
			"content":{"mimeType":"text/plain","text":""}
		}
	}`, redirTok, locTok, locUID)
	ex2 := fmt.Sprintf(`{
		"metaData":{"id":2},
		"request":{
			"method":"GET",
			"url":"https://api.test/dashboard",
			"headers":[{"name":"Referer","value":"https://api.test/landing?token=%s&uid=%s"}]
		},
		"response":{
			"status":200,
			"content":{"mimeType":"application/json","text":%q}
		}
	}`, refTok, refUID, fmt.Sprintf(`{"by_loc_tok":{"acct_%s":true},"by_loc_uid":{"user_%s":true},"by_ref_tok":{"acct_%s":true},"by_ref_uid":{"user_%s":true},"by_redir":{"acct_%s":true}}`, locTok, locUID, refTok, refUID, redirTok))

	harFile := file(t, dir, "loc_ref.har", capture(ex1, ex2))
	irYAML := filepath.Join(dir, "ir.yaml")
	draftYAML := filepath.Join(dir, "draft.yaml")
	schemasDir := filepath.Join(dir, "schemas")
	var stdout, stderr bytes.Buffer
	args := []string{"har2ir", "--redact", "strict", "--in", harFile, "--out", irYAML, "--emit-draft", draftYAML}
	if rootfile.SupportsAtomicWrite {
		args = append(args, "--emit-schemas", schemasDir)
	}
	if code := Main(args, &stdout, &stderr); code != 0 {
		t.Fatalf("har2ir failed (%d): %s", code, stderr.String())
	}
	artifacts := []string{irYAML, draftYAML}
	if rootfile.SupportsAtomicWrite {
		artifacts = append(artifacts, filepath.Join(schemasDir, "flow_1_step_2_get.schema.json"))
	}
	for _, p := range artifacts {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		for _, bad := range []string{locTok, locUID, refTok, refUID, redirTok} {
			if bytes.Contains(raw, []byte(bad)) {
				t.Fatalf("artifact %s leaked URL header secret/identity %q:\n%s", filepath.Base(p), bad, string(raw))
			}
		}
	}
}

func TestHarCompositeIdentityHeaderAndCookieKeys(t *testing.T) {
	// T07 / P0-03: Known identity values (e.g. uid="violet") appearing later in
	// composite request Header names, Cookie names, Set-Cookie names, upload
	// field/filenames, path segments, or constant values must be scrubbed across
	// IR, Draft, and Schema artifacts.
	dir := t.TempDir()
	const uid = "violet"
	ex1 := fmt.Sprintf(`{
		"metaData":{"id":1},
		"request":{"method":"GET","url":"https://api.test/me"},
		"response":{
			"status":200,
			"headers":[{"name":"Set-Cookie","value":"sess_%s=tok123456; Path=/"}],
			"content":{"mimeType":"application/json","text":%q}
		}
	}`, uid, fmt.Sprintf(`{"uid":%q}`, uid))
	ex2 := fmt.Sprintf(`{
		"metaData":{"id":2},
		"request":{
			"method":"POST",
			"url":"https://api.test/profiles/user_%s",
			"headers":[
				{"name":"X-User-%s","value":"active"},
				{"name":"Cookie","value":"sess_%s=tok123456"}
			],
			"postData":{
				"mimeType":"multipart/form-data; boundary=b1",
				"params":[
					{"name":"upload_%s","fileName":"report_%s.pdf","contentType":"application/pdf","value":"PDF"},
					{"name":"tag","value":"owner_%s"}
				]
			}
		},
		"response":{"status":200,"content":{"mimeType":"application/json","text":%q}}
	}`, uid, uid, uid, uid, uid, uid, fmt.Sprintf(`{"owner_%s":true}`, uid))

	harFile := file(t, dir, "comp_hdr_cookie.har", capture(ex1, ex2))
	irYAML := filepath.Join(dir, "ir.yaml")
	draftYAML := filepath.Join(dir, "draft.yaml")
	schemasDir := filepath.Join(dir, "schemas")
	var stdout, stderr bytes.Buffer
	args := []string{"har2ir", "--redact", "strict", "--in", harFile, "--out", irYAML, "--emit-draft", draftYAML}
	if rootfile.SupportsAtomicWrite {
		args = append(args, "--emit-schemas", schemasDir)
	}
	if code := Main(args, &stdout, &stderr); code != 0 {
		t.Fatalf("har2ir failed (%d): %s", code, stderr.String())
	}
	artifacts := []string{irYAML, draftYAML}
	if rootfile.SupportsAtomicWrite {
		artifacts = append(artifacts,
			filepath.Join(schemasDir, "flow_1_step_1_get.schema.json"),
			filepath.Join(schemasDir, "flow_1_step_2_post.schema.json"),
		)
	}
	for _, p := range artifacts {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(raw, []byte(uid)) {
			t.Fatalf("artifact %s leaked composite identity %q:\n%s", filepath.Base(p), uid, string(raw))
		}
	}
}

func TestHarOriginalQueryValuesPreserved(t *testing.T) {
	// T08 / P0-03: Repeated or semicolon-delimited raw URL query parameters
	// (e.g. ?uid=violet&uid=public;token=amberx) partially overwritten by HAR
	// request.queryString (or form postData.text vs postData.params) must still
	// be harvested so downstream composite keys never leak.
	dir := t.TempDir()
	const (
		rawUID  = "violet"
		rawTok  = "amberx"
		formUID = "cobalt"
	)
	ex1 := fmt.Sprintf(`{
		"metaData":{"id":1},
		"request":{
			"method":"POST",
			"url":"https://api.test/search?uid=%s&uid=public;token=%s",
			"queryString":[{"name":"uid","value":"public"}],
			"postData":{
				"mimeType":"application/x-www-form-urlencoded",
				"text":"account=%s&account=shared",
				"params":[{"name":"account","value":"shared"}]
			}
		},
		"response":{
			"status":200,
			"content":{"mimeType":"application/json","text":%q}
		}
	}`, rawUID, rawTok, formUID, fmt.Sprintf(`{"u1":{"user_%s":true},"u2":{"tok_%s":true},"u3":{"acct_%s":true}}`, rawUID, rawTok, formUID))

	harFile := file(t, dir, "orig_query.har", capture(ex1))
	irYAML := filepath.Join(dir, "ir.yaml")
	draftYAML := filepath.Join(dir, "draft.yaml")
	schemasDir := filepath.Join(dir, "schemas")
	var stdout, stderr bytes.Buffer
	args := []string{"har2ir", "--redact", "strict", "--in", harFile, "--out", irYAML, "--emit-draft", draftYAML}
	if rootfile.SupportsAtomicWrite {
		args = append(args, "--emit-schemas", schemasDir)
	}
	if code := Main(args, &stdout, &stderr); code != 0 {
		t.Fatalf("har2ir failed (%d): %s", code, stderr.String())
	}
	artifacts := []string{irYAML, draftYAML}
	if rootfile.SupportsAtomicWrite {
		artifacts = append(artifacts, filepath.Join(schemasDir, "flow_1_step_1_post.schema.json"))
	}
	for _, p := range artifacts {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		for _, bad := range []string{rawUID, rawTok, formUID} {
			if bytes.Contains(raw, []byte(bad)) {
				t.Fatalf("artifact %s leaked overwritten query/form secret %q:\n%s", filepath.Base(p), bad, string(raw))
			}
		}
	}
}

func TestHarOutputCaseInsensitiveAlias(t *testing.T) {
	// T15 / P1-03: Case-insensitive (and mixed-case non-existent directory)
	// output aliases between --out and --emit-draft must fail closed with exit
	// code 2 BEFORE publishing any partial schema or draft files.
	dir := t.TempDir()
	probeA := filepath.Join(dir, "probe_case")
	probeB := filepath.Join(dir, "PROBE_CASE")
	if err := os.WriteFile(probeA, []byte("1"), 0600); err != nil {
		t.Fatal(err)
	}
	i1, e1 := os.Lstat(probeA)
	i2, e2 := os.Lstat(probeB)
	_ = os.Remove(probeA)
	if e1 != nil || e2 != nil || !os.SameFile(i1, i2) {
		t.Skip("filesystem is case-sensitive")
	}

	ex := `{"metaData":{"id":1},"request":{"method":"GET","url":"https://api.test/ping"},"response":{"status":200,"content":{"mimeType":"application/json","text":"{\"ok\":true}"}}}`
	harFile := file(t, dir, "capture.har", capture(ex))

	for _, tc := range []struct {
		name  string
		out   string
		draft string
	}{
		{"same_dir_case_alias", filepath.Join(dir, "DRAFT.yaml"), filepath.Join(dir, "draft.yaml")},
		{"new_subdir_case_alias", filepath.Join(dir, "NewOut", "DRAFT.yaml"), filepath.Join(dir, "newout", "draft.yaml")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			schemasDir := filepath.Join(dir, "schemas_"+tc.name)
			var stdout, stderr bytes.Buffer
			args := []string{"har2ir", "--in", harFile, "--out", tc.out, "--emit-draft", tc.draft}
			if rootfile.SupportsAtomicWrite {
				args = append(args, "--emit-schemas", schemasDir)
			}
			code := Main(args, &stdout, &stderr)
			if code != 2 {
				t.Fatalf("expected exit code 2 for colliding --out/--emit-draft alias, got %d (stderr=%s)", code, stderr.String())
			}
			for _, checkPath := range []string{tc.out, tc.draft, schemasDir} {
				if _, statErr := os.Lstat(checkPath); !os.IsNotExist(statErr) {
					t.Fatalf("partial artifact %q must not be created on alias conflict", checkPath)
				}
			}
		})
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

type ioNopCloser struct{ *bytes.Buffer }

func (ioNopCloser) Close() error { return nil }

func TestHarMultipartDuplicateFieldsNestedJSONAndLinkHeaderSecrets(t *testing.T) {
	dir := t.TempDir()
	// Multipart payload with:
	// 1) Duplicate "password" fields where first is "violet" and second is "public_override";
	// 2) Non-sensitive "metadata" field carrying nested JSON with credential "cobalt" and identity "indigo";
	// 3) RFC 8288 Link response header carrying query token "amber" and userinfo "luser:lpass".
	mpBody := strings.Join([]string{
		"--bnd123",
		`Content-Disposition: form-data; name="password"`,
		"",
		"violet",
		"--bnd123",
		`Content-Disposition: form-data; name="password"`,
		"",
		"public_override",
		"--bnd123",
		`Content-Disposition: form-data; name="metadata"`,
		"",
		`{"api_key":"cobalt","uid":"indigo"}`,
		"--bnd123--",
		"",
	}, "\r\n")
	mpJSON, _ := json.Marshal(mpBody)

	ex1 := fmt.Sprintf(`{
		"metaData":{"id":1},
		"request":{
			"method":"POST",
			"url":"https://api.test/upload",
			"headers":[{"name":"Content-Type","value":"multipart/form-data; boundary=bnd123"}],
			"postData":{"mimeType":"multipart/form-data; boundary=bnd123","text":%s}
		},
		"response":{
			"status":200,
			"headers":[
				{"name":"Link","value":"</next?token=amber>; rel=\"next\", <//luser:lpass@api.test/v2>; rel=\"alternate\""}
			],
			"content":{"mimeType":"application/json","text":"{\"ok\":true}"}
		}
	}`, string(mpJSON))

	ex2 := `{
		"metaData":{"id":2},
		"request":{
			"method":"GET",
			"url":"https://api.test/summary",
			"headers":[{"name":"X-Acct-indigo","value":"trace"}]
		},
		"response":{
			"status":200,
			"content":{
				"mimeType":"application/json",
				"text":"{\"user_violet\":true,\"key_cobalt\":true,\"acct_indigo\":true,\"hop_amber\":true,\"usr_luser\":true,\"pwd_lpass\":true,\"safe_static\":1}"
			}
		}
	}`

	harFile := file(t, dir, "mp_link.har", capture(ex1, ex2))
	irOut := filepath.Join(dir, "ir.yaml")
	draftOut := filepath.Join(dir, "draft.yaml")
	schemasDir := filepath.Join(dir, "schemas")

	args := []string{"har2ir", "--in", harFile, "--out", irOut, "--redact", "strict", "--emit-draft", draftOut}
	if rootfile.SupportsAtomicWrite {
		args = append(args, "--emit-schemas", schemasDir)
	}
	var stdout, stderr bytes.Buffer
	if code := Main(args, &stdout, &stderr); code != 0 {
		t.Fatalf("foxgen har2ir failed with code %d: %s", code, stderr.String())
	}

	secrets := []string{"violet", "cobalt", "indigo", "amber", "luser", "lpass"}
	checkNoLeak := func(path string) {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, sec := range secrets {
			if bytes.Contains(raw, []byte(sec)) {
				t.Fatalf("artifact %s leaked secret %q:\n%s", filepath.Base(path), sec, string(raw))
			}
		}
	}
	checkNoLeak(irOut)
	checkNoLeak(draftOut)
	if rootfile.SupportsAtomicWrite {
		ents, err := os.ReadDir(schemasDir)
		if err != nil || len(ents) == 0 {
			t.Fatalf("expected emitted schemas in %s: err=%v count=%d", schemasDir, err, len(ents))
		}
		for _, ent := range ents {
			if !ent.IsDir() {
				checkNoLeak(filepath.Join(schemasDir, ent.Name()))
			}
		}
	}
}

func TestHarEncodedURLDelimitersAndUnicodeConflictZeroResidue(t *testing.T) {
	dir := t.TempDir()
	// FINAL-P0-01: Link fragment with %26/%3B and Location matrix path with %2F/%3B + short credential "123".
	ex1 := `{
		"startedDateTime":"2026-04-12T10:00:00Z",
		"time":5,
		"metaData":{"id":1},
		"request":{
			"method":"POST",
			"url":"https://api.test/auth;pin=123",
			"headers":[{"name":"Referer","value":"https://idp.test/cb#access_token=a%3BFRAGSEMI"}],
			"postData":{"mimeType":"text/plain","text":"RFC2046 preamble line\r\n--harb\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nHARMPPRE_SEC\r\n--harb--\r\n"}
		},
		"response":{
			"status":200,
			"redirectURL":"/next;token=a%2FPATHSLASH",
			"headers":[
				{"name":"Link","value":"</p#access_token=a%26FRAGAMP>; rel=next"},
				{"name":"Location","value":"/m;api_key=a%3BPATHSEMI"}
			],
			"content":{"mimeType":"application/xml","text":"<auth><password><![CDATA[HARXML_CDATA]]></password></auth>"}
		}
	}`
	ex2 := `{
		"startedDateTime":"2026-04-12T10:00:01Z",
		"time":5,
		"metaData":{"id":2},
		"request":{
			"method":"POST",
			"url":"https://api.test/upload",
			"headers":[{"name":"X-Pin-123","value":"trace"}],
			"postData":{
				"mimeType":"multipart/form-data",
				"params":[{"name":"file_123","fileName":"id_123.txt","contentType":"text/plain"}]
			}
		},
		"response":{
			"status":200,
			"content":{
				"mimeType":"application/json",
				"text":"{\"user_a&FRAGAMP\":true,\"user_a;FRAGSEMI\":true,\"user_a/PATHSLASH\":true,\"user_a;PATHSEMI\":true,\"user_123\":true,\"user_HARMPPRE_SEC\":true,\"user_HARXML_CDATA\":true,\"safe_col\":1}"
			}
		}
	}`

	harContent := capture(ex1, ex2)
	harFile := file(t, dir, "enc_delim.har", harContent)
	irJSON := filepath.Join(dir, "ir.json")
	draftOut := filepath.Join(dir, "draft.yaml")
	schemasDir := filepath.Join(dir, "schemas")

	args := []string{"har2ir", "--in", harFile, "--out", irJSON, "--redact", "strict", "--emit-draft", draftOut}
	if rootfile.SupportsAtomicWrite {
		args = append(args, "--emit-schemas", schemasDir)
	}
	var stdout, stderr bytes.Buffer
	if code := Main(args, &stdout, &stderr); code != 0 {
		t.Fatalf("foxgen har2ir failed with code %d: %s", code, stderr.String())
	}

	forbidden := []string{"FRAGAMP", "FRAGSEMI", "PATHSLASH", "PATHSEMI", "HARMPPRE_SEC", "HARXML_CDATA", "file_123", "id_123", "X-Pin-123", "x-pin-123", "user_123"}
	checkFile := func(p string) {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		s := string(raw)
		for _, needle := range forbidden {
			if strings.Contains(s, needle) {
				t.Fatalf("artifact %s leaked %q:\n%s", filepath.Base(p), needle, s)
			}
		}
	}
	checkFile(irJSON)
	checkFile(draftOut)
	if rootfile.SupportsAtomicWrite {
		ents, err := os.ReadDir(schemasDir)
		if err != nil || len(ents) == 0 {
			t.Fatalf("expected emitted schemas: err=%v count=%d", err, len(ents))
		}
		for _, ent := range ents {
			if !ent.IsDir() {
				checkFile(filepath.Join(schemasDir, ent.Name()))
			}
		}
	}

	// FINAL-P1-01: Greek Sigma Σ/a vs ς/A conflict on case-insensitive mounts must exit 2 with ZERO leftover directories.
	if fsident.DirTraits(dir).CaseInsensitive {
		cleanDir := t.TempDir()
		inHar := file(t, cleanDir, "a.har", harContent)
		outSigma := filepath.Join(cleanDir, "\u03a3", "a.yaml")
		draftFinalSigma := filepath.Join(cleanDir, "\u03c2", "A.yaml")
		schOut := filepath.Join(cleanDir, "out_schemas")
		stdout.Reset()
		stderr.Reset()
		code := Main([]string{"har2ir", "--in", inHar, "--out", outSigma, "--emit-draft", draftFinalSigma, "--emit-schemas", schOut}, &stdout, &stderr)
		if code != 2 {
			t.Fatalf("expected exit code 2 for Σ/a vs ς/A alias conflict, got %d (%s)", code, stderr.String())
		}
		remEnts, rErr := os.ReadDir(cleanDir)
		if rErr != nil {
			t.Fatal(rErr)
		}
		if len(remEnts) != 1 || remEnts[0].Name() != "a.har" {
			var names []string
			for _, e := range remEnts {
				names = append(names, e.Name())
			}
			t.Fatalf("expected zero residual files/directories besides a.har, found %v", names)
		}
	}
}

func TestHarSecondOrderQueryPlusDoubleEncodedAndXMLProcInst(t *testing.T) {
	dir := t.TempDir()
	harContent := `{
  "log": {
    "version": "1.2",
    "entries": [
      {
        "startedDateTime": "2026-04-12T10:00:00.000Z",
        "time": 10,
        "request": {
          "method": "POST",
          "url": "https://api.example.test/auth?access_token=eyJ+CREDMARK_HAR_QPLUS/xy%3D%3D",
          "httpVersion": "HTTP/1.1",
          "headers": [
            {"name": "Content-Type", "value": "application/xml"},
            {"name": "Referer", "value": "https://api.example.test/cb;token=c%252FCREDMARK_HAR_DBL"}
          ],
          "queryString": [],
          "cookies": [],
          "postData": {
            "mimeType": "application/xml",
            "text": "<auth><password><?pi CREDMARK_HAR_XMLPI?></password></auth>"
          }
        },
        "response": {
          "status": 200,
          "httpVersion": "HTTP/1.1",
          "headers": [{"name": "Content-Type", "value": "application/json"}],
          "cookies": [],
          "content": {"mimeType": "application/json", "text": "{\"ok\":true}"}
        }
      },
      {
        "startedDateTime": "2026-04-12T10:00:01.000Z",
        "time": 10,
        "request": {
          "method": "GET",
          "url": "https://api.example.test/profile",
          "httpVersion": "HTTP/1.1",
          "headers": [],
          "queryString": [],
          "cookies": []
        },
        "response": {
          "status": 200,
          "httpVersion": "HTTP/1.1",
          "headers": [{"name": "Content-Type", "value": "application/json"}],
          "cookies": [],
          "content": {
            "mimeType": "application/json",
            "text": "{\"user_eyJ+CREDMARK_HAR_QPLUS/xy==\":true,\"user_c/CREDMARK_HAR_DBL\":true,\"user_CREDMARK_HAR_XMLPI\":true}"
          }
        }
      }
    ]
  }
}`
	harPath := file(t, dir, "second_order.har", harContent)
	irJSON := filepath.Join(dir, "ir.json")
	draftOut := filepath.Join(dir, "draft.yaml")
	schemasDir := filepath.Join(dir, "schemas")

	args := []string{"har2ir", "--in", harPath, "--out", irJSON, "--redact", "strict", "--emit-draft", draftOut}
	if rootfile.SupportsAtomicWrite {
		args = append(args, "--emit-schemas", schemasDir)
	}
	var stdout, stderr bytes.Buffer
	if code := Main(args, &stdout, &stderr); code != 0 {
		t.Fatalf("foxgen har2ir failed (code=%d): %s", code, stderr.String())
	}
	checkNoLeak := func(p string) {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		s := string(raw)
		for _, needle := range []string{"CREDMARK_HAR_QPLUS", "CREDMARK_HAR_DBL", "CREDMARK_HAR_XMLPI"} {
			if strings.Contains(s, needle) {
				t.Fatalf("artifact %s leaked %q:\n%s", filepath.Base(p), needle, s)
			}
		}
	}
	checkNoLeak(irJSON)
	checkNoLeak(draftOut)
	if rootfile.SupportsAtomicWrite {
		ents, err := os.ReadDir(schemasDir)
		if err != nil || len(ents) == 0 {
			t.Fatalf("expected emitted schemas: err=%v count=%d", err, len(ents))
		}
		for _, ent := range ents {
			if !ent.IsDir() {
				checkNoLeak(filepath.Join(schemasDir, ent.Name()))
			}
		}
	}
}

func TestHarProtectedCrossRecordKeys(t *testing.T) {
	const tail = "--AA\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nCREDMARK_MP\r\n--AA--\r\n"
	const prefix = "--AA\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nCREDMARK_OLD\r\n"
	for _, tc := range []struct {
		name, query, mime, raw string
		reject                 bool
	}{
		{"mixed", "?access_token=a%ZZCREDMARK_URL%26b", "", "", false},
		{"sniffed", "", "text/plain", prefix + tail, false},
		{"stream", "", "text/plain", strings.Replace(prefix, "CREDMARK_OLD", strings.Repeat("x", 1024), 1) + tail, false},
		{"preamble", "", "multipart/form-data; boundary=AA", strings.Repeat("p", 16384) + "\r\n" + tail, false},
		{"cut", "", "multipart/form-data; boundary=AA", strings.TrimSuffix(tail, "\r\n--AA--\r\n"), true},
		{"malformed", "", "multipart/form-data; boundary=AA", "--AA\r\nbroken\r\n\r\nCREDMARK_MP\r\n--AA--\r\n", true},
		{"damagedDisposition", "", "text/plain", strings.Replace(tail, "Content-Disposition:", "bad", 1), true},
		{"missingDisposition", "", "text/plain", "--AA\r\nbroken\r\n\r\nCREDMARK_MP\r\n--AA--\r\n", true},
		{"streamCut", "", "text/plain", strings.Repeat(prefix, 15) + strings.TrimSuffix(tail, "\r\n--AA--\r\n"), true},
		{"mismatch", "", "multipart/form-data; boundary=other", tail, true},
		{"oversized", "", "text/plain", strings.Repeat("p", maxString+1) + "\r\n" + tail, true},
		{"largeField", "", "multipart/form-data; boundary=AA", strings.Replace(prefix, "CREDMARK_OLD", strings.Repeat("p", maxString+1), 1) + tail, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := t.TempDir()
			first := fmt.Sprintf(`{"request":{"method":"POST","url":"https://echo.invalid/start%s","postData":{"mimeType":%q,"text":%q}},"response":{"status":200}}`, tc.query, tc.mime, tc.raw)
			key := "user_CREDMARK_MP"
			if tc.query != "" {
				key = "user_a%ZZCREDMARK_URL&b"
			}
			echo := map[string]bool{key: true, "safe": true}
			if strings.Contains(tc.raw, "CREDMARK_OLD") {
				echo["user_CREDMARK_OLD"] = true
			}
			payload, _ := json.Marshal(echo)
			second := fmt.Sprintf(`{"request":{"method":"POST","url":"https://echo.invalid/next","postData":{"mimeType":"application/json","text":%q}},"response":{"status":200,"content":{"mimeType":"application/json","text":%q}}}`, payload, payload)
			in := file(t, d, "a.har", capture(first, second))
			out := filepath.Join(d, "out")
			args := []string{"har2ir", "--redact", "strict", "--in", in, "--out", filepath.Join(out, "ir.json"), "--emit-draft", filepath.Join(out, "draft.yaml")}
			if rootfile.SupportsAtomicWrite {
				args = append(args, "--emit-schemas", filepath.Join(out, "schemas"))
			}
			var log bytes.Buffer
			code := Main(args, &log, &log)
			if strings.Contains(log.String(), "CREDMARK") {
				t.Fatal("unsafe diagnostics")
			}
			if tc.reject {
				files, err := os.ReadDir(d)
				if code != 1 || err != nil || len(files) != 1 || files[0].Name() != "a.har" {
					t.Fatalf("incomplete input: code=%d entries=%d", code, len(files))
				}
				return
			}
			if code != 0 {
				t.Fatalf("conversion: %d %s", code, log.String())
			}
			count := 0
			err := filepath.Walk(out, func(path string, info os.FileInfo, err error) error {
				if err != nil || info.IsDir() {
					return err
				}
				b, e := os.ReadFile(path)
				if e != nil {
					return e
				}
				count++
				if bytes.Contains(b, []byte("CREDMARK")) {
					t.Errorf("unsafe %s", info.Name())
				}
				return nil
			})
			if err != nil || count < 2 || rootfile.SupportsAtomicWrite && count < 3 {
				t.Fatalf("incomplete output: %d %v", count, err)
			}
		})
	}
}

func TestHarR4FailClosedAndCompatibilityRegressions(t *testing.T) {
	runHAR := func(t *testing.T, har string, extraArgs ...string) (int, string, string) {
		t.Helper()
		d := t.TempDir()
		in := file(t, d, "in.har", har)
		outDir := filepath.Join(d, "out")
		args := []string{"har2ir", "--redact", "strict", "--in", in, "--out", filepath.Join(outDir, "ir.json"), "--emit-draft", filepath.Join(outDir, "draft.yaml")}
		if rootfile.SupportsAtomicWrite {
			args = append(args, "--emit-schemas", filepath.Join(outDir, "schemas"))
		}
		args = append(args, extraArgs...)
		var log bytes.Buffer
		code := Main(args, &log, &log)
		return code, outDir, log.String()
	}
	withEcho := func(firstEntry, secret string) string {
		payload, _ := json.Marshal(map[string]any{"user_" + secret: true, "safe_col": 1})
		second := fmt.Sprintf(`{"request":{"method":"POST","url":"https://echo.invalid/next","postData":{"mimeType":"application/json","text":%q}},"response":{"status":200,"content":{"mimeType":"application/json","text":%q}}}`, string(payload), string(payload))
		return capture(firstEntry, second)
	}

	// 1. Truncated multipart missing closing "--boundary--" right after second opening "--boundary\r\n"
	t.Run("missing_closing_after_second_open_boundary", func(t *testing.T) {
		e1 := `{"request":{"method":"POST","url":"https://echo.invalid/s","postData":{"mimeType":"multipart/form-data; boundary=AA","text":"--AA\r\nContent-Disposition: form-data; name=\"ok\"\r\n\r\n1\r\n--AA\r\n"}},"response":{"status":200}}`
		code, outDir, diag := runHAR(t, withEcho(e1, "CREDMARK_TRUNC"))
		if code == 0 || strings.Contains(diag, "CREDMARK") {
			t.Fatalf("expected reject without leak: code=%d diag=%s", code, diag)
		}
		if _, err := os.Stat(outDir); !os.IsNotExist(err) {
			t.Fatal("unexpected output directory on rejected truncated multipart")
		}
	})

	// 2. External forged JSON objects in postData.text / response.content.text must be rejected
	for _, tc := range []struct {
		name, entry string
	}{
		{"forged_req_object", `{"request":{"method":"POST","url":"https://echo.invalid/s","postData":{"mimeType":"application/json","text":{"password":"CREDMARK_FORGED"}}},"response":{"status":200}}`},
		{"forged_resp_object", `{"request":{"method":"GET","url":"https://echo.invalid/s"},"response":{"status":200,"content":{"mimeType":"application/json","text":{"access_token":"CREDMARK_FORGED"}}}}`},
		{"forged_parts_metadata", `{"request":{"method":"POST","url":"https://echo.invalid/s","postData":{"mimeType":"multipart/form-data; boundary=FORGED","text":{"Boundary":"FORGED","Oversized":false}}},"response":{"status":200}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, outDir, diag := runHAR(t, withEcho(tc.entry, "CREDMARK_FORGED"))
			if code == 0 || strings.Contains(diag, "CREDMARK") {
				t.Fatalf("%s: expected reject without leak, got code=%d", tc.name, code)
			}
			if _, err := os.Stat(outDir); !os.IsNotExist(err) {
				t.Fatalf("%s: unexpected output directory", tc.name)
			}
		})
	}

	// 3. Oversized SVG, mislabelled JSON/XML responses, and header Content-Type conflicts must be rejected
	for _, tc := range []struct {
		name, respMime, hdrCT, body string
	}{
		{"oversized_svg_xml", "image/svg+xml", "image/svg+xml", "<svg><desc>" + strings.Repeat("a", maxString) + "</desc><password>CREDMARK_OV</password></svg>"},
		{"oversized_octet_json", "application/octet-stream", "application/octet-stream", `{"pad":"` + strings.Repeat("a", maxString) + `","access_token":"CREDMARK_OV"}`},
		{"oversized_octet_vs_json_hdr", "application/octet-stream", "application/json", strings.Repeat("a", maxString+10)},
		{"oversized_png_json", "image/png", "image/png", `{"pad":"` + strings.Repeat("a", maxString) + `","access_token":"CREDMARK_OV"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e1 := fmt.Sprintf(`{"request":{"method":"GET","url":"https://echo.invalid/d"},"response":{"status":200,"headers":[{"name":"Content-Type","value":%q}],"content":{"mimeType":%q,"text":%q}}}`, tc.hdrCT, tc.respMime, tc.body)
			code, outDir, _ := runHAR(t, withEcho(e1, "CREDMARK_OV"))
			if code == 0 {
				t.Fatalf("%s: expected reject for oversized structured/conflicting response", tc.name)
			}
			if _, err := os.Stat(outDir); !os.IsNotExist(err) {
				t.Fatalf("%s: unexpected output directory", tc.name)
			}
		})
	}

	// 4. Invalid Base64 on non-multipart JSON request/response must fail closed
	for _, name := range []string{"req", "resp"} {
		t.Run("invalid_base64_"+name, func(t *testing.T) {
			bad := base64.StdEncoding.EncodeToString([]byte(`{"password":"CREDMARK_BZZ"}`)) + "!!!"
			var e1 string
			if name == "req" {
				e1 = fmt.Sprintf(`{"request":{"method":"POST","url":"https://echo.invalid/s","postData":{"mimeType":"application/json","encoding":"base64","text":%q}},"response":{"status":200}}`, bad)
			} else {
				e1 = fmt.Sprintf(`{"request":{"method":"GET","url":"https://echo.invalid/s"},"response":{"status":200,"content":{"mimeType":"application/json","encoding":"base64","text":%q}}}`, bad)
			}
			code, outDir, _ := runHAR(t, withEcho(e1, "CREDMARK_BZZ"))
			if code == 0 {
				t.Fatalf("invalid_base64_%s: expected reject", name)
			}
			if _, err := os.Stat(outDir); !os.IsNotExist(err) {
				t.Fatalf("invalid_base64_%s: unexpected output directory", name)
			}
		})
	}

	// 5. Normal JSON, Markdown dividers, SQL comments, exact 256 KiB string, WebKit boundary, excluded >256 KiB JS, and empty-MIME params must succeed cleanly
	t.Run("legitimate_json_text_exact256k_excluded_js_and_empty_mime_params", func(t *testing.T) {
		eCDN := fmt.Sprintf(`{"request":{"method":"GET","url":"https://cdn.thirdparty.invalid/bundle.js"},"response":{"status":200,"content":{"mimeType":"application/javascript","text":%q}}}`, strings.Repeat("var x=1;", 40000))
		eJSON1 := fmt.Sprintf(`{"request":{"method":"POST","url":"https://echo.invalid/j1","postData":{"mimeType":"application/json","text":%q}},"response":{"status":200}}`, `{"header":"Content-Disposition: attachment; filename=report.csv","flag":"--csv"}`)
		eJSON2 := fmt.Sprintf(`{"request":{"method":"POST","url":"https://echo.invalid/j2","postData":{"mimeType":"application/json","text":%q}},"response":{"status":200}}`, `{"mode":"form-data; charset=utf-8","cli":"--verbose"}`)
		eMD := fmt.Sprintf(`{"request":{"method":"POST","url":"https://echo.invalid/md","postData":{"mimeType":"text/plain","text":%q}},"response":{"status":200}}`, "Title\n---\nBody\n-----\nEnd\n")
		eSQL := fmt.Sprintf(`{"request":{"method":"POST","url":"https://echo.invalid/sql","postData":{"mimeType":"text/plain","text":%q}},"response":{"status":200}}`, "-- note: set Content-Disposition: inline\nSELECT 1;")
		e256K := fmt.Sprintf(`{"request":{"method":"POST","url":"https://echo.invalid/exact","postData":{"mimeType":"text/plain","text":%q}},"response":{"status":200}}`, strings.Repeat("a", maxString))
		eWebKit := fmt.Sprintf(`{"request":{"method":"POST","url":"https://echo.invalid/wk","postData":{"mimeType":"text/plain","text":%q}},"response":{"status":200}}`, "------WebKitFormBoundary7MA4YWxk\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nCREDMARK_WK\r\n------WebKitFormBoundary7MA4YWxk--\r\n")
		eEmptyMime := `{"request":{"method":"POST","url":"https://echo.invalid/emp","postData":{"mimeType":"","params":[{"name":"password","value":"CREDMARK_EMP"}]}},"response":{"status":200}}`
		echo, _ := json.Marshal(map[string]any{"user_CREDMARK_WK": true, "user_CREDMARK_EMP": true, "safe_col": 1})
		eFinal := fmt.Sprintf(`{"request":{"method":"POST","url":"https://echo.invalid/final","postData":{"mimeType":"application/json","text":%q}},"response":{"status":200,"content":{"mimeType":"application/json","text":%q}}}`, string(echo), string(echo))

		code, outDir, diag := runHAR(t, capture(eCDN, eJSON1, eJSON2, eMD, eSQL, e256K, eWebKit, eEmptyMime, eFinal), "--include-host", "echo.invalid")
		if code != 0 {
			t.Fatalf("expected clean conversion, got code=%d diag=%s", code, diag)
		}
		err := filepath.Walk(outDir, func(p string, info os.FileInfo, err error) error {
			if err != nil || info.IsDir() {
				return err
			}
			b, rErr := os.ReadFile(p)
			if rErr != nil {
				return rErr
			}
			if bytes.Contains(b, []byte("CREDMARK")) {
				t.Errorf("artifact %s leaked CREDMARK:\n%s", filepath.Base(p), string(b))
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	})
}

// P0-01: multipart HTTP response bodies are pre-parsed into harText.parts
// (leaving Text.raw empty). Their sensitive and identity fields must still be
// harvested so that later records echoing them never leak plaintext.
func TestHarMultipartResponseSecretAndIdentityHarvest(t *testing.T) {
	runHAR := func(t *testing.T, har string) (int, string, string) {
		t.Helper()
		d := t.TempDir()
		in := file(t, d, "in.har", har)
		outDir := filepath.Join(d, "out")
		args := []string{"har2ir", "--redact", "strict", "--in", in, "--out", filepath.Join(outDir, "ir.json"), "--emit-draft", filepath.Join(outDir, "draft.yaml")}
		if rootfile.SupportsAtomicWrite {
			args = append(args, "--emit-schemas", filepath.Join(outDir, "schemas"))
		}
		var log bytes.Buffer
		code := Main(args, &log, &log)
		return code, outDir, log.String()
	}
	respEntry := func(path, mimeType, encoding, text string) string {
		content := map[string]any{"mimeType": mimeType, "text": text}
		if encoding != "" {
			content["encoding"] = encoding
		}
		c, _ := json.Marshal(content)
		return fmt.Sprintf(`{"request":{"method":"GET","url":"https://echo.invalid%s"},"response":{"status":200,"content":%s}}`, path, c)
	}
	// Downstream record echoes every secret as a JSON key in both the request
	// body and the response body.
	withEcho := func(first string, secrets ...string) string {
		m := map[string]any{"safe_ok": 1}
		for _, s := range secrets {
			m["user_"+s] = true
		}
		payload, _ := json.Marshal(m)
		second := fmt.Sprintf(`{"request":{"method":"POST","url":"https://echo.invalid/next","postData":{"mimeType":"application/json","text":%q}},"response":{"status":200,"content":{"mimeType":"application/json","text":%q}}}`, string(payload), string(payload))
		return capture(first, second)
	}
	part := func(name, value string) string {
		return "--AA\r\nContent-Disposition: form-data; name=\"" + name + "\"\r\n\r\n" + value + "\r\n"
	}
	const closing = "--AA--\r\n"
	assertClean := func(t *testing.T, code int, outDir, diag string) {
		t.Helper()
		if code != 0 {
			t.Fatalf("expected clean conversion, got code=%d diag=%s", code, diag)
		}
		if strings.Contains(diag, "CREDMARK") {
			t.Fatalf("diagnostics leaked CREDMARK: %s", diag)
		}
		sawSafe := false
		sawSchema := false
		err := filepath.Walk(outDir, func(p string, info os.FileInfo, err error) error {
			if err != nil || info.IsDir() {
				return err
			}
			b, rErr := os.ReadFile(p)
			if rErr != nil {
				return rErr
			}
			if bytes.Contains(b, []byte("CREDMARK")) {
				t.Errorf("artifact %s leaked CREDMARK:\n%s", filepath.Base(p), string(b))
			}
			if filepath.Base(p) == "ir.json" && bytes.Contains(b, []byte("safe_ok")) {
				sawSafe = true
			}
			if strings.HasSuffix(p, ".schema.json") {
				sawSchema = true
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if !sawSafe {
			t.Error("ir.json lost the non-sensitive safe_ok field")
		}
		for _, name := range []string{"ir.json", "draft.yaml"} {
			if _, err := os.Stat(filepath.Join(outDir, name)); err != nil {
				t.Errorf("missing artifact %s: %v", name, err)
			}
		}
		if rootfile.SupportsAtomicWrite && !sawSchema {
			t.Error("expected --emit-schemas baselines")
		}
	}
	assertRejected := func(t *testing.T, code int, outDir, diag string) {
		t.Helper()
		if code != 1 {
			t.Fatalf("expected exit code 1, got code=%d diag=%s", code, diag)
		}
		if strings.Contains(diag, "CREDMARK") {
			t.Fatalf("diagnostics leaked CREDMARK: %s", diag)
		}
		if _, err := os.Stat(outDir); !os.IsNotExist(err) {
			t.Fatalf("unexpected output directory on rejected input: %v", err)
		}
	}

	t.Run("small_84b_response", func(t *testing.T) {
		body := part("password", "CREDMARK_RESP_SM") + closing
		if len(body) > 100 {
			t.Fatalf("fixture too large: %d", len(body))
		}
		code, outDir, diag := runHAR(t, withEcho(respEntry("/sm", "multipart/form-data; boundary=AA", "", body), "CREDMARK_RESP_SM"))
		assertClean(t, code, outDir, diag)
	})

	t.Run("streaming_1600b_repeated_and_nested", func(t *testing.T) {
		body := part("password", "CREDMARK_RESP_OLD") +
			part("padding", strings.Repeat("p", 1400)) +
			part("password", "ordinary_later_value") +
			part("info", `{"access_token":"CREDMARK_RESP_NTOK","user_id":"CREDMARK_RESP_UID"}`) +
			closing
		if len(body) < 1600 {
			t.Fatalf("fixture too small: %d", len(body))
		}
		for _, mt := range []string{"multipart/form-data; boundary=AA", "text/plain"} {
			t.Run(strings.ReplaceAll(strings.TrimSuffix(strings.Fields(mt)[0], ";"), "/", "_"), func(t *testing.T) {
				code, outDir, diag := runHAR(t, withEcho(respEntry("/stream", mt, "", body), "CREDMARK_RESP_OLD", "CREDMARK_RESP_NTOK", "CREDMARK_RESP_UID"))
				assertClean(t, code, outDir, diag)
			})
		}
	})

	t.Run("large_binary_attachment_plus_secret", func(t *testing.T) {
		bin := make([]byte, 300<<10)
		for i := range bin {
			bin[i] = byte(i*7 + 3)
		}
		body := "--AA\r\nContent-Disposition: form-data; name=\"file\"; filename=\"blob.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n" +
			string(bin) + "\r\n" + part("password", "CREDMARK_RESP_BIG") + closing
		code, outDir, diag := runHAR(t, withEcho(respEntry("/big", "multipart/form-data; boundary=AA", "", body), "CREDMARK_RESP_BIG"))
		assertClean(t, code, outDir, diag)
	})

	t.Run("preamble_and_base64_response", func(t *testing.T) {
		raw := "This is the RFC 2046 preamble.\r\n" + part("password", "CREDMARK_RESP_PRE") + closing + "epilogue\r\n"
		for _, tc := range []struct{ name, encoding, text string }{
			{"plain", "", raw},
			{"base64", "base64", base64.StdEncoding.EncodeToString([]byte(raw))},
		} {
			t.Run(tc.name, func(t *testing.T) {
				code, outDir, diag := runHAR(t, withEcho(respEntry("/pre", "multipart/form-data; boundary=AA", tc.encoding, tc.text), "CREDMARK_RESP_PRE"))
				assertClean(t, code, outDir, diag)
			})
		}
	})

	t.Run("fail_closed_malformed_responses", func(t *testing.T) {
		for _, tc := range []struct{ name, mimeType, text string }{
			{"truncated_no_closing", "multipart/form-data; boundary=AA", part("password", "CREDMARK_RESP_TR")},
			{"second_open_then_eof", "multipart/form-data; boundary=AA", part("ok", "1") + "--AA\r\n"},
			{"boundary_mismatch", "multipart/form-data; boundary=BB", part("password", "CREDMARK_RESP_MM") + closing},
			{"preamble_truncated", "multipart/form-data; boundary=AA", "preamble\r\n" + part("password", "CREDMARK_RESP_PT")},
			{"oversized_text_field", "multipart/form-data; boundary=AA", part("password", "CREDMARK_RESP_OV"+strings.Repeat("x", maxString+16)) + closing},
		} {
			t.Run(tc.name, func(t *testing.T) {
				code, outDir, diag := runHAR(t, withEcho(respEntry("/bad", tc.mimeType, "", tc.text), "CREDMARK_RESP_TR", "CREDMARK_RESP_MM", "CREDMARK_RESP_PT", "CREDMARK_RESP_OV"))
				assertRejected(t, code, outDir, diag)
			})
		}
	})

	t.Run("html_doc_with_multipart_example_not_rejected", func(t *testing.T) {
		html := "<html><body><pre>\n--AA\nContent-Disposition: form-data; name=\"password\"\n\nexample\n</pre></body></html>"
		code, outDir, diag := runHAR(t, withEcho(respEntry("/doc", "text/html", "", html)))
		assertClean(t, code, outDir, diag)
	})
}
