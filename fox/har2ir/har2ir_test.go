package har2ir

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/eastsheen-dev/fox-runner/fox"
	"github.com/eastsheen-dev/fox-runner/fox/catalog"
	"github.com/eastsheen-dev/fox-runner/fox/internal/contracttest"
	"gopkg.in/yaml.v3"
)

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
