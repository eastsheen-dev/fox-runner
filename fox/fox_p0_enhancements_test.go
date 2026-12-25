package fox_test

import (
	"bytes"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"unicode/utf8"

	"github.com/eastsheen-dev/fox-runner/fox"
	"github.com/eastsheen-dev/fox-runner/fox/catalog"
)

const mockBaseURL = "https://mock.example.invalid"

func handlerHTTPClient(h http.HandlerFunc) *http.Client {
	return &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			resp := rec.Result()
			resp.Request = req
			return resp, nil
		}),
	}
}

func TestFoxP01TemplateFuncVarArgsAndCryptoEncoding(t *testing.T) {
	t.Setenv("FOX_TEST_HMAC_SECRET", "top-secret-key")

	root := t.TempDir()
	filesDir := filepath.Join(root, "data", "files")
	if err := os.MkdirAll(filesDir, 0o755); err != nil {
		t.Fatal(err)
	}
	tinyBin := []byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a, 0x01, 0x02}
	if err := os.WriteFile(filepath.Join(filesDir, "tiny.png"), tinyBin, 0o644); err != nil {
		t.Fatal(err)
	}
	cfgDir := filepath.Join(root, "config", "sit")
	if err := os.MkdirAll(cfgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "data.json"), []byte(`{"accounts":{"vip":{"tel":"13800009999"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	subModuleDir := filepath.Join(root, "event")
	if err := os.MkdirAll(subModuleDir, 0o755); err != nil {
		t.Fatal(err)
	}

	var received map[string]any
	var gotSignHeader string
	client := handlerHTTPClient(func(w http.ResponseWriter, r *http.Request) {
		gotSignHeader = r.Header.Get("X-Sign-Upper")
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &received)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"code":0}`))
	})

	tc := &fox.TestCase{
		Config: fox.NewConfig("p01-crypto-funcs").
			SetBaseURL(mockBaseURL).
			WithDataFile("config/{env}/data.json").
			WithVariables(map[string]any{
				"tier":    "vip",
				"tel":     "${JSON($.accounts.${tier}.tel)}",
				"ts":      "1700000000",
				"rawText": "hello fox",
				"b64Text": "${base64_encode($rawText)}",
				"urlRaw":  "a b+c=1",
				"urlEnc":  "${url_encode($urlRaw)}",
			}),
		TestSteps: []fox.IStep{
			fox.NewStep("verify-crypto-and-encoding-funcs").
				POST("/sign").
				WithHeader("X-Sign-Upper", "${upper(${md5($tel, ':', $ts)})}").
				WithJSON(map[string]any{
					"tel":          "$tel",
					"md5":          "${md5($tel, $ts)}",
					"md5WithSpace": "${md5($tel, \" : \", $ts)}",
					"sha1":         "${sha1($tel, $ts)}",
					"sha256":       "${sha256($tel, $ts)}",
					"hmac":         "${hmac_sha256(${ENV(FOX_TEST_HMAC_SECRET)}, $tel)}",
					"b64":          "$b64Text",
					"b64Padded":    "${base64_encode(\" hello \")}",
					"b64Decoded":   "${base64_decode($b64Text)}",
					"fileB64":      "${file_base64(data/files/tiny.png)}",
					"urlEnc":       "$urlEnc",
					"urlDec":       "${url_decode($urlEnc)}",
					"lower":        "${lower(AbCdEf)}",
				}).
				Validate().
				AssertEqual("status_code", 200),
		},
	}

	// Execute from nested subModuleDir to verify Scheme A upward resolution for file_base64 and data.json.
	err := fox.NewRunner(nil).
		WithHTTPClient(client).
		WithEnv("sit").
		WithWorkDir(subModuleDir).
		WithOutput(io.Discard).
		Run(tc)
	if err != nil {
		t.Fatalf("run failed: %v", err)
	}

	wantTel := "13800009999"
	if received["tel"] != wantTel {
		t.Fatalf("dynamic JSONPath tel = %v, want %q", received["tel"], wantTel)
	}
	md5Colon := md5.Sum([]byte(wantTel + ":1700000000"))
	if wantUpper := strings.ToUpper(hex.EncodeToString(md5Colon[:])); gotSignHeader != wantUpper {
		t.Fatalf("nested upper(md5(...)) header = %q, want %q", gotSignHeader, wantUpper)
	}
	md5Concat := md5.Sum([]byte(wantTel + "1700000000"))
	if received["md5"] != hex.EncodeToString(md5Concat[:]) {
		t.Fatalf("md5 mismatch: %v", received["md5"])
	}
	md5Spaced := md5.Sum([]byte(wantTel + " : 1700000000"))
	if received["md5WithSpace"] != hex.EncodeToString(md5Spaced[:]) {
		t.Fatalf("quoted whitespace arg md5 mismatch: got %v, want %s", received["md5WithSpace"], hex.EncodeToString(md5Spaced[:]))
	}
	if received["b64Padded"] != base64.StdEncoding.EncodeToString([]byte(" hello ")) {
		t.Fatalf("quoted whitespace base64 mismatch: got %v", received["b64Padded"])
	}
	sha1Concat := sha1.Sum([]byte(wantTel + "1700000000"))
	if received["sha1"] != hex.EncodeToString(sha1Concat[:]) {
		t.Fatalf("sha1 mismatch: %v", received["sha1"])
	}
	sha256Concat := sha256.Sum256([]byte(wantTel + "1700000000"))
	if received["sha256"] != hex.EncodeToString(sha256Concat[:]) {
		t.Fatalf("sha256 mismatch: %v", received["sha256"])
	}
	mac := hmac.New(sha256.New, []byte("top-secret-key"))
	_, _ = mac.Write([]byte(wantTel))
	if received["hmac"] != hex.EncodeToString(mac.Sum(nil)) {
		t.Fatalf("hmac_sha256 mismatch: %v", received["hmac"])
	}
	if received["b64Decoded"] != "hello fox" {
		t.Fatalf("base64 roundtrip mismatch: %v", received["b64Decoded"])
	}
	if received["fileB64"] != base64.StdEncoding.EncodeToString(tinyBin) {
		t.Fatalf("file_base64 mismatch: %v", received["fileB64"])
	}
	if received["urlDec"] != "a b+c=1" {
		t.Fatalf("url_encode/decode mismatch: %v", received["urlDec"])
	}
	if received["lower"] != "abcdef" {
		t.Fatalf("lower mismatch: %v", received["lower"])
	}

	// Undefined variable inside function argument must fail explicitly.
	badTC := &fox.TestCase{
		Config: fox.NewConfig("bad-func-arg").SetBaseURL(mockBaseURL),
		TestSteps: []fox.IStep{
			fox.NewStep("bad").GET("/sign").WithHeader("X-Sign", "${md5($missingSecret)}"),
		},
	}
	if err := fox.NewRunner(nil).WithHTTPClient(client).AllowWithoutEnv().WithOutput(io.Discard).Run(badTC); err == nil {
		t.Fatalf("expected error for undefined variable inside function argument")
	}

	// Verify catalog static scan recognizes $externalSecret inside ${md5($externalSecret, $localTs)}
	// and excludes internal variables extracted via WithCookie / WithHeader.
	scanDir := t.TempDir()
	goCaseSrc := `package sample
import "github.com/eastsheen-dev/fox-runner/fox"
func NewSignedCase() *fox.TestCase {
	return &fox.TestCase{
		Config: fox.NewConfig("Signed_Case").WithVariables(map[string]any{"localTs": "123"}),
		TestSteps: []fox.IStep{
			fox.NewStep("s1").POST("/a").
				WithHeader("X-Sign", "${upper(${md5($externalSecret, $localTs)})}").
				Extract().
				WithCookie("SID", "cookieSid").
				WithHeader("X-Req", "reqHdr"),
			fox.NewStep("s2").POST("/b").
				WithCookie("SID", "$cookieSid").
				WithHeader("X-Echo", "$reqHdr"),
		},
	}
}
`
	if err := os.WriteFile(filepath.Join(scanDir, "signed_case.go"), []byte(goCaseSrc), 0o644); err != nil {
		t.Fatal(err)
	}
	manifest, err := catalog.ScanEntrypoints(scanDir, catalog.CatalogOptions{DefaultEnvs: []string{"sit"}})
	if err != nil {
		t.Fatalf("ScanEntrypoints: %v", err)
	}
	if len(manifest.Interfaces) != 1 {
		t.Fatalf("expected 1 interface, got %d", len(manifest.Interfaces))
	}
	inputs := manifest.Interfaces[0].Inputs
	if len(inputs) != 1 || inputs[0].Name != "externalSecret" || !inputs[0].Sensitive {
		t.Fatalf("unexpected scanned inputs: %+v", inputs)
	}
}

func TestFoxP02FormMultipartUploadAndJSONArrayOverrides(t *testing.T) {
	root := t.TempDir()
	cfgDir := filepath.Join(root, "config", "sit")
	filesDir := filepath.Join(root, "data", "files")
	if err := os.MkdirAll(cfgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filesDir, 0o755); err != nil {
		t.Fatal(err)
	}
	pngBytes := []byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a, 0xff, 0xd8, 0x00, 0x7f}
	jpgBytes := []byte{0xff, 0xd8, 0xff, 0xe0, 'J', 'F', 'I', 'F', 0x00}
	if err := os.WriteFile(filepath.Join(filesDir, "sample.png"), pngBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(filesDir, "extra.jpg"), jpgBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	// Static order template with array fields to test WithJSONField array index overrides.
	orderTpl := `{
  "data": {
    "order_id": "",
    "order_sn": "static-sn",
    "detail_list": [
      {"id": "static-id", "name": "static-name", "quantity": 10.5}
    ],
    "created_at": 100,
    "channel_tag": 1,
    "image_id_list": ["old-1", "old-2"]
  },
  "echo": "123456"
}`
	if err := os.WriteFile(filepath.Join(root, "data", "order_save.json"), []byte(orderTpl), 0o644); err != nil {
		t.Fatal(err)
	}

	var savedOrderPayload map[string]any
	client := handlerHTTPClient(func(w http.ResponseWriter, r *http.Request) {
		// Global device header from config.json must always be preserved.
		if r.Header.Get("X-Device-ID") != "device-sit-001" {
			http.Error(w, "missing X-Device-ID", http.StatusBadRequest)
			return
		}
		switch r.URL.Path {
		case "/form_login":
			if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
				http.Error(w, "bad form content-type: "+r.Header.Get("Content-Type"), http.StatusBadRequest)
				return
			}
			if err := r.ParseForm(); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			if r.PostForm.Get("grant_type") != "sms" || len(r.PostForm["scopes"]) != 2 {
				http.Error(w, "unexpected form fields", http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"code":0,"data":{"token":"tok-order-001","sku_id":"sku-9988"}}`))

		case "/shop/app/upload_img":
			ct := r.Header.Get("Content-Type")
			if !strings.HasPrefix(ct, "multipart/form-data; boundary=") {
				http.Error(w, "expected multipart/form-data override, got "+ct, http.StatusBadRequest)
				return
			}
			if err := r.ParseMultipartForm(8 << 20); err != nil {
				http.Error(w, "parse multipart: "+err.Error(), http.StatusBadRequest)
				return
			}
			if r.MultipartForm.Value["biz_type"][0] != "order" {
				http.Error(w, "missing biz_type form field", http.StatusBadRequest)
				return
			}
			f1Headers := r.MultipartForm.File["image1"]
			if len(f1Headers) != 1 || f1Headers[0].Filename != "sample.png" || f1Headers[0].Header.Get("Content-Type") != "image/png" {
				http.Error(w, "unexpected image1 header", http.StatusBadRequest)
				return
			}
			f1, _ := f1Headers[0].Open()
			gotBytes, _ := io.ReadAll(f1)
			_ = f1.Close()
			if !bytes.Equal(gotBytes, pngBytes) {
				http.Error(w, "image1 binary mismatch", http.StatusBadRequest)
				return
			}
			// Multi-file under same field "gallery"
			gal := r.MultipartForm.File["gallery"]
			if len(gal) != 2 || gal[0].Header.Get("Content-Type") != "image/png" || gal[1].Header.Get("Content-Type") != "image/jpeg" {
				http.Error(w, "unexpected gallery multi-files", http.StatusBadRequest)
				return
			}
			// In-memory 0-byte file part
			emptyPart := r.MultipartForm.File["empty_part"]
			if len(emptyPart) != 1 || emptyPart[0].Size != 0 || emptyPart[0].Header.Get("Content-Type") != "application/octet-stream" {
				http.Error(w, "unexpected empty_part", http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"code":0,"data":{"img_id":"img-32-uuid-001","size":12}}`))

		case "/shop/app/save_user_order":
			if r.Header.Get("Content-Type") != "application/json" {
				http.Error(w, "expected application/json, got "+r.Header.Get("Content-Type"), http.StatusBadRequest)
				return
			}
			raw, _ := io.ReadAll(r.Body)
			dec := json.NewDecoder(bytes.NewReader(raw))
			dec.UseNumber()
			_ = dec.Decode(&savedOrderPayload)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"code":0,"data":{"saved":true}}`))
		default:
			http.NotFound(w, r)
		}
	})

	// Note: config.json intentionally sets "Content-Type": "application/json" to verify
	// that WithForm and WithUpload override it automatically!
	cfgJSON := `{"base_url":"` + mockBaseURL + `","headers":{"Content-Type":"application/json","X-Device-ID":"device-sit-001"}}`
	if err := os.WriteFile(filepath.Join(cfgDir, "config.json"), []byte(cfgJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	reportDir := t.TempDir()
	tc := &fox.TestCase{
		Config: fox.NewConfig("p02-upload-and-order-flow").
			WithConfigFile("config/{env}/config.json").
			WithVariables(map[string]any{"imgAssetPath": "data/files/sample.png"}),
		TestSteps: []fox.IStep{
			fox.NewStep("1.form-urlencoded").
				POST("/form_login").
				WithForm(map[string]any{
					"grant_type": "sms",
					"scopes":     []string{"read", "write"},
				}).
				Extract().
				WithJSONPath("$.data.token", "authToken").
				WithJSONPath("$.data.sku_id", "skuId").
				Validate().
				AssertEqual("status_code", 200),

			fox.NewStep("2.multipart-image-upload").
				POST("/shop/app/upload_img").
				WithHeader("X-Auth-Token", "$authToken").
				WithFormField("biz_type", "order").
				WithUpload(map[string]string{"image1": "$imgAssetPath"}).
				WithUploadFile("gallery", "data/files/sample.png").
				WithUploadFile("gallery", "data/files/extra.jpg").
				WithUploadBytes("empty_part", "zero.bin", "application/octet-stream", []byte{}).
				Extract().
				WithJSONPath("$.data.img_id", "imgId").
				Validate().
				AssertEqual("status_code", 200).
				AssertEqual("body.code", 0).
				AssertGreaterThan("body.data.size", 0),

			fox.NewStep("3.save-order-with-array-index-overrides").
				POST("/shop/app/save_user_order").
				WithHeader("X-Auth-Token", "$authToken").
				WithJSONFile("data/order_save.json").
				WithJSONField("data.order_sn", "").
				WithJSONField("data.detail_list[0].id", "$skuId").
				WithJSONField("data.detail_list[0].name", "示例商品").
				WithJSONField("data.detail_list[0].quantity", 256).
				WithJSONField("data.image_id_list", []any{"$imgId"}).
				Validate().
				AssertEqual("status_code", 200).
				AssertEqual("body.code", 0),
		},
	}

	subPkgDir := filepath.Join(root, "event")
	if err := os.MkdirAll(subPkgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	runner := fox.NewRunner(nil).
		WithHTTPClient(client).
		WithEnv("sit").
		WithWorkDir(subPkgDir).
		WithReportDir(reportDir).
		WithOutput(io.Discard)
	if err := runner.Run(tc); err != nil {
		t.Fatalf("upload & order flow failed: %v", err)
	}

	// Verify array index override results on step 3 payload.
	dataObj, _ := savedOrderPayload["data"].(map[string]any)
	details, _ := dataObj["detail_list"].([]any)
	if len(details) != 1 {
		t.Fatalf("expected 1 detail item, got %v", details)
	}
	d0, _ := details[0].(map[string]any)
	if d0["id"] != "sku-9988" || d0["name"] != "示例商品" || d0["quantity"] != json.Number("256") {
		t.Fatalf("unexpected detail_list[0]: %+v", d0)
	}
	imgs, _ := dataObj["image_id_list"].([]any)
	if len(imgs) != 1 || imgs[0] != "img-32-uuid-001" {
		t.Fatalf("unexpected image_id_list: %+v", imgs)
	}

	// Verify reports are clean UTF-8 without binary replacement chars, and pass safe-report/v1 schema.
	rep := runner.LastReport()
	uploadReqBody := rep.Cases[0].Steps[1].Request.Body
	if !utf8.ValidString(uploadReqBody) || strings.ContainsRune(uploadReqBody, '\ufffd') {
		t.Fatalf("upload request report body contains invalid/garbled UTF-8: %q", uploadReqBody)
	}
	if !strings.Contains(uploadReqBody, `filename="sample.png"`) || !strings.Contains(uploadReqBody, `content-type="image/png"`) {
		t.Fatalf("upload request summary missing file metadata: %s", uploadReqBody)
	}
	safeRaw, err := os.ReadFile(rep.ArtifactPath(reportDir, ".safe-report.json"))
	if err != nil {
		t.Fatal(err)
	}
	assertValidSafeReportV1(t, safeRaw)
	htmlRaw, err := os.ReadFile(rep.ArtifactPath(reportDir, ".html"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(htmlRaw), "image1=@data/files/sample.png;type=image/png") {
		t.Fatalf("HTML report missing multipartCurl -F metadata")
	}

	// Mutual exclusion: combining WithJSON and WithUpload must return an error.
	conflictTC := &fox.TestCase{
		Config: fox.NewConfig("conflict").SetBaseURL(mockBaseURL),
		TestSteps: []fox.IStep{
			fox.NewStep("bad").POST("/shop/app/upload_img").
				WithJSON(map[string]any{"a": 1}).
				WithUploadBytes("file", "a.png", "image/png", pngBytes),
		},
	}
	if err := fox.NewRunner(nil).WithHTTPClient(client).AllowWithoutEnv().WithOutput(io.Discard).Run(conflictTC); err == nil {
		t.Fatalf("expected mutual exclusion error when combining WithJSON and WithUpload")
	}
}

func TestFoxP03NumericAndStringAssertionsStrictMode(t *testing.T) {
	client := handlerHTTPClient(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"int_val": 42,
			"float_val": 19.95,
			"str_num": "19.95",
			"url": "https://cdn.example.com/img/order_01.png",
			"tags": ["shop", "order"],
			"meta": {"owner": "qa"}
		}`))
	})

	passTC := &fox.TestCase{
		Config: fox.NewConfig("p03-pass").
			SetBaseURL(mockBaseURL).
			WithVariables(map[string]any{"minScore": 40}),
		TestSteps: []fox.IStep{
			fox.NewStep("assertions").
				GET("/metrics").
				Validate().
				AssertGreaterThan("body.int_val", "$minScore").
				AssertGreaterOrEqual("body.int_val", 42).
				AssertLessThan("body.float_val", 20).
				AssertLessOrEqual("body.float_val", 19.95).
				AssertLengthGreaterOrEqual("body.tags", 2).
				AssertLengthLessOrEqual("body.tags", 2).
				AssertStartsWith("body.url", "https://cdn.").
				AssertEndsWith("body.url", ".png").
				AssertContains("body.meta", "owner").
				AssertNotContains("body.tags", "deprecated").
				AssertNotContains("body.url", "http://"),
		},
	}
	if err := fox.NewRunner(nil).WithHTTPClient(client).AllowWithoutEnv().WithOutput(io.Discard).Run(passTC); err != nil {
		t.Fatalf("expected P0-3 positive assertions to pass, got: %v", err)
	}

	// Strict numeric mode: string "19.95" MUST fail numeric comparison (> 10).
	strictFailTC := &fox.TestCase{
		Config: fox.NewConfig("p03-strict-string-number").SetBaseURL(mockBaseURL),
		TestSteps: []fox.IStep{
			fox.NewStep("strict-num").
				GET("/metrics").
				Validate().
				AssertGreaterThan("body.str_num", 10),
		},
	}
	if err := fox.NewRunner(nil).WithHTTPClient(client).AllowWithoutEnv().WithOutput(io.Discard).Run(strictFailTC); err == nil {
		t.Fatalf("strict numeric mode must reject string actual value in AssertGreaterThan")
	}

	// Unsupported type for not_contains (number actual) must fail rather than false-positive pass.
	badNotContainsTC := &fox.TestCase{
		Config: fox.NewConfig("p03-not-contains-type").SetBaseURL(mockBaseURL),
		TestSteps: []fox.IStep{
			fox.NewStep("bad-nc").
				GET("/metrics").
				Validate().
				AssertNotContains("body.int_val", "err"),
		},
	}
	if err := fox.NewRunner(nil).WithHTTPClient(client).AllowWithoutEnv().WithOutput(io.Discard).Run(badNotContainsTC); err == nil {
		t.Fatalf("AssertNotContains on numeric value must fail")
	}
}

func TestFoxP04SessionCookieJarAndIsolation(t *testing.T) {
	var loginSeq int32
	client := handlerHTTPClient(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/login":
			n := atomic.AddInt32(&loginSeq, 1)
			sid := "sid-1"
			if n == 2 {
				sid = "sid-2"
			}
			http.SetCookie(w, &http.Cookie{Name: "SESSIONID", Value: sid, Path: "/"})
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "/whoami":
			var sid, theme, stepOnly string
			if c, err := r.Cookie("SESSIONID"); err == nil {
				sid = c.Value
			}
			if c, err := r.Cookie("theme"); err == nil {
				theme = c.Value
			}
			if c, err := r.Cookie("step_flag"); err == nil {
				stepOnly = c.Value
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"sid":       sid,
				"theme":     theme,
				"step_flag": stepOnly,
			})
		default:
			http.NotFound(w, r)
		}
	})

	loginSub := &fox.TestCase{
		Config: fox.NewConfig("cookie-login-sub").AsSubCase(),
		TestSteps: []fox.IStep{
			fox.NewStep("do-login").
				POST("/login").
				Validate().
				AssertExists("cookies.SESSIONID").
				AssertStartsWith("cookies.SESSIONID", "sid-"),
		},
	}

	case1 := &fox.TestCase{
		Config: fox.NewConfig("cookie-case-1").
			SetBaseURL(mockBaseURL).
			WithCookie("theme", "dark"),
		TestSteps: []fox.IStep{
			fox.NewStep("sub-login").CallRefCase(loginSub),
			fox.NewStep("step-override").
				GET("/whoami").
				WithCookie("SESSIONID", "temp-override").
				WithCookie("step_flag", "only-here").
				Validate().
				AssertEqual("body.sid", "temp-override").
				AssertEqual("body.theme", "dark").
				AssertEqual("body.step_flag", "only-here").
				AssertEqual("cookies.SESSIONID", "sid-1").
				AssertNotExists("cookies.step_flag"),
			fox.NewStep("jar-restored").
				GET("/whoami").
				Extract().
				WithCookie("SESSIONID", "extractedSid").
				Validate().
				AssertEqual("body.sid", "sid-1").
				AssertEqual("body.step_flag", "").
				AssertEqual("cookies.SESSIONID", "sid-1"),
		},
	}

	// Case 2 does NOT call /login; its isolated CookieJar must NOT leak sid-1 from case1!
	case2 := &fox.TestCase{
		Config: fox.NewConfig("cookie-case-2-isolated").SetBaseURL(mockBaseURL),
		TestSteps: []fox.IStep{
			fox.NewStep("check-clean-jar").
				GET("/whoami").
				Validate().
				AssertEqual("body.sid", "").
				AssertNotExists("cookies.SESSIONID"),
		},
	}

	// Case 3 explicitly disables CookieJar: Set-Cookie from /login must NOT persist to /whoami.
	case3 := &fox.TestCase{
		Config: fox.NewConfig("cookie-case-3-disabled").
			SetBaseURL(mockBaseURL).
			WithCookieJar(false),
		TestSteps: []fox.IStep{
			fox.NewStep("sub-login-no-jar").CallRefCase(loginSub),
			fox.NewStep("no-jar-whoami").
				GET("/whoami").
				WithCookie("step_flag", "manual").
				Validate().
				AssertEqual("body.sid", "").
				AssertEqual("body.step_flag", "manual"),
		},
	}

	runner := fox.NewRunner(nil).WithHTTPClient(client).AllowWithoutEnv().WithOutput(io.Discard)
	if err := runner.Run(case1, case2, case3); err != nil {
		t.Fatalf("CookieJar suite failed: %v", err)
	}
}

func TestFoxP0DeclarativeYAMLUploadCookiesAndOperators(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "data", "files"), 0o755); err != nil {
		t.Fatal(err)
	}
	img := []byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a}
	if err := os.WriteFile(filepath.Join(dir, "data", "files", "a.png"), img, 0o644); err != nil {
		t.Fatal(err)
	}

	client := handlerHTTPClient(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/init":
			http.SetCookie(w, &http.Cookie{Name: "CSRF", Value: "csrf-777", Path: "/"})
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"code":0}`))
		case "/upload":
			c, err := r.Cookie("CSRF")
			if err != nil || c.Value != "csrf-777" {
				http.Error(w, "missing CSRF cookie", http.StatusForbidden)
				return
			}
			if err := r.ParseMultipartForm(2 << 20); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			if r.MultipartForm.Value["scene"][0] != "order" || len(r.MultipartForm.File["photos"]) != 2 {
				http.Error(w, "bad multipart payload", http.StatusBadRequest)
				return
			}
			custom := r.MultipartForm.File["avatar"][0]
			if custom.Filename != "renamed.png" || custom.Header.Get("Content-Type") != "application/octet-stream" {
				http.Error(w, "bad custom upload object", http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"code":0,"score":95.5,"url":"https://img.example.com/ok.png","items":["x","y"]}`))
		}
	})

	yamlCase := `config:
  id: YAML_upload_and_cookies
  name: YAML上传与Cookie及新算子测试
  base_url: "` + mockBaseURL + `"
  cookie_jar: true
  cookies:
    client_tag: yaml

teststeps:
  - name: 初始化会话Cookie
    request:
      method: GET
      url: /init
    extract:
      csrfVal: cookies.CSRF
    validate:
      - eq: [cookies.CSRF, "csrf-777"]

  - name: 图文混合上传与数值字符串断言
    request:
      method: POST
      url: /upload
      headers:
        X-CSRF: "$csrfVal"
      form:
        scene: order
      upload:
        photos:
          - data/files/a.png
          - data/files/a.png
        avatar:
          path: data/files/a.png
          filename: renamed.png
          content_type: application/octet-stream
    validate:
      - eq: [status_code, 200]
      - gt: [body.score, 90]
      - ge: [body.score, 95.5]
      - lt: [body.score, 100]
      - le: [body.score, 95.5]
      - len_ge: [body.items, 2]
      - len_le: [body.items, 2]
      - startswith: [body.url, "https://"]
      - endswith: [body.url, ".png"]
      - not_contains: [body.items, "z"]
`
	yamlPath := filepath.Join(dir, "upload_case.yaml")
	if err := os.WriteFile(yamlPath, []byte(yamlCase), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := fox.NewRunner(nil).WithHTTPClient(client).AllowWithoutEnv().WithOutput(io.Discard).RunFile(yamlPath); err != nil {
		t.Fatalf("declarative YAML run failed: %v", err)
	}

	// Verify declarative YAML `parameters` isolates session CookieJar across rows!
	var rowHits int32
	paramClient := handlerHTTPClient(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/row_step1":
			n := atomic.AddInt32(&rowHits, 1)
			if n == 1 {
				http.SetCookie(w, &http.Cookie{Name: "ROW_SID", Value: "from-row-1", Path: "/"})
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"code":0}`))
		case "/row_step2":
			got := ""
			if c, err := r.Cookie("ROW_SID"); err == nil {
				got = c.Value
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"cookie": got})
		}
	})
	paramYAML := `config:
  id: YAML_param_cookie_isolation
  base_url: "` + mockBaseURL + `"
parameters:
  - { name: row1, expect_cookie: "from-row-1" }
  - { name: row2, expect_cookie: "" }
teststeps:
  - name: "s1-${name}"
    request:
      method: GET
      url: /row_step1
  - name: "s2-${name}"
    request:
      method: GET
      url: /row_step2
    validate:
      - eq: [body.cookie, "$expect_cookie"]
`
	paramYAMLPath := filepath.Join(dir, "param_cookie_isolation.yaml")
	if err := os.WriteFile(paramYAMLPath, []byte(paramYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := fox.NewRunner(nil).WithHTTPClient(paramClient).AllowWithoutEnv().WithOutput(io.Discard).RunFile(paramYAMLPath); err != nil {
		t.Fatalf("declarative YAML parameters CookieJar isolation failed: %v", err)
	}
}
