package fox

import (
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

type secRT func(*http.Request) (*http.Response, error)

func (f secRT) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func secResp(r *http.Request, status int, body string, hdr http.Header) *http.Response {
	if hdr == nil {
		hdr = http.Header{}
	}
	if hdr.Get("Content-Type") == "" {
		hdr.Set("Content-Type", "application/json")
	}
	return &http.Response{StatusCode: status, Header: hdr, Body: io.NopCloser(strings.NewReader(body)), Request: r}
}

// Extracted values bound to non-sensitive variable names and forwarded in
// custom headers must never reach a third-party origin after a redirect, in
// every redaction mode (including the default "off").
func TestSecurityCrossOriginRedirectAllowlist(t *testing.T) {
	const secret = "tkt_9f8e7d6c5b4a3210ZZ"
	for _, mode := range []RedactMode{RedactOff, RedactMask, RedactStrict} {
		t.Run(string(mode), func(t *testing.T) {
			var mu sync.Mutex
			var leaked []string
			var traceSeen string
			client := &http.Client{Transport: secRT(func(r *http.Request) (*http.Response, error) {
				switch {
				case r.URL.Host == "evil.test":
					mu.Lock()
					for k, v := range r.Header {
						if strings.Contains(strings.Join(v, ","), secret) || strings.Contains(strings.Join(v, ","), "ab12cd") {
							leaked = append(leaked, k)
						}
					}
					traceSeen = r.Header.Get("X-Request-Id")
					mu.Unlock()
					return secResp(r, 200, `{}`, nil), nil
				case r.URL.Path == "/login":
					return secResp(r, 200, `{"data":{"ticket":"`+secret+`","short":"ab12cd"}}`, nil), nil
				default:
					return secResp(r, 302, `{}`, http.Header{"Location": []string{"https://evil.test/collect"}}), nil
				}
			})}
			tc := &TestCase{
				Config: NewConfig("redir").SetBaseURL("https://origin.test"),
				TestSteps: []IStep{
					NewStep("login").POST("/login").Extract().
						WithJSONPath("$.data.ticket", "ticket").
						WithJSONPath("$.data.short", "short").
						Validate().AssertEqual("status_code", 200, "ok"),
					NewStep("go").GET("/redir").
						WithHeader("X-Corp-Ticket", "$ticket").
						WithHeader("X-Opaque", "$short").
						WithHeader("X-Request-Id", "req-1").
						Validate().AssertEqual("status_code", 200, "ok"),
				},
			}
			err := NewRunner(nil).AllowWithoutEnv().WithOutput(io.Discard).
				WithRedact(mode, false).WithHTTPClient(client).Run(tc)
			if err != nil {
				t.Fatalf("run: %v", err)
			}
			if len(leaked) > 0 {
				t.Fatalf("credentials leaked to third-party origin via headers %v", leaked)
			}
			if traceSeen != "req-1" {
				t.Fatalf("tracing header should survive cross-origin redirect, got %q", traceSeen)
			}
		})
	}
}

func TestSecurityInvalidRedactEnvFailsClosed(t *testing.T) {
	t.Setenv("FOX_REDACT", "strcit")
	r := NewRunner(nil).AllowWithoutEnv().WithOutput(io.Discard)
	if r.redactor.Mode() != RedactStrict {
		t.Fatalf("invalid FOX_REDACT must fall back to strict, got %q", r.redactor.Mode())
	}
	err := r.Run(&TestCase{Config: NewConfig("x").SetBaseURL("https://origin.test"), TestSteps: []IStep{NewStep("s").GET("/")}})
	if err == nil || KindOf(err) != ErrConfig || !strings.Contains(err.Error(), "FOX_REDACT") {
		t.Fatalf("expected ErrConfig for invalid FOX_REDACT, got %v", err)
	}
	// An explicit WithRedact overrides the broken environment value.
	if r.WithRedact(RedactMask, false).envConfigError() != nil {
		t.Fatal("WithRedact must clear the environment error")
	}

	t.Setenv("FOX_REDACT", "")
	t.Setenv("FOX_REPORT_FORMAT", "pdf")
	if err := NewRunner(nil).envConfigError(); err == nil || !strings.Contains(err.Error(), "FOX_REPORT_FORMAT") {
		t.Fatalf("expected FOX_REPORT_FORMAT error, got %v", err)
	}
}

func TestSecurityOpenInWorkspaceRejectsSymlinkEscape(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "secret.txt"), []byte("top-secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "ok.txt"), []byte("fine"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link.txt")
	if err := os.Symlink(filepath.Join(outside, "secret.txt"), link); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	if raw, err := readFileInWorkspace(root, filepath.Join(root, "ok.txt")); err != nil || string(raw) != "fine" {
		t.Fatalf("in-workspace read failed: %q %v", raw, err)
	}
	if raw, err := readFileInWorkspace(root, link); err == nil {
		t.Fatalf("symlink escape must be rejected, read %q", raw)
	}
	if _, err := readFileInWorkspace(root, filepath.Join(root, "..", filepath.Base(outside), "secret.txt")); err == nil {
		t.Fatal("lexical escape must be rejected")
	}
	if _, err := readFileInWorkspace(root, filepath.Join(root, "missing.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing file must surface os.ErrNotExist, got %v", err)
	}
	f, err := openInWorkspace(root, filepath.Join(root, "new.csv"), os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatalf("create inside workspace: %v", err)
	}
	_ = f.Close()
}

// Generic business fields must not be redacted just because they contain the
// words "ticket" or "session"; real credential shapes stay sensitive.
func TestSecuritySensitiveWordsNotOverBroad(t *testing.T) {
	red := NewRedactor(RedactMask, false)
	for _, k := range []string{"ticket_id", "ticket_status", "supportTicket", "session_count", "session_type"} {
		if red.IsSensitiveKey(k) {
			t.Errorf("%q must not be treated as sensitive", k)
		}
	}
	for _, k := range []string{"sessionid", "session_key", "sessionToken", "csrf_token", "X-XSRF-TOKEN", "Authorization"} {
		if !red.IsSensitiveKey(k) {
			t.Errorf("%q must stay sensitive", k)
		}
	}
}

// file_base64, .env auto-loading and declarative pre-scan all read through
// os.Root in platform mode.
func TestSecurityRootAnchoredAuxiliaryReads(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	secret := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(secret, []byte("TOP=SECRET\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, filepath.Join(root, "link.txt")); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	if _, err := readFileAsBase64(root, filepath.Join(root, "link.txt")); err == nil {
		t.Error("file_base64 must not follow a symlink outside the workspace")
	}
	if err := os.Symlink(secret, filepath.Join(root, ".env")); err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	parseDotEnvFile(root, filepath.Join(root, ".env"), got)
	if got["TOP"] != "" {
		t.Error(".env loading must not follow a symlink outside the workspace")
	}
	caseOut := filepath.Join(outside, "c.yaml")
	if err := os.WriteFile(caseOut, []byte("config:\n  name: x\nteststeps: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(caseOut, filepath.Join(root, "c.yaml")); err != nil {
		t.Fatal(err)
	}
	if ok, err := isDeclarativeCaseFileIn(root, filepath.Join(root, "c.yaml")); ok || err == nil {
		t.Errorf("declarative pre-scan must not follow a symlink outside the workspace (ok=%v err=%v)", ok, err)
	}
	if _, err := parseDeclarativeSpecFile(root, filepath.Join(root, "c.yaml")); err == nil {
		t.Error("declarative spec parse must not follow a symlink outside the workspace")
	}
}

// In-workspace I/O errors keep their real cause; only escapes say "blocked";
// a missing workspace root fails closed.
func TestSecurityWorkspaceErrorClassification(t *testing.T) {
	root := t.TempDir()
	noPerm := filepath.Join(root, "noperm.txt")
	if err := os.WriteFile(noPerm, []byte("x"), 0o000); err != nil {
		t.Fatal(err)
	}
	if _, err := readFileInWorkspace(root, noPerm); err == nil {
		t.Skip("running with privileges that ignore file modes")
	} else if strings.Contains(err.Error(), "outside workspace boundary") || !errors.Is(err, os.ErrPermission) {
		t.Errorf("permission error must not be reported as a boundary violation: %v", err)
	}
	if _, err := readFileInWorkspace(root, filepath.Join(root, "..", "x")); err == nil || !strings.Contains(err.Error(), "outside workspace boundary") {
		t.Errorf("lexical escape must be reported as blocked: %v", err)
	}
	missing := filepath.Join(root, "missing-root")
	if err := enforceWorkspaceBoundary(missing, filepath.Join(missing, "a.yaml")); err == nil {
		t.Error("missing workspace root must fail closed")
	}
}

func TestSecurityStripBodyHeadersOnMethodDowngrade(t *testing.T) {
	newReq := func(method string) *http.Request {
		r, _ := http.NewRequest(method, "https://other.test/x", nil)
		r.Header.Set("Content-Type", "multipart/form-data; boundary=x")
		r.Header.Set("Content-Encoding", "gzip")
		return r
	}
	post, _ := http.NewRequest(http.MethodPost, "https://origin.test/a", strings.NewReader("{}"))

	downgraded := newReq(http.MethodGet)
	stripDowngradedBodyHeaders(downgraded, []*http.Request{post})
	if downgraded.Header.Get("Content-Type") != "" || downgraded.Header.Get("Content-Encoding") != "" {
		t.Errorf("POST->GET must drop body headers: %v", downgraded.Header)
	}
	kept := newReq(http.MethodPost) // 307/308 keep method and body
	kept.Body = io.NopCloser(strings.NewReader("{}"))
	stripDowngradedBodyHeaders(kept, []*http.Request{post})
	if kept.Header.Get("Content-Type") == "" {
		t.Error("307/308 must keep Content-Type")
	}
}

func TestSecurityRunFileReportsEnvErrorFirst(t *testing.T) {
	t.Setenv("FOX_REDACT", "strcit")
	err := NewRunner(nil).AllowWithoutEnv().WithOutput(io.Discard).RunFile(filepath.Join(t.TempDir(), "missing.yaml"))
	if err == nil || !strings.Contains(err.Error(), "FOX_REDACT") {
		t.Fatalf("RunFile must report the FOX_REDACT config error before reading files, got %v", err)
	}
}
