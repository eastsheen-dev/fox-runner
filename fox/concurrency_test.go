package fox

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/eastsheen-dev/fox-runner/fox/internal/contracttest"
)

// concServer is an in-memory HTTP backend (no sockets) that records request
// timing and the peak number of in-flight requests.
type concServer struct {
	URL      string
	client   *http.Client
	delay    time.Duration
	inflight atomic.Int32
	peak     atomic.Int32
	mu       sync.Mutex
	starts   map[string]time.Time
	ends     map[string]time.Time
	serialIn []int32 // in-flight count observed while a /serial* request runs
}

type concRoundTrip func(*http.Request) (*http.Response, error)

func (f concRoundTrip) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

var concHostSeq atomic.Int32

func newConcServer(t *testing.T, delay time.Duration) *concServer {
	t.Helper()
	s := &concServer{delay: delay, starts: map[string]time.Time{}, ends: map[string]time.Time{}}
	s.URL = fmt.Sprintf("http://conc%d.test", concHostSeq.Add(1))
	s.client = &http.Client{Transport: concRoundTrip(func(req *http.Request) (*http.Response, error) {
		cur := s.inflight.Add(1)
		defer s.inflight.Add(-1)
		for {
			p := s.peak.Load()
			if cur <= p || s.peak.CompareAndSwap(p, cur) {
				break
			}
		}
		s.mu.Lock()
		s.starts[req.URL.Path] = time.Now()
		s.mu.Unlock()
		select {
		case <-time.After(s.delay):
		case <-req.Context().Done():
			return nil, req.Context().Err()
		}
		if strings.HasPrefix(req.URL.Path, "/serial") {
			s.mu.Lock()
			s.serialIn = append(s.serialIn, s.inflight.Load())
			s.mu.Unlock()
		}
		s.mu.Lock()
		s.ends[req.URL.Path] = time.Now()
		s.mu.Unlock()
		rec := httptest.NewRecorder()
		if strings.HasPrefix(req.URL.Path, "/fail") {
			rec.WriteHeader(http.StatusInternalServerError)
		} else {
			rec.Header().Set("Content-Type", "application/json")
			_, _ = rec.Write([]byte(`{"ok":true}`))
		}
		resp := rec.Result()
		resp.Request = req
		return resp, nil
	})}
	return s
}

func concEntry(base, id, path string, tags ...string) CaseEntry {
	return CaseEntry{ID: id, Name: id, Factory: func() ITestCase {
		return &TestCase{
			Config: NewConfig(id).SetBaseURL(base).WithTags(tags...),
			TestSteps: []IStep{
				NewStep(id+"_step").GET(path).Validate().AssertEqual("status_code", 200, "http ok"),
			},
		}
	}}
}

// concRunner builds a runner whose HTTP client routes each request to the
// in-memory server owning the request host.
func concRunner(out *bytes.Buffer, servers ...*concServer) *Runner {
	byHost := map[string]*concServer{}
	for _, s := range servers {
		byHost[strings.TrimPrefix(s.URL, "http://")] = s
	}
	client := &http.Client{Transport: concRoundTrip(func(req *http.Request) (*http.Response, error) {
		s, ok := byHost[req.URL.Host]
		if !ok {
			return nil, fmt.Errorf("unknown test host %q", req.URL.Host)
		}
		return s.client.Transport.RoundTrip(req)
	})}
	return NewRunner(nil).AllowWithoutEnv().WithOutput(out).WithReportFormats(ReportFormatNone).WithHTTPClient(client)
}

func caseIDs(rep *RunReport) string {
	ids := make([]string, 0, len(rep.Cases))
	for _, c := range rep.Cases {
		ids = append(ids, c.ID)
	}
	return strings.Join(ids, ",")
}

func TestConcurrentSuiteRunsInParallelAndKeepsOrder(t *testing.T) {
	// Use a deterministic barrier requiring 4 workers to overlap in-flight simultaneously
	// rather than a wall-clock duration assertion that could flake on loaded CI runners.
	var (
		inFlight atomic.Int32
		peak     atomic.Int32
	)
	fourInFlight := make(chan struct{})
	var barrierOnce sync.Once
	client := &http.Client{Transport: concRoundTrip(func(req *http.Request) (*http.Response, error) {
		cur := inFlight.Add(1)
		for {
			old := peak.Load()
			if cur <= old || peak.CompareAndSwap(old, cur) {
				break
			}
		}
		if cur >= 4 {
			barrierOnce.Do(func() { close(fourInFlight) })
		}
		<-fourInFlight
		inFlight.Add(-1)

		rec := httptest.NewRecorder()
		rec.Header().Set("Content-Type", "application/json")
		_, _ = rec.WriteString(`{"code":0,"ok":true}`)
		resp := rec.Result()
		resp.Request = req
		return resp, nil
	})}

	var entries []CaseEntry
	var want []string
	for i := 0; i < 8; i++ {
		id := "c" + string(rune('0'+i))
		entries = append(entries, concEntry("https://parallel.test", id, "/p"+id))
		want = append(want, id)
	}
	var out bytes.Buffer
	r := NewRunner(nil).WithEnv("sit").WithOutput(&out).WithHTTPClient(client).WithReportFormats(ReportFormatNone).WithConcurrency(4)
	if err := r.RunSuite(entries); err != nil {
		t.Fatalf("run: %v", err)
	}
	if p := peak.Load(); p != 4 {
		t.Fatalf("peak in-flight = %d, want 4", p)
	}
	rep := r.LastReport()
	if got := caseIDs(rep); got != strings.Join(want, ",") {
		t.Fatalf("report order = %s", got)
	}
	if rep.Concurrency != 4 || !rep.Success {
		t.Fatalf("concurrency=%d success=%v", rep.Concurrency, rep.Success)
	}
	// Each case's log block must be contiguous (no interleaving).
	lines := strings.Split(out.String(), "\n")
	for _, id := range want {
		first, last, count := -1, -1, 0
		for i, l := range lines {
			if strings.Contains(l, id+"_step") {
				if first < 0 {
					first = i
				}
				last = i
				count++
			}
		}
		if count == 0 {
			t.Fatalf("no log lines for %s:\n%s", id, out.String())
		}
		for i := first; i <= last; i++ {
			for _, other := range want {
				if other != id && strings.Contains(lines[i], other+"_step") {
					t.Fatalf("logs of %s interleaved with %s", id, other)
				}
			}
		}
	}
}

func TestConcurrentSuiteSerialTagRunsAlone(t *testing.T) {
	srv := newConcServer(t, 100*time.Millisecond)
	entries := []CaseEntry{
		concEntry(srv.URL, "a", "/a"),
		concEntry(srv.URL, "b", "/b"),
		concEntry(srv.URL, "s", "/serial", "SERIAL"),
		concEntry(srv.URL, "c", "/c"),
		concEntry(srv.URL, "d", "/d"),
	}
	r := concRunner(&bytes.Buffer{}, srv).WithConcurrency(4)
	if err := r.RunSuite(entries); err != nil {
		t.Fatalf("run: %v", err)
	}
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if len(srv.serialIn) != 1 || srv.serialIn[0] != 1 {
		t.Fatalf("serial case shared the server with others: %v", srv.serialIn)
	}
	sStart, sEnd := srv.starts["/serial"], srv.ends["/serial"]
	for _, p := range []string{"/a", "/b"} {
		if srv.ends[p].After(sStart) {
			t.Fatalf("%s still running when serial case started", p)
		}
	}
	for _, p := range []string{"/c", "/d"} {
		if srv.starts[p].Before(sEnd) {
			t.Fatalf("%s started before serial case finished", p)
		}
	}
	if got := caseIDs(r.LastReport()); got != "a,b,s,c,d" {
		t.Fatalf("report order = %s", got)
	}
}

func TestConcurrentSuiteStopOnFail(t *testing.T) {
	// Deterministically synchronize so ok1 is provably in-flight before f fails,
	// and ok1 finishes only AFTER f's worker has published haltAdmission + done.
	ok1InFlight := make(chan struct{})
	fWorkerDone := make(chan struct{})
	client := &http.Client{Transport: concRoundTrip(func(req *http.Request) (*http.Response, error) {
		rec := httptest.NewRecorder()
		rec.Header().Set("Content-Type", "application/json")
		switch req.URL.Path {
		case "/fail":
			<-ok1InFlight
			rec.WriteHeader(http.StatusInternalServerError)
			_, _ = rec.WriteString(`{"code":500}`)
		case "/ok1":
			close(ok1InFlight)
			<-fWorkerDone
			_, _ = rec.WriteString(`{"code":0}`)
		default:
			_, _ = rec.WriteString(`{"code":0}`)
		}
		resp := rec.Result()
		resp.Request = req
		return resp, nil
	})}
	var afterInstantiated atomic.Bool
	entries := []CaseEntry{
		concEntry("https://stop.test", "f", "/fail"),
		concEntry("https://stop.test", "ok1", "/ok1"),
		{ID: "uat_skip", Envs: []string{"uat"}, Factory: concEntry("https://stop.test", "uat_skip", "/u").Factory},
		{ID: "ok2", Name: "ok2", Factory: func() ITestCase {
			afterInstantiated.Store(true)
			return concEntry("https://stop.test", "ok2", "/ok2").Factory()
		}},
	}
	r := NewRunner(nil).WithEnv("sit").WithOutput(&bytes.Buffer{}).WithHTTPClient(client).WithReportFormats(ReportFormatNone).WithConcurrency(2).WithFailurePolicy(FailurePolicyStopOnFail)
	r.onWorkerDone = func(id string) {
		if id == "f" {
			close(fWorkerDone)
		}
	}
	err := r.RunSuite(entries)
	if err == nil || !strings.Contains(err.Error(), `case "f"`) {
		t.Fatalf("want failure of case f, got %v", err)
	}
	rep := r.LastReport()
	if got := caseIDs(rep); got != "f,ok1" {
		t.Fatalf("stop_on_fail should only keep started cases, got %s", got)
	}
	if afterInstantiated.Load() {
		t.Fatal("entry queued behind full worker pool must not be instantiated after stop_on_fail")
	}
	if rep.Success {
		t.Fatal("report should not be successful")
	}
}

func TestConcurrentSuiteFirstErrorFollowsInputOrder(t *testing.T) {
	srv := newConcServer(t, 0)
	slow := newConcServer(t, 200*time.Millisecond)
	entries := []CaseEntry{
		concEntry(slow.URL, "slowfail", "/fail-slow"),
		concEntry(srv.URL, "fastfail", "/fail-fast"),
	}
	r := concRunner(&bytes.Buffer{}, srv, slow).WithConcurrency(2)
	err := r.RunSuite(entries)
	if err == nil || !strings.Contains(err.Error(), `case "slowfail"`) {
		t.Fatalf("first error must follow input order, got %v", err)
	}
}

func TestConcurrentSuiteCancellation(t *testing.T) {
	srv := newConcServer(t, 2*time.Second)
	var entries []CaseEntry
	for _, id := range []string{"x1", "x2", "x3", "x4"} {
		entries = append(entries, concEntry(srv.URL, id, "/"+id))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	r := concRunner(&bytes.Buffer{}, srv).WithConcurrency(2)
	started := time.Now()
	if err := r.RunSuiteContext(ctx, entries); err == nil {
		t.Fatal("expected cancellation error")
	}
	if time.Since(started) > 1500*time.Millisecond {
		t.Fatal("cancellation did not stop workers promptly")
	}
	rep := r.LastReport()
	if rep.IsComplete() || rep.Success {
		t.Fatalf("report should be incomplete: complete=%v success=%v", rep.IsComplete(), rep.Success)
	}
}

func TestConcurrentSuiteImmediateResultsKeepOrder(t *testing.T) {
	srv := newConcServer(t, 50*time.Millisecond)
	entries := []CaseEntry{
		concEntry(srv.URL, "a", "/a"),
		{ID: "broken", FactoryE: func() (ITestCase, error) { return nil, os.ErrNotExist }},
		{ID: "uatonly", Envs: []string{"uat"}, Factory: concEntry(srv.URL, "uatonly", "/u").Factory},
		concEntry(srv.URL, "b", "/b"),
	}
	r := concRunner(&bytes.Buffer{}, srv).WithEnv("sit").WithConcurrency(3)
	if err := r.RunSuite(entries); err == nil {
		t.Fatal("factory error must fail the run")
	}
	rep := r.LastReport()
	if got := caseIDs(rep); got != "a,broken,uatonly,b" {
		t.Fatalf("report order = %s", got)
	}
	if rep.Cases[2].State != "skipped" || rep.Cases[3].State != "passed" {
		t.Fatalf("states: %s %s", rep.Cases[2].State, rep.Cases[3].State)
	}
}

func TestSerialDefaultOmitsConcurrency(t *testing.T) {
	srv := newConcServer(t, 0)
	r := concRunner(&bytes.Buffer{}, srv)
	if err := r.RunSuite([]CaseEntry{concEntry(srv.URL, "a", "/a")}); err != nil {
		t.Fatal(err)
	}
	if r.LastReport().Concurrency != 0 {
		t.Fatalf("serial run should omit concurrency, got %d", r.LastReport().Concurrency)
	}
}

func TestConcurrencyConfigPrecedence(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "envs.json"), []byte(`{"protectedEnvs":["pro"],"concurrency":{"default":3,"SIT":2}}`), 0600); err != nil {
		t.Fatal(err)
	}
	sub := filepath.Join(dir, "cases")
	if err := os.MkdirAll(sub, 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FOX_CONCURRENCY", "")

	check := func(name string, r *Runner, env string, want int) {
		t.Helper()
		got, err := r.effectiveConcurrency(env)
		if err != nil || got != want {
			t.Fatalf("%s: got %d err %v, want %d", name, got, err, want)
		}
	}
	check("envs.json env value", NewRunner(nil).WithWorkDir(sub), "sit", 2)
	check("envs.json default", NewRunner(nil).WithWorkDir(sub), "uat", 3)
	check("no env uses default", NewRunner(nil).WithWorkDir(sub), "", 3)
	check("no config is serial", NewRunner(nil).WithWorkDir(t.TempDir()), "sit", 1)

	t.Setenv("FOX_CONCURRENCY", "6")
	check("env var beats envs.json", NewRunner(nil).WithWorkDir(sub), "sit", 6)
	check("API beats env var", NewRunner(nil).WithWorkDir(sub).WithConcurrency(5), "sit", 5)

	t.Setenv("FOX_CONCURRENCY", "abc")
	bad := NewRunner(nil).AllowWithoutEnv()
	if err := bad.RunSuite([]CaseEntry{{ID: "x"}}); KindOf(err) != ErrConfig {
		t.Fatalf("invalid FOX_CONCURRENCY must fail closed, got %v", err)
	}
	if err := bad.WithConcurrency(2).envConfigError(); err != nil {
		t.Fatalf("explicit WithConcurrency should override env error: %v", err)
	}
	t.Setenv("FOX_CONCURRENCY", "")
	for _, n := range []int{0, -1, 65} {
		if err := NewRunner(nil).WithConcurrency(n).envConfigError(); KindOf(err) != ErrConfig {
			t.Fatalf("WithConcurrency(%d) must be ErrConfig, got %v", n, err)
		}
	}

	badDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(badDir, "envs.json"), []byte(`{"concurrency":{"default":0}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewRunner(nil).WithWorkDir(badDir).effectiveConcurrency("sit"); KindOf(err) != ErrConfig {
		t.Fatalf("invalid envs.json concurrency must be ErrConfig, got %v", err)
	}
}

func TestConcurrentSuitePanicRecovery(t *testing.T) {
	srv := newConcServer(t, 40*time.Millisecond)
	entries := []CaseEntry{
		concEntry(srv.URL, "ok_before", "/before"),
		{ID: "factory_panic", Name: "factory_panic", Factory: func() ITestCase {
			panic("factory boom")
		}},
		{ID: "step_panic", Name: "step_panic", Factory: func() ITestCase {
			return &TestCase{
				Config: NewConfig("step_panic").SetBaseURL(srv.URL),
				TestSteps: []IStep{
					NewStep("boom").SetupHook(func(*HookContext) error {
						panic("hook boom")
					}).GET("/never"),
				},
			}
		}},
		concEntry(srv.URL, "ok_after", "/after"),
	}
	r := concRunner(&bytes.Buffer{}, srv).WithConcurrency(3)
	err := r.RunSuite(entries)
	if err == nil || KindOf(err) != ErrInternal {
		t.Fatalf("expected ErrInternal from panic, got %v (kind=%v)", err, KindOf(err))
	}
	rep := r.LastReport()
	if got := caseIDs(rep); got != "ok_before,factory_panic,step_panic,ok_after" {
		t.Fatalf("report order = %s", got)
	}
	if rep.Cases[0].State != "passed" || rep.Cases[1].State != "internal_error" || rep.Cases[2].State != "internal_error" || rep.Cases[3].State != "passed" {
		t.Fatalf("unexpected states: %s,%s,%s,%s", rep.Cases[0].State, rep.Cases[1].State, rep.Cases[2].State, rep.Cases[3].State)
	}
}

func TestConcurrentSuiteJournalSafeReportAndMultiStepIsolation(t *testing.T) {
	schemas, err := contracttest.LoadSchemaDir("testdata/contracts")
	if err != nil {
		t.Fatalf("LoadSchemaDir: %v", err)
	}
	client := &http.Client{Transport: concRoundTrip(func(req *http.Request) (*http.Response, error) {
		cid := req.URL.Query().Get("cid")
		// Reverse delays so earlier cases finish after later cases.
		if len(cid) == 2 && cid[0] == 's' {
			idx := int(cid[1] - '0')
			time.Sleep(time.Duration(6-idx) * 15 * time.Millisecond)
		}
		rec := httptest.NewRecorder()
		rec.Header().Set("Content-Type", "application/json")
		switch req.URL.Path {
		case "/issue":
			_, _ = fmt.Fprintf(rec, `{"code":0,"token":"tok-%s"}`, cid)
		case "/verify":
			_, _ = fmt.Fprintf(rec, `{"code":0,"echo":%q}`, req.URL.Query().Get("tok"))
		default:
			rec.WriteHeader(http.StatusNotFound)
		}
		resp := rec.Result()
		resp.Request = req
		return resp, nil
	})}

	var entries []CaseEntry
	var want []string
	for i := 0; i < 6; i++ {
		id := fmt.Sprintf("s%d", i)
		want = append(want, id)
		entries = append(entries, CaseEntry{ID: id, Name: id, Factory: func() ITestCase {
			return &TestCase{
				Config: NewConfig(id).WithID(id).SetBaseURL("https://multi.test"),
				TestSteps: []IStep{
					NewStep("issue").GET("/issue").WithParams(map[string]any{"cid": id}).
						Extract().WithJSONPath("$.token", "caseTok").
						Validate().AssertEqual("$.code", 0, "issue ok"),
					NewStep("verify").GET("/verify").WithParams(map[string]any{"cid": id, "tok": "$caseTok"}).
						Validate().AssertEqual("$.echo", "tok-"+id, "isolated token preserved across steps"),
				},
			}
		}})
	}

	repDir := t.TempDir()
	r := NewRunner(nil).WithEnv("sit").WithOutput(&bytes.Buffer{}).WithHTTPClient(client).WithReportDir(repDir).WithConcurrency(3)
	if err := r.RunSuite(entries); err != nil {
		t.Fatalf("RunSuite: %v", err)
	}
	rep := r.LastReport()
	wantCSV := strings.Join(want, ",")
	if got := caseIDs(rep); got != wantCSV {
		t.Fatalf("report order = %s, want %s", got, wantCSV)
	}

	// Verify journal.ndjson preserved input order and concurrency metadata.
	jRep, err := LoadRunReportFile(rep.ArtifactPath(repDir, ".journal.ndjson"))
	if err != nil {
		t.Fatalf("LoadRunReportFile(journal): %v", err)
	}
	if got := caseIDs(jRep); got != wantCSV {
		t.Fatalf("journal order = %s, want %s", got, wantCSV)
	}
	if jRep.Concurrency != 3 {
		t.Fatalf("journal replay lost Concurrency metadata: got %d, want 3", jRep.Concurrency)
	}

	// Verify fox-report.json includes concurrency: 3.
	foxRaw, err := os.ReadFile(rep.ArtifactPath(repDir, ".fox-report.json"))
	if err != nil {
		t.Fatalf("read fox-report.json: %v", err)
	}
	if !strings.Contains(string(foxRaw), `"concurrency": 3`) && !strings.Contains(string(foxRaw), `"concurrency":3`) {
		t.Fatalf("fox-report.json missing concurrency=3:\n%s", string(foxRaw))
	}

	// Verify fox.safe-report/v1 remains valid against the v1 contract schema.
	safeRaw, err := os.ReadFile(rep.ArtifactPath(repDir, ".safe-report.json"))
	if err != nil {
		t.Fatalf("read safe-report.json: %v", err)
	}
	if err := schemas.ValidateBytes("safe-report.v1.schema.json", safeRaw); err != nil {
		t.Fatalf("safe-report v1 failed contract validation under concurrent run: %v", err)
	}
}

type badConfigTestCase struct {
	panicOnConfig bool
}

func (b badConfigTestCase) GetConfig() *Config {
	if b.panicOnConfig {
		panic("GetConfig exploded")
	}
	return nil
}

func (b badConfigTestCase) GetSteps() []IStep { return nil }

func TestConcurrentSuiteDeterministicStopLatchGetConfigGuardsSharedSubcaseAndSinks(t *testing.T) {
	schemas, err := contracttest.LoadSchemaDir("testdata/contracts")
	if err != nil {
		t.Fatal(err)
	}

	// 1. Deterministic stop-on-fail barrier (zero time.Sleep, timeout-guarded cleanup):
	// worker 1 fails AFTER entry 2's Factory has been entered, while worker 0 stays
	// in-flight until worker 1's TeardownHook confirms execution finished.
	w0Release := make(chan struct{})
	f2Entered := make(chan struct{})
	w1AllowFail := make(chan struct{})
	w1Finished := make(chan struct{})
	f2Release := make(chan struct{})
	var closeOnce sync.Once
	releaseAll := func() {
		closeOnce.Do(func() {
			select {
			case <-w1AllowFail:
			default:
				close(w1AllowFail)
			}
			select {
			case <-w0Release:
			default:
				close(w0Release)
			}
			select {
			case <-f2Release:
			default:
				close(f2Release)
			}
		})
	}
	t.Cleanup(releaseAll)

	var launched2, instantiated3 atomic.Bool

	client := &http.Client{Transport: concRoundTrip(func(req *http.Request) (*http.Response, error) {
		rec := httptest.NewRecorder()
		rec.Header().Set("Content-Type", "application/json")
		switch req.URL.Path {
		case "/w0":
			<-w0Release
			_, _ = rec.WriteString(`{"ok":true}`)
		case "/w1-fail":
			<-w1AllowFail
			rec.WriteHeader(http.StatusInternalServerError)
		case "/w2":
			launched2.Store(true)
			_, _ = rec.WriteString(`{"ok":true}`)
		default:
			_, _ = rec.WriteString(`{"ok":true}`)
		}
		resp := rec.Result()
		resp.Request = req
		return resp, nil
	})}

	go func() {
		select {
		case <-f2Entered:
		case <-time.After(3 * time.Second):
			releaseAll()
			return
		}
		close(w1AllowFail)
		select {
		case <-w1Finished:
		case <-time.After(3 * time.Second):
			releaseAll()
			return
		}
		releaseAll()
	}()

	stopEntries := []CaseEntry{
		{ID: "w0", Name: "w0", Factory: func() ITestCase {
			return &TestCase{Config: NewConfig("w0").SetBaseURL("https://det.test"), TestSteps: []IStep{NewStep("s").GET("/w0").Validate().AssertEqual("status_code", 200)}}
		}},
		{ID: "w1", Name: "w1", Factory: func() ITestCase {
			return &TestCase{
				Config:    NewConfig("w1").SetBaseURL("https://det.test"),
				TestSteps: []IStep{NewStep("s").GET("/w1-fail").Validate().AssertEqual("status_code", 200)},
			}
		}},
		{ID: "w2", Name: "w2", Factory: func() ITestCase {
			close(f2Entered)
			<-f2Release
			return &TestCase{Config: NewConfig("w2").SetBaseURL("https://det.test"), TestSteps: []IStep{NewStep("s").GET("/w2")}}
		}},
		{ID: "w3", Name: "w3", Factory: func() ITestCase {
			instantiated3.Store(true)
			return &TestCase{Config: NewConfig("w3").SetBaseURL("https://det.test"), TestSteps: []IStep{NewStep("s").GET("/w3")}}
		}},
	}
	rStop := NewRunner(nil).AllowWithoutEnv().WithOutput(&bytes.Buffer{}).WithHTTPClient(client).WithReportFormats(ReportFormatNone).WithConcurrency(3).WithFailurePolicy(FailurePolicyStopOnFail)
	rStop.onWorkerDone = func(id string) {
		if id == "w1" {
			close(w1Finished)
		}
	}
	if err := rStop.RunSuite(stopEntries); err == nil {
		t.Fatal("expected failure from w1")
	}
	if launched2.Load() || instantiated3.Load() {
		t.Fatalf("stop latch failed: launched2=%v instantiated3=%v", launched2.Load(), instantiated3.Load())
	}

	// 2. Shared uninitialized sub-case (Config == nil) + shared CSV & JSONL FileSinks + GetConfig() panic/nil + consecutive/edge serial tags.
	sinkDir := t.TempDir()
	csvPath := filepath.Join(sinkDir, "shared.csv")
	jsonlPath := filepath.Join(sinkDir, "shared.jsonl")
	sharedSub := &TestCase{
		// Deliberately leave Config: nil to test race-free lazy initialization across workers!
		TestSteps: []IStep{
			NewStep("sub_ping").GET("/sub").Validate().AssertEqual("status_code", 200),
		},
	}

	var activeWorkers, serialFactoryOverlap atomic.Int32
	sinkClient := &http.Client{Transport: concRoundTrip(func(req *http.Request) (*http.Response, error) {
		activeWorkers.Add(1)
		time.Sleep(15 * time.Millisecond)
		activeWorkers.Add(-1)
		rec := httptest.NewRecorder()
		rec.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(rec, `{"id":%q}`, req.URL.Query().Get("id"))
		resp := rec.Result()
		resp.Request = req
		return resp, nil
	})}

	mkSharedCase := func(id string, tags ...string) CaseEntry {
		return CaseEntry{
			ID:   id,
			Name: id,
			Tags: tags,
			Factory: func() ITestCase {
				for _, tg := range tags {
					if strings.EqualFold(tg, "serial") && activeWorkers.Load() != 0 {
						serialFactoryOverlap.Add(1)
					}
				}
				return &TestCase{
					Config: NewConfig(id).WithID(id).SetBaseURL("https://shared.test"),
					TestSteps: []IStep{
						NewStep("call_sub").CallRefCase(sharedSub),
						NewStep("write_sink").GET("/item").WithParams(map[string]any{"id": id}).
							Extract().WithJSONPath("$.id", "itemId").
							Validate().AssertEqual("status_code", 200).
							SinkTo(
								NewCSVFileSink(csvPath).Columns("case", "$itemId"),
								NewJSONLFileSink(jsonlPath).Fields("case", "$itemId"),
							),
					},
				}
			},
		}
	}

	repDir := t.TempDir()
	mixed := []CaseEntry{
		mkSharedCase("s_first", "serial"),
		mkSharedCase("p1"),
		mkSharedCase("p2"),
		{ID: "cfg_panic", Name: "cfg_panic", Factory: func() ITestCase { return badConfigTestCase{panicOnConfig: true} }},
		{ID: "cfg_nil", Name: "cfg_nil", Factory: func() ITestCase { return badConfigTestCase{panicOnConfig: false} }},
		mkSharedCase("s_mid1", "serial"),
		mkSharedCase("s_mid2", "serial"),
		mkSharedCase("p3"),
		mkSharedCase("s_last", "serial"),
	}
	rMixed := NewRunner(nil).WithEnv("sit").WithOutput(&bytes.Buffer{}).WithHTTPClient(sinkClient).WithReportDir(repDir).WithConcurrency(4)
	mErr := rMixed.RunSuite(mixed)
	if mErr == nil {
		t.Fatal("expected failure from cfg_panic / empty cfg_nil")
	}
	if serialFactoryOverlap.Load() != 0 {
		t.Fatalf("serial entry Factory overlapped with active workers %d time(s)", serialFactoryOverlap.Load())
	}
	mRep := rMixed.LastReport()
	if got := caseIDs(mRep); got != "s_first,p1,p2,cfg_panic,cfg_nil,s_mid1,s_mid2,p3,s_last" {
		t.Fatalf("unexpected mixed report order: %s", got)
	}
	if mRep.Cases[3].State != "internal_error" {
		t.Fatalf("expected cfg_panic state internal_error, got %s", mRep.Cases[3].State)
	}
	safeRaw, err := os.ReadFile(mRep.ArtifactPath(repDir, ".safe-report.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := schemas.ValidateBytes("safe-report.v1.schema.json", safeRaw); err != nil {
		t.Fatalf("safe-report v1 failed validation with internal_error cases: %v", err)
	}

	csvRaw, err := os.ReadFile(csvPath)
	if err != nil {
		t.Fatal(err)
	}
	csvLines := strings.Split(strings.TrimSpace(string(csvRaw)), "\n")
	// 1 header + 7 healthy cases = 8 lines.
	if len(csvLines) != 8 || csvLines[0] != "case" {
		t.Fatalf("unexpected CSV sink lines (%d):\n%s", len(csvLines), string(csvRaw))
	}
	jsonlRaw, err := os.ReadFile(jsonlPath)
	if err != nil {
		t.Fatal(err)
	}
	if gotLines := len(strings.Split(strings.TrimSpace(string(jsonlRaw)), "\n")); gotLines != 7 {
		t.Fatalf("expected 7 JSONL sink lines, got %d:\n%s", gotLines, string(jsonlRaw))
	}
}

func TestConcurrencyEnvsJSONStrictnessEntryWorkDirAndPlatformBoundary(t *testing.T) {
	// 1. Strict envs.json rejections: explicit null, duplicate case-insensitive keys, invalid unselected env value.
	for _, badJSON := range []string{
		`{"concurrency": null}`,
		`{"concurrency": {"SIT": 2, "sit": 4}}`,
		`{"concurrency": {"default": 2, "uat": 0}}`,
		`{"concurrency": {"default": "4"}}`,
	} {
		d := t.TempDir()
		if err := os.WriteFile(filepath.Join(d, "envs.json"), []byte(badJSON), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := NewRunner(nil).WithWorkDir(d).effectiveConcurrency("sit"); KindOf(err) != ErrConfig {
			t.Fatalf("bad envs.json %s must fail closed with ErrConfig, got %v", badJSON, err)
		}
	}

	// 2. Multi-module CaseEntry.WorkDir takes minimum configured concurrency across modules.
	root := t.TempDir()
	modA := filepath.Join(root, "modA")
	modB := filepath.Join(root, "modB")
	if err := os.MkdirAll(modA, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(modB, 0700); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(modA, "envs.json"), []byte(`{"concurrency":{"sit":6}}`), 0600)
	_ = os.WriteFile(filepath.Join(modB, "envs.json"), []byte(`{"concurrency":{"sit":2}}`), 0600)
	entries := []CaseEntry{
		{ID: "a", WorkDir: modA},
		{ID: "b", WorkDir: modB},
	}
	got, err := NewRunner(nil).WithWorkDir(root).effectiveConcurrencyForEntries("sit", entries)
	if err != nil || got != 2 {
		t.Fatalf("expected minimum module concurrency 2, got %d err=%v", got, err)
	}

	// 3. Platform mode workspace boundary stops envs.json traversal from reading parent directory outside workspace!
	outer := t.TempDir()
	if err := os.WriteFile(filepath.Join(outer, "envs.json"), []byte(`{"concurrency":{"sit":0}}`), 0600); err != nil {
		t.Fatal(err)
	}
	tenantWS := filepath.Join(outer, "tenant_ws")
	if err := os.MkdirAll(tenantWS, 0700); err != nil {
		t.Fatal(err)
	}
	pRunner := NewRunner(nil).WithWorkDir(tenantWS)
	pRunner.platformMode = true
	pConc, pErr := pRunner.effectiveConcurrencyForEntries("sit", []CaseEntry{{ID: "t", WorkDir: tenantWS}})
	if pErr != nil || pConc != 1 {
		t.Fatalf("platform mode must not read outer envs.json outside workspace boundary: conc=%d err=%v", pConc, pErr)
	}
}

func TestConcurrentAllResultsReadyBeforeCapacityWait(t *testing.T) {
	// With concurrency=3, workers A and B launch while slot 3 enters c_wait's
	// Factory, which blocks until BOTH A and B have pushed their results into
	// `done` (so `done` simultaneously holds 2 unread results while inflight == 2).
	aDone := make(chan struct{})
	bDone := make(chan struct{})
	client := &http.Client{Transport: concRoundTrip(func(req *http.Request) (*http.Response, error) {
		rec := httptest.NewRecorder()
		rec.Header().Set("Content-Type", "application/json")
		_, _ = rec.WriteString(`{"ok":true}`)
		resp := rec.Result()
		resp.Request = req
		return resp, nil
	})}

	entries := []CaseEntry{
		concEntry("https://ready.test", "a", "/a"),
		concEntry("https://ready.test", "b", "/b"),
		{ID: "c_wait", Name: "c_wait", Envs: []string{"uat"}, Factory: func() ITestCase {
			<-aDone
			<-bDone
			return &TestCase{Config: NewConfig("c_wait").SetBaseURL("https://ready.test")}
		}},
		concEntry("https://ready.test", "d", "/d"),
	}

	doneRun := make(chan error, 1)
	r := NewRunner(nil).WithEnv("sit").WithOutput(&bytes.Buffer{}).WithHTTPClient(client).WithReportFormats(ReportFormatNone).WithConcurrency(3)
	r.onWorkerDone = func(id string) {
		switch id {
		case "a":
			close(aDone)
		case "b":
			close(bDone)
		}
	}
	go func() {
		doneRun <- r.RunSuite(entries)
	}()
	select {
	case err := <-doneRun:
		if err != nil {
			t.Fatalf("RunSuite failed: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("DEADLOCK: scheduler blocked when all workers finished before capacity wait")
	}
	if got := caseIDs(r.LastReport()); got != "a,b,c_wait,d" {
		t.Fatalf("unexpected order: %s", got)
	}
}

func TestConcurrentPendingBackpressureNoDeadlock(t *testing.T) {
	// Case c0 stays blocked until 16 fast cases (reaching maxPending=16 for n=4) complete,
	// then c0 releases and all 24 cases must complete in exact input order without deadlock.
	c0Release := make(chan struct{})
	var completedFast atomic.Int32
	var once sync.Once
	releaseC0 := func() { once.Do(func() { close(c0Release) }) }
	t.Cleanup(releaseC0)

	client := &http.Client{Transport: concRoundTrip(func(req *http.Request) (*http.Response, error) {
		if req.URL.Path == "/c0" {
			<-c0Release
		} else if completedFast.Add(1) >= 16 {
			releaseC0()
		}
		rec := httptest.NewRecorder()
		rec.Header().Set("Content-Type", "application/json")
		_, _ = rec.WriteString(`{"ok":true}`)
		resp := rec.Result()
		resp.Request = req
		return resp, nil
	})}

	var entries []CaseEntry
	var want []string
	for i := 0; i < 24; i++ {
		id := fmt.Sprintf("c%d", i)
		want = append(want, id)
		entries = append(entries, concEntry("https://bp.test", id, "/"+id))
	}

	doneCh := make(chan error, 1)
	r := NewRunner(nil).AllowWithoutEnv().WithOutput(&bytes.Buffer{}).WithHTTPClient(client).WithReportFormats(ReportFormatNone).WithConcurrency(4)
	go func() {
		doneCh <- r.RunSuite(entries)
	}()
	select {
	case err := <-doneCh:
		if err != nil {
			t.Fatalf("RunSuite failed: %v", err)
		}
	case <-time.After(4 * time.Second):
		releaseC0()
		t.Fatal("DEADLOCK under pending backpressure window")
	}
	if got := caseIDs(r.LastReport()); got != strings.Join(want, ",") {
		t.Fatalf("order mismatch: %s", got)
	}
}

func TestStopOnFailAdmissionBoundary(t *testing.T) {
	// Verify mutex-serialized admission: once a worker fails under stop_on_fail,
	// tryAdmitAndLaunch never admits a post-failure entry.
	failGate := make(chan struct{})
	failDone := make(chan struct{})
	f1Ready := make(chan struct{})
	f1Proceed := make(chan struct{})
	var closeFailGateOnce, closeProceedOnce sync.Once
	t.Cleanup(func() {
		closeFailGateOnce.Do(func() { close(failGate) })
		closeProceedOnce.Do(func() { close(f1Proceed) })
	})

	var postAdmitted atomic.Bool
	client := &http.Client{Transport: concRoundTrip(func(req *http.Request) (*http.Response, error) {
		rec := httptest.NewRecorder()
		switch req.URL.Path {
		case "/fail0":
			<-failGate
			rec.WriteHeader(http.StatusBadGateway)
		default:
			postAdmitted.Store(true)
			rec.WriteHeader(http.StatusOK)
		}
		resp := rec.Result()
		resp.Request = req
		return resp, nil
	})}

	go func() {
		<-f1Ready
		closeFailGateOnce.Do(func() { close(failGate) })
		<-failDone
		closeProceedOnce.Do(func() { close(f1Proceed) })
	}()

	entries := []CaseEntry{
		{ID: "fail0", Name: "fail0", Factory: func() ITestCase {
			return &TestCase{
				Config:    NewConfig("fail0").SetBaseURL("https://adm.test"),
				TestSteps: []IStep{NewStep("s").GET("/fail0").Validate().AssertEqual("status_code", 200)},
			}
		}},
		{ID: "cand1", Name: "cand1", Factory: func() ITestCase {
			close(f1Ready)
			<-f1Proceed
			return &TestCase{Config: NewConfig("cand1").SetBaseURL("https://adm.test"), TestSteps: []IStep{NewStep("s").GET("/cand1")}}
		}},
	}
	r := NewRunner(nil).AllowWithoutEnv().WithOutput(&bytes.Buffer{}).WithHTTPClient(client).WithReportFormats(ReportFormatNone).WithConcurrency(2).WithFailurePolicy(FailurePolicyStopOnFail)
	r.onWorkerDone = func(id string) {
		if id == "fail0" {
			close(failDone)
		}
	}
	if err := r.RunSuite(entries); err == nil {
		t.Fatal("expected failure")
	}
	if postAdmitted.Load() {
		t.Fatal("cand1 was admitted after fail0 halted admission")
	}
}

func TestSerialConfigOnlyFactoryOverlap(t *testing.T) {
	// Even when `serial` is declared only on Config.Tags (not CaseEntry.Tags),
	// its HTTP execution is still strictly exclusive (peak in-flight during /serial == 1).
	srv := newConcServer(t, 60*time.Millisecond)
	entries := []CaseEntry{
		concEntry(srv.URL, "a", "/a"),
		{ID: "cfg_only_serial", Name: "cfg_only_serial", Factory: func() ITestCase {
			return &TestCase{
				Config:    NewConfig("cfg_only_serial").SetBaseURL(srv.URL).WithTags("serial"),
				TestSteps: []IStep{NewStep("s").GET("/serial_cfg").Validate().AssertEqual("status_code", 200)},
			}
		}},
		concEntry(srv.URL, "b", "/b"),
	}
	if err := concRunner(&bytes.Buffer{}, srv).WithConcurrency(3).RunSuite(entries); err != nil {
		t.Fatal(err)
	}
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if len(srv.serialIn) != 1 || srv.serialIn[0] != 1 {
		t.Fatalf("Config.Tags serial execution overlapped: %v", srv.serialIn)
	}
}

type cyclicOrExplodingStepsCase struct {
	cfg        *Config
	self       *cyclicOrExplodingStepsCase
	panicSteps bool
}

func (c *cyclicOrExplodingStepsCase) GetConfig() *Config { return c.cfg }
func (c *cyclicOrExplodingStepsCase) GetSteps() []IStep {
	if c.panicSteps {
		panic("GetSteps must NOT be called on env-skipped case")
	}
	return []IStep{NewStep("recurse").CallRefCase(c.self)}
}

func TestCustomCaseCyclicPrewarm(t *testing.T) {
	cyc := &cyclicOrExplodingStepsCase{cfg: NewConfig("cyc").WithID("cyc").SetBaseURL("https://cyc.test")}
	cyc.self = cyc
	r := NewRunner(nil).AllowWithoutEnv().WithOutput(&bytes.Buffer{}).WithReportFormats(ReportFormatNone).WithConcurrency(2)
	err := r.RunSuite([]CaseEntry{{ID: "cyc", Factory: func() ITestCase { return cyc }}})
	if KindOf(err) != ErrConfig || !strings.Contains(err.Error(), "cyclic") {
		t.Fatalf("expected clean ErrConfig cyclic callChain guard without stack overflow, got %v", err)
	}
}

func TestSkippedCaseDoesNotPrewarmSteps(t *testing.T) {
	skipCase := &cyclicOrExplodingStepsCase{
		cfg:        NewConfig("skip_me").WithID("skip_me").WithEnvs("uat"),
		panicSteps: true,
	}
	r := NewRunner(nil).WithEnv("sit").WithOutput(&bytes.Buffer{}).WithReportFormats(ReportFormatNone).WithConcurrency(2)
	if err := r.RunSuite([]CaseEntry{{ID: "skip_me", Envs: []string{"uat"}, Factory: func() ITestCase { return skipCase }}}); err != nil {
		t.Fatalf("env-skipped case must not call GetSteps() or fail: %v", err)
	}
	if st := r.LastReport().Cases[0].State; st != "skipped" {
		t.Fatalf("expected skipped state, got %s", st)
	}
}

func TestWorkerGoexitReportsInternalError(t *testing.T) {
	// Calling runtime.Goexit() directly inside a user callback when wrapped or
	// exiting worker abnormally must report internal_error rather than vanishing as passed.
	srv := newConcServer(t, 10*time.Millisecond)
	entries := []CaseEntry{
		concEntry(srv.URL, "ok1", "/ok1"),
		{ID: "goexit_case", Name: "goexit_case", Factory: func() ITestCase {
			return &TestCase{
				Config: NewConfig("goexit_case").SetBaseURL(srv.URL),
				TestSteps: []IStep{
					NewStep("exit").SetupHook(func(*HookContext) error {
						runtime.Goexit()
						return nil
					}).GET("/never"),
				},
			}
		}},
		concEntry(srv.URL, "ok2", "/ok2"),
	}
	r := concRunner(&bytes.Buffer{}, srv).WithConcurrency(2)
	err := r.RunSuite(entries)
	if KindOf(err) != ErrInternal {
		t.Fatalf("expected ErrInternal on runtime.Goexit(), got %v", err)
	}
	rep := r.LastReport()
	if got := caseIDs(rep); got != "ok1,goexit_case,ok2" || rep.Cases[1].State != "internal_error" {
		t.Fatalf("unexpected report after Goexit: ids=%s state=%s", caseIDs(rep), rep.Cases[1].State)
	}
}

func TestConcurrencyDuplicateTopLevelKey(t *testing.T) {
	// 1. Duplicate top-level "concurrency" key in envs.json must fail closed.
	dir := t.TempDir()
	dupJSON := `{"concurrency":{"default":0},"concurrency":{"default":4}}`
	if err := os.WriteFile(filepath.Join(dir, "envs.json"), []byte(dupJSON), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewRunner(nil).WithWorkDir(dir).effectiveConcurrency("sit"); KindOf(err) != ErrConfig {
		t.Fatalf("duplicate top-level concurrency key must fail closed with ErrConfig, got %v", err)
	}

	// 2. Full RunPlatformContext end-to-end isolates tenant workspace from outer parent envs.json
	// (covering BOTH checkProtectedEnvForDirBounded AND envsConcurrencyForDirBounded!).
	outer := t.TempDir()
	if err := os.WriteFile(filepath.Join(outer, "envs.json"), []byte(`{"protectedEnvs":["sit"],"concurrency":{"sit":0}}`), 0600); err != nil {
		t.Fatal(err)
	}
	tenantDir := filepath.Join(outer, "tenant_a")
	if err := os.MkdirAll(tenantDir, 0700); err != nil {
		t.Fatal(err)
	}
	srv := newConcServer(t, 0)
	pRep, pErr := concRunner(&bytes.Buffer{}, srv).RunPlatform(PlatformRunConfig{
		Env:              "sit",
		TenantID:         "tenant-a",
		ProjectID:        "proj-a",
		BusinessModuleID: "mod-a",
		WorkDir:          tenantDir,
		ReportFormats:    []ReportFormat{ReportFormatNone},
	}, []CaseEntry{concEntry(srv.URL, "p_ok", "/ok")})
	if pErr != nil || pRep == nil || !pRep.Success {
		t.Fatalf("RunPlatform leaked outer parent envs.json into tenant workspace: err=%v rep=%+v", pErr, pRep)
	}

	// 3. Capped UTF-8 worker log buffer never splits multi-byte runes.
	cb := newCappedLogBuffer(10)
	_, _ = cb.Write([]byte("你好世界abc")) // 3+3+3+3 = 12 UTF-8 bytes > 10
	if !utf8.ValidString(cb.String()) || !strings.Contains(cb.String(), "truncated") {
		t.Fatalf("cappedLogBuffer produced invalid UTF-8 or missed truncation notice: %q", cb.String())
	}

	// 4. C08: Global context timeout occurring during final drain() (while worker is inside
	// always_run cleanup after a primary business assertion failure) marks Complete=false!
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cleanupClient := &http.Client{Transport: concRoundTrip(func(req *http.Request) (*http.Response, error) {
		rec := httptest.NewRecorder()
		if req.URL.Path == "/main-fail" {
			rec.WriteHeader(http.StatusBadRequest)
		} else if req.URL.Path == "/cleanup" {
			cancel()
			return nil, ctx.Err()
		}
		resp := rec.Result()
		resp.Request = req
		return resp, nil
	})}
	c08Entries := []CaseEntry{{
		ID: "c08", Name: "c08",
		Factory: func() ITestCase {
			return &TestCase{
				Config: NewConfig("c08").SetBaseURL("https://c08.test"),
				TestSteps: []IStep{
					NewStep("main").POST("/main-fail").Validate().AssertEqual("status_code", 200, "primary fail"),
					NewStep("clean").DELETE("/cleanup").AlwaysRun(),
				},
			}
		},
	}}
	rC08 := NewRunner(nil).AllowWithoutEnv().WithOutput(&bytes.Buffer{}).WithHTTPClient(cleanupClient).WithReportFormats(ReportFormatNone).WithConcurrency(2)
	_ = rC08.RunSuiteContext(ctx, c08Entries)
	if rC08.LastReport().IsComplete() {
		t.Fatal("C08: report must be marked Complete=false when context cancels during final worker drain")
	}
}

type goexitConfigCase struct {
	inner *TestCase
}

func (g *goexitConfigCase) GetConfig() *Config {
	runtime.Goexit()
	return g.inner.GetConfig()
}

func (g *goexitConfigCase) GetSteps() []IStep {
	return g.inner.GetSteps()
}

func TestConcurrentFactoryGoexit(t *testing.T) {
	srv := newConcServer(t, 0)
	for _, conc := range []int{1, 3} {
		repDir := t.TempDir()
		entries := []CaseEntry{
			concEntry(srv.URL, "ok1", "/ok1"),
			{ID: "factory_goexit", Name: "factory_goexit", Factory: func() ITestCase {
				runtime.Goexit()
				return nil
			}},
			{ID: "factorye_goexit", Name: "factorye_goexit", FactoryE: func() (ITestCase, error) {
				runtime.Goexit()
				return nil, nil
			}},
			{ID: "getconfig_goexit", Name: "getconfig_goexit", Factory: func() ITestCase {
				return &goexitConfigCase{inner: &TestCase{Config: NewConfig("gc").SetBaseURL(srv.URL)}}
			}},
			concEntry(srv.URL, "ok2", "/ok2"),
		}
		r := concRunner(&bytes.Buffer{}, srv).WithReportDir(repDir).WithReportFormats(ReportFormatJSON).WithConcurrency(conc)
		err := r.RunSuite(entries)
		if KindOf(err) != ErrInternal {
			t.Fatalf("conc=%d: expected ErrInternal when preparation calls runtime.Goexit, got %v (kind=%v)", conc, err, KindOf(err))
		}
		rep := r.LastReport()
		if rep == nil || caseIDs(rep) != "ok1,factory_goexit,factorye_goexit,getconfig_goexit,ok2" {
			t.Fatalf("conc=%d: unexpected report cases: %+v", conc, rep)
		}
		for _, idx := range []int{1, 2, 3} {
			if rep.Cases[idx].State != "internal_error" || rep.Cases[idx].ErrorKind != ErrInternal {
				t.Fatalf("conc=%d: case[%d] expected internal_error, got %+v", conc, idx, rep.Cases[idx])
			}
		}
		if rep.Cases[0].State != "passed" || rep.Cases[4].State != "passed" {
			t.Fatalf("conc=%d: sibling ok cases did not finish cleanly: %+v", conc, rep.Cases)
		}
		jRep, jErr := LoadRunReportFile(rep.ArtifactPath(repDir, ".journal.ndjson"))
		if jErr != nil || caseIDs(jRep) != "ok1,factory_goexit,factorye_goexit,getconfig_goexit,ok2" {
			t.Fatalf("conc=%d: journal footer not closed cleanly after Factory Goexit: err=%v", conc, jErr)
		}
	}
}

func TestConcurrentCancellationBeforeCommit(t *testing.T) {
	// 1. Cancellation inside TeardownHook (returning nil) MUST block schema baseline commit!
	if checkSchemaUpdateSupported() == nil {
		dir := t.TempDir()
		baseFile := "schemas/cancel_guard.schema.json"
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		okClient := &http.Client{Transport: concRoundTrip(func(req *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			rec.Header().Set("Content-Type", "application/json")
			_, _ = rec.WriteString(`{"code":0,"id":1}`)
			resp := rec.Result()
			resp.Request = req
			return resp, nil
		})}
		entries := []CaseEntry{{
			ID: "cancel_before_commit",
			Factory: func() ITestCase {
				return &TestCase{
					Config: NewConfig("cancel_before_commit").SetBaseURL("https://cancel.test"),
					TestSteps: []IStep{
						NewStep("s").GET("/ok").
							Validate().
							AssertSchemaDrift("$", baseFile).
							TeardownHook(func(*HookContext) error {
								cancel()
								return nil
							}),
					},
				}
			},
		}}
		rUpd := NewRunner(nil).AllowWithoutEnv().WithWorkDir(dir).WithOutput(&bytes.Buffer{}).WithHTTPClient(okClient).WithReportFormats(ReportFormatNone).WithConcurrency(2).WithUpdateSchemas(true)
		uErr := rUpd.RunSuiteContext(ctx, entries)
		if KindOf(uErr) != ErrCancelled {
			t.Fatalf("expected ErrCancelled when context cancelled before schema commit, got %v (kind=%v)", uErr, KindOf(uErr))
		}
		if _, statErr := os.Stat(filepath.Join(dir, baseFile)); !os.IsNotExist(statErr) {
			t.Fatalf("cancelled step still committed schema baseline to disk: %v", statErr)
		}
		if rUpd.LastReport().IsComplete() {
			t.Fatal("cancelled suite must mark report Complete=false")
		}
	}

	// 2. Unified first-error precedence between serial (1) and concurrent (2):
	// Case 1 fails with ErrAssertion while context cancels before Case 2 runs -> both return ErrCancelled and Complete=false.
	for _, conc := range []int{1, 2} {
		suiteCtx, suiteCancel := context.WithCancel(context.Background())
		mixClient := &http.Client{Transport: concRoundTrip(func(req *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			rec.Header().Set("Content-Type", "application/json")
			if req.URL.Path == "/c1" {
				rec.WriteHeader(http.StatusBadRequest)
				_, _ = rec.WriteString(`{"code":400}`)
				suiteCancel()
			} else {
				<-req.Context().Done()
				return nil, req.Context().Err()
			}
			resp := rec.Result()
			resp.Request = req
			return resp, nil
		})}
		twoEntries := []CaseEntry{
			concEntry("https://precedence.test", "c1", "/c1"),
			concEntry("https://precedence.test", "c2", "/c2"),
		}
		rSuite := NewRunner(nil).AllowWithoutEnv().WithOutput(&bytes.Buffer{}).WithHTTPClient(mixClient).WithReportFormats(ReportFormatNone).WithConcurrency(conc)
		sErr := rSuite.RunSuiteContext(suiteCtx, twoEntries)
		suiteCancel()
		if KindOf(sErr) != ErrCancelled {
			t.Fatalf("conc=%d: expected ErrCancelled to take precedence over earlier ErrAssertion, got %v (kind=%v)", conc, sErr, KindOf(sErr))
		}
		if rSuite.LastReport().IsComplete() {
			t.Fatalf("conc=%d: expected Complete=false after cancellation", conc)
		}
	}
}

func TestSuiteCancellationDuringFactory(t *testing.T) {
	// P1-7: When Factory or GetConfig blocks and RunSuiteContext is cancelled / times out,
	// both serial (1) and concurrent (3) schedulers must unblock promptly, mark Complete=false,
	// close the journal footer, and return ErrTimeout / ErrCancelled without wedging!
	srv := newConcServer(t, 0)
	for _, conc := range []int{1, 3} {
		repDir := t.TempDir()
		unblockFactory := make(chan struct{})
		factoryStarted := make(chan struct{})
		ctx, cancel := context.WithCancel(context.Background())

		entries := []CaseEntry{
			concEntry(srv.URL, "ok_fast", "/ok_fast"),
			{ID: "blocked_factory", Name: "blocked_factory", Factory: func() ITestCase {
				close(factoryStarted)
				<-unblockFactory
				return concEntry(srv.URL, "blocked_factory", "/never").Factory()
			}},
			concEntry(srv.URL, "unreached", "/unreached"),
		}
		go func() {
			<-factoryStarted
			cancel()
		}()

		doneCh := make(chan error, 1)
		r := concRunner(&bytes.Buffer{}, srv).WithReportDir(repDir).WithReportFormats(ReportFormatJSON).WithConcurrency(conc)
		go func() {
			doneCh <- r.RunSuiteContext(ctx, entries)
		}()

		select {
		case err := <-doneCh:
			close(unblockFactory)
			if KindOf(err) != ErrCancelled {
				t.Fatalf("conc=%d: expected ErrCancelled while Factory blocked, got %v (kind=%v)", conc, err, KindOf(err))
			}
		case <-time.After(3 * time.Second):
			close(unblockFactory)
			t.Fatalf("conc=%d: RunSuiteContext hung on blocking Factory after ctx cancellation", conc)
		}

		rep := r.LastReport()
		if rep == nil || rep.IsComplete() {
			t.Fatalf("conc=%d: expected incomplete report, got %+v", conc, rep)
		}
		if _, jErr := LoadRunReportFile(rep.ArtifactPath(repDir, ".journal.ndjson")); jErr != nil {
			t.Fatalf("conc=%d: journal footer not written after Factory cancellation: %v", conc, jErr)
		}
	}
}

func TestSerialWorkerGoexit(t *testing.T) {
	// P1-8: Calling runtime.Goexit() inside a step hook at concurrency=1 (serial mode)
	// must NOT kill the caller goroutine; it must record internal_error, run subsequent
	// cases under FailurePolicyContinue, and write a complete journal + report!
	srv := newConcServer(t, 0)
	repDir := t.TempDir()
	entries := []CaseEntry{
		concEntry(srv.URL, "ok1", "/ok1"),
		{ID: "serial_hook_goexit", Name: "serial_hook_goexit", Factory: func() ITestCase {
			return &TestCase{
				Config: NewConfig("serial_hook_goexit").SetBaseURL(srv.URL),
				TestSteps: []IStep{
					NewStep("exit").SetupHook(func(*HookContext) error {
						runtime.Goexit()
						return nil
					}).GET("/never"),
				},
			}
		}},
		concEntry(srv.URL, "ok2", "/ok2"),
	}
	r := concRunner(&bytes.Buffer{}, srv).WithReportDir(repDir).WithReportFormats(ReportFormatJSON).WithConcurrency(1)
	err := r.RunSuite(entries)
	if KindOf(err) != ErrInternal {
		t.Fatalf("expected ErrInternal on serial worker Goexit, got %v (kind=%v)", err, KindOf(err))
	}
	rep := r.LastReport()
	if rep == nil || caseIDs(rep) != "ok1,serial_hook_goexit,ok2" {
		t.Fatalf("unexpected serial Goexit report cases: %+v", rep)
	}
	if rep.Cases[0].State != "passed" || rep.Cases[1].State != "internal_error" || rep.Cases[2].State != "passed" {
		t.Fatalf("unexpected serial Goexit case states: %+v", rep.Cases)
	}
	if jRep, jErr := LoadRunReportFile(rep.ArtifactPath(repDir, ".journal.ndjson")); jErr != nil || caseIDs(jRep) != "ok1,serial_hook_goexit,ok2" {
		t.Fatalf("journal corrupted after serial worker Goexit: err=%v", jErr)
	}
}

func TestStopOnFailUnblocksBlockedFactoryAndSubmoduleProtectedEnv(t *testing.T) {
	// Round 4 P1-04 & P1-05:
	// 1. When Worker 1 triggers stop-on-fail while Entry 2's Factory / FactoryCtx is blocked,
	//    the scheduler unblocks immediately on haltCh (cancelling FactoryCtx cooperatively)
	//    without waiting indefinitely for Entry 2's factory!
	factoryEntered := make(chan struct{})
	factoryExited := make(chan struct{})
	failClient := &http.Client{Transport: concRoundTrip(func(req *http.Request) (*http.Response, error) {
		<-factoryEntered
		rec := httptest.NewRecorder()
		rec.WriteHeader(http.StatusInternalServerError)
		_, _ = rec.WriteString(`{"code":500}`)
		resp := rec.Result()
		resp.Request = req
		return resp, nil
	})}
	entries := []CaseEntry{
		concEntry("https://halt.test", "c_fail", "/fail"),
		{
			ID:   "c_blocked_factory",
			Name: "c_blocked_factory",
			FactoryCtx: func(ctx context.Context) (ITestCase, error) {
				close(factoryEntered)
				defer close(factoryExited)
				<-ctx.Done()
				return nil, ctx.Err()
			},
		},
		concEntry("https://halt.test", "c_after", "/after"),
	}
	doneRun := make(chan error, 1)
	r := NewRunner(nil).WithEnv("sit").WithOutput(&bytes.Buffer{}).WithHTTPClient(failClient).WithReportFormats(ReportFormatNone).WithConcurrency(2).WithFailurePolicy(FailurePolicyStopOnFail)
	go func() {
		doneRun <- r.RunSuite(entries)
	}()
	select {
	case err := <-doneRun:
		if err == nil || !strings.Contains(err.Error(), "c_fail") {
			t.Fatalf("expected c_fail error, got %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("scheduler remained stuck on blocked Factory after stop-on-fail")
	}
	select {
	case <-factoryExited:
	case <-time.After(2 * time.Second):
		t.Fatal("FactoryCtx goroutine was not cancelled when stop-on-fail halted admission")
	}
	if got := caseIDs(r.LastReport()); got != "c_fail" {
		t.Fatalf("expected only c_fail in report, got %s", got)
	}

	// 2. P1-05: Sub-module WorkDir independently declaring protectedEnvs: ["staging"]
	//    must enforce --confirm-env staging even when root workDir does not protect staging!
	wsRoot := t.TempDir()
	modA := filepath.Join(wsRoot, "module-a")
	_ = os.MkdirAll(modA, 0700)
	_ = os.WriteFile(filepath.Join(wsRoot, "envs.json"), []byte(`{"protectedEnvs":["pro"]}`), 0600)
	_ = os.WriteFile(filepath.Join(modA, "envs.json"), []byte(`{"protectedEnvs":["staging"],"concurrency":{"staging":4}}`), 0600)

	srv := newConcServer(t, 0)
	modEntries := []CaseEntry{{
		ID:      "mod_case",
		WorkDir: modA,
		Factory: concEntry(srv.URL, "mod_case", "/ok").Factory,
	}}
	gErr := concRunner(&bytes.Buffer{}, srv).WithWorkDir(wsRoot).WithEnv("staging").RunSuite(modEntries)
	if KindOf(gErr) != ErrGate {
		t.Fatalf("expected ErrGate when sub-module envs.json marks staging protected without --confirm-env, got %v", gErr)
	}
	if okErr := concRunner(&bytes.Buffer{}, srv).WithWorkDir(wsRoot).WithEnv("staging").WithConfirmEnv("staging").RunSuite(modEntries); okErr != nil {
		t.Fatalf("expected confirmed staging run to succeed, got %v", okErr)
	}
}

type onceThenBlockConfigCase struct {
	calls atomic.Int32
	cfg   *Config
	steps []IStep
	unblk chan struct{}
}

func (c *onceThenBlockConfigCase) GetConfig() *Config {
	if c.calls.Add(1) > 1 {
		<-c.unblk
	}
	return c.cfg
}

func (c *onceThenBlockConfigCase) GetSteps() []IStep {
	return c.steps
}

func TestCancelDuringRepeatedGetConfig(t *testing.T) {
	// Round 5 P1-05: prepareSuiteEntry snapshots GetConfig() once via
	// cachedConfigTestCase so worker execution never invokes a custom ITestCase's
	// GetConfig() a second time without cancellation protection.
	srv := newConcServer(t, 0)
	unblk := make(chan struct{})
	defer close(unblk)

	custom := &onceThenBlockConfigCase{
		cfg:   NewConfig("cached_cfg").WithID("cached_cfg").SetBaseURL(srv.URL),
		steps: []IStep{NewStep("ok").GET("/ok").Validate().AssertEqual("status_code", 200)},
		unblk: unblk,
	}
	entries := []CaseEntry{{
		ID:      "cached_cfg",
		Factory: func() ITestCase { return custom },
	}}

	for _, conc := range []int{1, 4} {
		custom.calls.Store(0)
		done := make(chan error, 1)
		go func() {
			done <- concRunner(&bytes.Buffer{}, srv).WithConcurrency(conc).RunSuite(entries)
		}()
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("conc=%d unexpected error: %v", conc, err)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("conc=%d worker called GetConfig() a second time and blocked!", conc)
		}
		if got := custom.calls.Load(); got != 1 {
			t.Fatalf("conc=%d expected GetConfig() to be called exactly once, got %d", conc, got)
		}
	}
}

func TestStopBeforeFactoryAdmission(t *testing.T) {
	// Round 5 P1-06: Once stop-on-fail halts admission, no subsequent entry's
	// side-effecting Factory may be admitted or invoked.
	failDone := make(chan struct{})
	holdOK := make(chan struct{})
	var thirdFactoryCalls atomic.Int32

	client := &http.Client{Transport: concRoundTrip(func(req *http.Request) (*http.Response, error) {
		if req.URL.Path == "/hold" {
			<-holdOK
		}
		rec := httptest.NewRecorder()
		rec.Header().Set("Content-Type", "application/json")
		if req.URL.Path == "/fail" {
			rec.WriteHeader(500)
			_, _ = rec.WriteString(`{"ok":false}`)
		} else {
			rec.WriteHeader(200)
			_, _ = rec.WriteString(`{"ok":true}`)
		}
		resp := rec.Result()
		resp.Request = req
		return resp, nil
	})}

	entries := []CaseEntry{
		concEntry("https://admit.test", "c1_fail", "/fail"),
		concEntry("https://admit.test", "c2_hold", "/hold"),
		{
			ID:   "c3_side_effect_factory",
			Name: "c3_side_effect_factory",
			Factory: func() ITestCase {
				thirdFactoryCalls.Add(1)
				return concEntry("https://admit.test", "c3_side_effect_factory", "/after").Factory()
			},
		},
	}

	r := NewRunner(nil).AllowWithoutEnv().WithOutput(&bytes.Buffer{}).WithHTTPClient(client).WithReportFormats(ReportFormatNone).WithConcurrency(2).WithFailurePolicy(FailurePolicyStopOnFail)
	r.onWorkerDone = func(id string) {
		if id == "c1_fail" {
			close(failDone)
		}
	}
	go func() {
		<-failDone
		close(holdOK)
	}()

	err := r.RunSuite(entries)
	if err == nil {
		t.Fatal("expected c1_fail error")
	}
	if got := thirdFactoryCalls.Load(); got != 0 {
		t.Fatalf("side-effecting Factory after stop-on-fail was invoked %d time(s); expected 0", got)
	}
}

func TestFactoryResumingAfterCancelSkipsGetConfig(t *testing.T) {
	// Round 6 P1-03: If a legacy non-context Factory blocks until after Suite
	// cancellation and subsequently returns a valid ITestCase, the abandoned
	// preparation goroutine must exit immediately without invoking GetConfig()
	// or GetSteps().
	factoryEntered := make(chan struct{})
	releaseFactory := make(chan struct{})
	prepDone := make(chan struct{})
	var getConfigCalls atomic.Int32

	custom := &onceThenBlockConfigCase{
		cfg:   NewConfig("after_cancel"),
		steps: []IStep{NewStep("s").GET("/x")},
		unblk: make(chan struct{}),
	}

	ctx, cancel := context.WithCancel(context.Background())
	entries := []CaseEntry{{
		ID: "slow_legacy_factory",
		Factory: func() ITestCase {
			close(factoryEntered)
			<-releaseFactory
			// Record post-factory exit via a tiny deferred signal after Factory returns.
			go func() {
				time.Sleep(25 * time.Millisecond)
				close(prepDone)
			}()
			return &countingConfigWrapper{inner: custom, calls: &getConfigCalls}
		},
	}}

	go func() {
		<-factoryEntered
		cancel()
	}()

	err := NewRunner(nil).AllowWithoutEnv().WithOutput(&bytes.Buffer{}).WithReportFormats(ReportFormatNone).WithConcurrency(2).RunSuiteContext(ctx, entries)
	if KindOf(err) != ErrCancelled {
		t.Fatalf("expected ErrCancelled, got %v", err)
	}
	// Now let the legacy Factory unblock and return after Suite already returned.
	close(releaseFactory)
	<-prepDone
	if got := getConfigCalls.Load(); got != 0 {
		t.Fatalf("GetConfig() was invoked %d time(s) after Suite cancellation; expected 0", got)
	}
}

type countingConfigWrapper struct {
	inner ITestCase
	calls *atomic.Int32
}

func (w *countingConfigWrapper) GetConfig() *Config {
	w.calls.Add(1)
	return w.inner.GetConfig()
}

func (w *countingConfigWrapper) GetSteps() []IStep {
	return w.inner.GetSteps()
}

func TestConcurrentFileSinkPathAlias(t *testing.T) {
	// Two concurrent workers writing to the same physical CSV sink file via a
	// real directory path and an in-workspace symlinked directory alias must
	// share one handle/mutex (1 header + 2 rows, zero O_TRUNC clobbering).
	dir := t.TempDir()
	realOut := filepath.Join(dir, "real_out")
	if err := os.MkdirAll(realOut, 0700); err != nil {
		t.Fatal(err)
	}
	aliasOut := filepath.Join(dir, "alias_out")
	if err := os.Symlink("real_out", aliasOut); err == nil {
		srv := newConcServer(t, 10*time.Millisecond)
		mkSinkEntry := func(id, sinkRel string) CaseEntry {
			return CaseEntry{
				ID: id,
				Factory: func() ITestCase {
					return &TestCase{
						Config: NewConfig(id).WithID(id).SetBaseURL(srv.URL).WithVariables(map[string]any{"cid": id}),
						TestSteps: []IStep{
							NewStep("s").GET("/" + id).
								SinkTo(NewCSVFileSink(sinkRel).Columns("cid", "$cid")),
						},
					}
				},
			}
		}
		r := concRunner(&bytes.Buffer{}, srv).WithWorkDir(dir).WithConcurrency(2)
		if err := r.RunSuite([]CaseEntry{
			mkSinkEntry("w1", "real_out/shared.csv"),
			mkSinkEntry("w2", "alias_out/shared.csv"),
		}); err != nil {
			t.Fatalf("concurrent aliased CSV sink failed: %v", err)
		}
		raw, err := os.ReadFile(filepath.Join(realOut, "shared.csv"))
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
		if len(lines) != 3 || lines[0] != "cid" {
			t.Fatalf("expected 1 CSV header + 2 rows without clobbering, got %d lines:\n%s", len(lines), string(raw))
		}
	}
}

func TestConcurrentFileSinkCaseInsensitiveAliasNoDataLoss(t *testing.T) {
	// P1-01: On case-insensitive filesystems (macOS APFS, Windows NTFS), two
	// concurrent workers writing to "Blue.csv" and "blue.csv" in default
	// non-append mode must share the same physical file handle without a second
	// O_TRUNC wiping out the first worker's row. On case-sensitive filesystems,
	// both files remain distinct.
	dir := t.TempDir()
	srv := newConcServer(t, 10*time.Millisecond)
	mkEntry := func(id, fileName string) CaseEntry {
		return CaseEntry{
			ID: id,
			Factory: func() ITestCase {
				return &TestCase{
					Config: NewConfig(id).WithID(id).SetBaseURL(srv.URL).WithVariables(map[string]any{"cid": id}),
					TestSteps: []IStep{
						NewStep("s").GET("/" + id).
							SinkTo(NewCSVFileSink(fileName).Columns("cid", "$cid")),
					},
				}
			},
		}
	}
	r := concRunner(&bytes.Buffer{}, srv).WithWorkDir(dir).WithConcurrency(2)
	if err := r.RunSuite([]CaseEntry{
		mkEntry("Blue", "Blue.csv"),
		mkEntry("blue", "blue.csv"),
	}); err != nil {
		t.Fatalf("concurrent case-aliased CSV sink failed: %v", err)
	}

	if isDirCaseInsensitive(dir) {
		raw, err := os.ReadFile(filepath.Join(dir, "Blue.csv"))
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
		if len(lines) != 3 || lines[0] != "cid" {
			t.Fatalf("case-insensitive volume lost CSV row to second O_TRUNC (got %d lines):\n%s", len(lines), string(raw))
		}
		content := string(raw)
		if !strings.Contains(content, "\nBlue") || !strings.Contains(content, "\nblue") {
			t.Fatalf("expected both Blue and blue rows in CSV, got:\n%s", content)
		}
	} else {
		for _, fn := range []string{"Blue.csv", "blue.csv"} {
			raw, err := os.ReadFile(filepath.Join(dir, fn))
			if err != nil {
				t.Fatal(err)
			}
			lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
			if len(lines) != 2 || lines[0] != "cid" {
				t.Fatalf("case-sensitive volume expected 1 header + 1 row in %s, got:\n%s", fn, string(raw))
			}
		}
	}
}

func BenchmarkConcurrentSuite(b *testing.B) {
	client := &http.Client{Transport: concRoundTrip(func(req *http.Request) (*http.Response, error) {
		rec := httptest.NewRecorder()
		rec.Header().Set("Content-Type", "application/json")
		_, _ = rec.WriteString(`{"code":0,"ok":true}`)
		resp := rec.Result()
		resp.Request = req
		return resp, nil
	})}
	entries := make([]CaseEntry, 16)
	for i := range entries {
		id := fmt.Sprintf("bench_%d", i)
		entries[i] = concEntry("https://bench.test", id, "/"+id)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		r := NewRunner(nil).AllowWithoutEnv().WithOutput(&bytes.Buffer{}).WithHTTPClient(client).WithReportFormats(ReportFormatNone).WithConcurrency(4)
		if err := r.RunSuite(entries); err != nil {
			b.Fatal(err)
		}
	}
}

func TestRunSuiteScrubsReturnedErrorAndEarlyPlatformVars(t *testing.T) {
	const (
		longPlatSecret  = "plat_secret_token_998877"
		shortPlatSecret = "violet"
	)
	for _, conc := range []int{1, 3} {
		t.Run(fmt.Sprintf("conc_%d", conc), func(t *testing.T) {
			dir := t.TempDir()
			reportDir := filepath.Join(dir, "reports")
			entries := []CaseEntry{
				{
					ID:      "cfg_fail_with_plat_secret",
					WorkDir: dir,
					Factory: func() ITestCase {
						return &TestCase{
							Config: NewConfig("cfg_fail").
								WithConfigFile("missing_$api_token.json"),
							TestSteps: []IStep{NewStep("s").GET("https://unused.test/x").Validate()},
						}
					},
				},
				{
					ID:      "factory_panic_with_plat_secret",
					WorkDir: dir,
					Factory: func() ITestCase {
						panic("factory exploded: " + longPlatSecret + " token=" + shortPlatSecret)
					},
				},
				{
					ID:      "step_panic_with_plat_secret",
					WorkDir: dir,
					Factory: func() ITestCase {
						return &TestCase{
							Config: NewConfig("step_panic").SetBaseURL("https://unused.test"),
							TestSteps: []IStep{
								NewStep("boom").SetupHook(func(ctx *HookContext) error {
									panic("hook exploded: " + longPlatSecret + " password=" + shortPlatSecret)
								}).GET("/x").Validate(),
							},
						}
					},
				},
			}
			var out bytes.Buffer
			r := NewRunner(nil).
				AllowWithoutEnv().
				WithWorkDir(dir).
				WithReportDir(reportDir).
				WithReportFormats(ReportFormatAll).
				WithConcurrency(conc).
				WithRedact(RedactStrict, true).
				WithPlatformVars(map[string]any{
					"api_token": longPlatSecret,
					"password":  shortPlatSecret,
				}).
				WithOutput(&out)

			runErr := r.RunSuite(entries)
			if runErr == nil {
				t.Fatal("expected suite error")
			}
			for _, sec := range []string{longPlatSecret, shortPlatSecret} {
				if strings.Contains(runErr.Error(), sec) {
					t.Fatalf("conc=%d returned error leaked %q: %v", conc, sec, runErr)
				}
				if strings.Contains(out.String(), sec) {
					t.Fatalf("conc=%d console output leaked %q:\n%s", conc, sec, out.String())
				}
			}
			_ = filepath.WalkDir(reportDir, func(path string, d os.DirEntry, wErr error) error {
				if wErr != nil || d.IsDir() {
					return wErr
				}
				raw, rErr := os.ReadFile(path)
				if rErr != nil {
					t.Fatal(rErr)
				}
				for _, sec := range []string{longPlatSecret, shortPlatSecret} {
					if bytes.Contains(raw, []byte(sec)) {
						t.Fatalf("conc=%d report %s leaked %q:\n%s", conc, filepath.Base(path), sec, string(raw))
					}
				}
				return nil
			})
		})
	}
}

func TestFileSinkShorthandBaselineProtectionRoleIsolationAndAliasClose(t *testing.T) {
	client := &http.Client{Transport: concRoundTrip(func(req *http.Request) (*http.Response, error) {
		rec := httptest.NewRecorder()
		rec.Header().Set("Content-Type", "application/json")
		_, _ = rec.WriteString(`{"ok":true,"id":"row1"}`)
		resp := rec.Result()
		resp.Request = req
		return resp, nil
	})}

	// 1. Shorthand baselines (without "fox.response-schema/v1" or ".schema.json") must never be truncated by FileSink.
	for idx, shorthand := range []string{
		`{"type":"object","fields":{"ok":{"type":"boolean"}}}`,
		`{"root":{"type":"object","fields":{"ok":{"type":"boolean"}}}}`,
	} {
		dir := t.TempDir()
		relName := fmt.Sprintf("contract_%d.json", idx)
		absTarget := filepath.Join(dir, relName)
		if err := os.WriteFile(absTarget, []byte(shorthand), 0600); err != nil {
			t.Fatal(err)
		}
		tc := &TestCase{
			Config: NewConfig("clobber_attempt").SetBaseURL("https://sinkguard.test"),
			TestSteps: []IStep{
				NewStep("s").GET("/ok").SinkTo(NewCSVFileSink(relName).Columns("ok", "$.ok")).Validate(),
			},
		}
		err := NewRunner(nil).AllowWithoutEnv().WithWorkDir(dir).WithOutput(&bytes.Buffer{}).WithHTTPClient(client).WithReportFormats(ReportFormatNone).Run(tc)
		if KindOf(err) != ErrConfig {
			t.Fatalf("shorthand #%d expected ErrConfig refusing baseline overwrite, got %v", idx, err)
		}
		gotBytes, rErr := os.ReadFile(absTarget)
		if rErr != nil || string(gotBytes) != shorthand {
			t.Fatalf("shorthand #%d baseline was mutated on disk! got=%q err=%v", idx, string(gotBytes), rErr)
		}
	}

	// 2. Read-only AssertSchemaDrift and FileSink targeting same file or parent/child prefix must fail closed.
	dir := t.TempDir()
	sharedRel := "contracts/shared.txt"
	_ = os.MkdirAll(filepath.Join(dir, "contracts"), 0700)
	// Write a non-schema file first? No, write a valid baseline for read-only drift, then test sink->drift and drift->sink!
	validBase := `{"type":"object","fields":{"ok":{"type":"boolean"},"id":{"type":"string"}}}`
	_ = os.WriteFile(filepath.Join(dir, sharedRel), []byte(validBase), 0600)

	tcDriftThenSink := &TestCase{
		Config: NewConfig("drift_then_sink").SetBaseURL("https://sinkguard.test"),
		TestSteps: []IStep{
			NewStep("s1").GET("/ok").Validate().AssertSchemaDrift("$", sharedRel),
			NewStep("s2").GET("/ok").SinkTo(NewLineFileSink(sharedRel).Format("$id")).Validate(),
		},
	}
	if err := NewRunner(nil).AllowWithoutEnv().WithWorkDir(dir).WithOutput(&bytes.Buffer{}).WithHTTPClient(client).WithReportFormats(ReportFormatNone).Run(tcDriftThenSink); err == nil {
		t.Fatal("expected role conflict between schema_baseline and file_sink")
	}

	// Parent/child hierarchy conflict: FileSink at "out/node" vs read-only schema_drift at "out/node/child.schema.json".
	dir2 := t.TempDir()
	tcHierarchy := &TestCase{
		Config: NewConfig("hierarchy_conflict").SetBaseURL("https://sinkguard.test"),
		TestSteps: []IStep{
			NewStep("s1").GET("/ok").SinkTo(NewCSVFileSink("out/node").Columns("ok", "$.ok")).Validate(),
			NewStep("s2").GET("/ok").Validate().AssertSchemaDrift("$", "out/node/child.schema.json"),
		},
	}
	hErr := NewRunner(nil).AllowWithoutEnv().WithWorkDir(dir2).WithOutput(&bytes.Buffer{}).WithHTTPClient(client).WithReportFormats(ReportFormatNone).Run(tcHierarchy)
	if hErr == nil {
		t.Fatal("expected directory hierarchy overlap error")
	}

	// Failed sinkFormatRow (missing variable on SinkOnPass) must NOT poison outputRoles for schema_baseline!
	if checkSchemaUpdateSupported() == nil {
		dir3 := t.TempDir()
		targetRel := "schemas/unpoisoned.schema.json"
		tcUnpoisoned := &TestCase{
			Config: NewConfig("unpoisoned").SetBaseURL("https://sinkguard.test"),
			TestSteps: []IStep{
				NewStep("fail_format").GET("/ok").ContinueOnError().SinkTo(NewLineFileSink(targetRel).Format("$missing_var_xyz")).Validate(),
				NewStep("record_schema").GET("/ok").Validate().AssertSchemaDrift("$", targetRel),
			},
		}
		r := NewRunner(nil).AllowWithoutEnv().WithWorkDir(dir3).WithOutput(&bytes.Buffer{}).WithHTTPClient(client).WithReportFormats(ReportFormatNone).WithUpdateSchemas(true)
		_ = r.Run(tcUnpoisoned)
		if _, statErr := os.Stat(filepath.Join(dir3, targetRel)); statErr != nil {
			t.Fatalf("failed sinkFormatRow poisoned outputRoles and blocked subsequent schema_baseline commit: %v (rep=%+v)", statErr, r.LastReport().Cases[0].Steps)
		}
	}

	// 3. Hardlinked FileSink aliases sharing one *sinkFileHandle must close cleanly once without double-close error.
	if runtime.GOOS != "windows" {
		dir4 := t.TempDir()
		pA := filepath.Join(dir4, "first.csv")
		pB := filepath.Join(dir4, "hardlink_second.csv")
		if err := os.WriteFile(pA, nil, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Link(pA, pB); err != nil {
			t.Skipf("hard link unsupported: %v", err)
		}
		tcHardlink := &TestCase{
			Config: NewConfig("hardlink_close").SetBaseURL("https://sinkguard.test"),
			TestSteps: []IStep{
				NewStep("s1").GET("/ok").Extract().WithJSONPath("$.id", "id").SinkTo(NewCSVFileSink("first.csv").Append().Columns("id", "$id")).Validate(),
				NewStep("s2").GET("/ok").Extract().WithJSONPath("$.id", "id").SinkTo(NewCSVFileSink("hardlink_second.csv").Append().Columns("id", "$id")).Validate(),
			},
		}
		if err := NewRunner(nil).AllowWithoutEnv().WithWorkDir(dir4).WithOutput(&bytes.Buffer{}).WithHTTPClient(client).WithReportFormats(ReportFormatNone).Run(tcHardlink); err != nil {
			t.Fatalf("hardlink alias closeAll failed (double close?): %v", err)
		}
	}
}
