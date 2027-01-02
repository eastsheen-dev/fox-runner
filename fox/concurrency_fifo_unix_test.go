//go:build unix

package fox

import (
	"bytes"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestFileSinkNonRegularFIFOUnix(t *testing.T) {
	// Pointing FileSink at a named pipe (FIFO) must fail closed immediately
	// with ErrConfig via Lstat without blocking on open().
	dir := t.TempDir()
	fifoPath := filepath.Join(dir, "trap.fifo")
	if err := syscall.Mkfifo(fifoPath, 0600); err != nil {
		t.Skipf("mkfifo unsupported in test dir: %v", err)
	}
	srv := newConcServer(t, 0)
	done := make(chan error, 1)
	go func() {
		tc := &TestCase{
			Config: NewConfig("fifo_sink").SetBaseURL(srv.URL),
			TestSteps: []IStep{
				NewStep("s").GET("/ok").SinkTo(NewLineFileSink("trap.fifo").Format("hello")),
			},
		}
		done <- concRunner(&bytes.Buffer{}, srv).WithWorkDir(dir).Run(tc)
	}()
	select {
	case fErr := <-done:
		if KindOf(fErr) != ErrConfig {
			t.Fatalf("expected ErrConfig on FIFO sink target, got %v", fErr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("FileSink hung opening a FIFO special file!")
	}
}
