package fox

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestSinkManagerConcurrentWritesUnderRace(t *testing.T) {
	workDir := t.TempDir()
	sm := newSinkManager()

	const workers = 20
	const rowsPerWorker = 15

	csvSink := NewCSVFileSink("concurrent/tokens.csv").
		Columns("worker", "$w", "idx", "$i", "status", "$_step_status")
	jsonlSink := NewJSONLFileSink("concurrent/tokens.jsonl").
		Fields("worker", "$w", "idx", "$i", "status", "$_step_status")

	var wg sync.WaitGroup
	errCh := make(chan error, workers*rowsPerWorker*2)

	for w := 0; w < workers; w++ {
		w := w
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < rowsPerWorker; i++ {
				sc := newVarScope("sit", nil)
				sc.setSessionVar("w", fmt.Sprintf("W%02d", w))
				sc.setSessionVar("i", i)
				meta := map[string]any{
					"_step_status":      "passed",
					"_step_error":       "",
					"_step_duration_ms": int64(5),
					"_step_name":        "step",
				}
				if err := sm.writeRecord("step", csvSink, sc, workDir, workDir, false, true, meta); err != nil {
					errCh <- err
					return
				}
				if err := sm.writeRecord("step", jsonlSink, sc, workDir, workDir, false, true, meta); err != nil {
					errCh <- err
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent writeRecord error: %v", err)
	}
	if err := sm.closeAll(); err != nil {
		t.Fatalf("closeAll error: %v", err)
	}

	csvRaw, err := os.ReadFile(filepath.Join(workDir, "concurrent/tokens.csv"))
	if err != nil {
		t.Fatalf("read concurrent CSV: %v", err)
	}
	csvLines := strings.Split(strings.TrimSpace(string(csvRaw)), "\n")
	wantCSVLines := 1 + workers*rowsPerWorker
	if len(csvLines) != wantCSVLines {
		t.Fatalf("expected %d CSV lines (1 header + %d rows), got %d", wantCSVLines, workers*rowsPerWorker, len(csvLines))
	}
	if csvLines[0] != "worker,idx,status" {
		t.Fatalf("expected single header at line 0, got %q", csvLines[0])
	}

	jsonlRaw, err := os.ReadFile(filepath.Join(workDir, "concurrent/tokens.jsonl"))
	if err != nil {
		t.Fatalf("read concurrent JSONL: %v", err)
	}
	jsonlLines := strings.Split(strings.TrimSpace(string(jsonlRaw)), "\n")
	if len(jsonlLines) != workers*rowsPerWorker {
		t.Fatalf("expected %d JSONL lines, got %d", workers*rowsPerWorker, len(jsonlLines))
	}
}
