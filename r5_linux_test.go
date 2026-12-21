package main

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// The end of a scan reads and writes scan history. On a slow disk that must not hold up the
// window: here an earlier scan's file is a pipe nobody writes to yet.
func TestR5SlowHistoryDiskDoesNotFreezeTheWindow(t *testing.T) {
	fakeNet(t, map[string]string{"192.0.2.1": "74:AC:B9:00:00:01"})
	app, srv := newProfileApp(t)
	sc := app.sc()
	if err := os.MkdirAll(filepath.Join(sc.histDir, historyDir), 0o755); err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(sc.histDir, historyDir, "scan-20260101-000000.json")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skip(err)
	}
	if c, j := call(t, srv, "POST", "/api/scan", "secret-token", ScanRequest{Range: "192.0.2.1-2"}); c != 200 {
		t.Fatal(c, j)
	}
	// Opening for writing succeeds once the scan's end is reading the pipe.
	w, err := os.OpenFile(fifo, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	got := make(chan struct{})
	go func() { sc.snapshot(-1); close(got) }()
	select {
	case <-got:
	case <-time.After(2 * time.Second):
		t.Error("the window's data was blocked while the disk was busy")
	}
	os.Remove(fifo)
	w.Close()
	waitIdle(t, srv)
	if n := len(listHistory(sc.histDir)); n != 1 {
		t.Errorf("%d scans in the history, want 1", n)
	}
}
