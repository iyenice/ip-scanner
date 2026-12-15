package main

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
)

const exportsDir = "IPScanner-exports"

// apiExportCSV saves the CSV the page built into IPScanner-exports next to the exe
// (portable: not the Downloads folder) and shows the folder. The name comes in the
// X-Name header and must match IPScanner-[iperf3-]YYYY-MM-DD-HHMM.csv; the body is the file.
func (a *App) apiExportCSV(w http.ResponseWriter, r *http.Request) {
	name := r.Header.Get("X-Name")
	if !isExportName(name) {
		fail(w, 400, "bad file name")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 8<<20))
	if err != nil {
		fail(w, 400, "The list is too large to export")
		return
	}
	dir := filepath.Join(a.topDir(), exportsDir)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		fail(w, 500, "Could not create "+exportsDir+": "+err.Error())
		return
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, body, 0o644); err != nil {
		fail(w, 500, "Could not save the CSV: "+err.Error())
		return
	}
	opened := shellOpenFn(dir) == nil
	writeJSON(w, 200, map[string]any{"ok": true, "path": path, "folder": exportsDir, "name": name, "opened": opened})
}
