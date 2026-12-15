package main

import (
	"context"
	"errors"
	"html"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Network check reports: the last result in memory, "Save report" writes one self-contained
// HTML file to IPScanner-reports\ in the top data folder (next to the exe), last 20 kept.

const (
	reportsDir  = "IPScanner-reports"
	reportsKeep = 20
)

// topDir is the folder next to the exe.
func (a *App) topDir() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.rootDir != "" {
		return a.rootDir
	}
	return a.dataDir
}

// reportCSS: dark on screen, light when printed.
const reportCSS = `<style>
:root{--bg:#0f1318;--panel:#161b22;--line:#2a323d;--text:#e6edf3;--muted:#9aa7b4;--ok:#3ddc97;--warn:#ffc266;--bad:#ff6b6b;--info:#7cb7ff}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:14px/1.5 "Segoe UI",system-ui,sans-serif;padding:28px}
.wrap{max-width:900px;margin:0 auto}h1{font-size:22px;margin:0 0 4px}.sub{color:var(--muted);font-size:13px}
.verdict{margin:20px 0;padding:18px 20px;border-radius:10px;border:1px solid var(--line);background:var(--panel);display:flex;gap:16px;align-items:center}
.verdict b{font-size:24px}.v-good b{color:var(--ok)}.v-some b{color:var(--warn)}.v-problems b{color:var(--bad)}.v-incomplete b{color:var(--warn)}
.item{border:1px solid var(--line);background:var(--panel);border-radius:10px;padding:12px 16px;margin:10px 0;break-inside:avoid}
.ih{display:flex;gap:10px;align-items:baseline}.tag{font:600 11px Consolas,monospace;padding:2px 7px;border-radius:4px;border:1px solid}
.s-pass{color:var(--ok)}.s-warn{color:var(--warn)}.s-fail{color:var(--bad)}.s-info{color:var(--info)}.s-skip{color:var(--muted)}
.title{font-weight:600}.text{margin-top:4px}.adv{margin-top:6px;color:var(--warn)}.adv:before{content:"What to do: ";font-weight:600}
ul{margin:6px 0 0;padding-left:18px;color:var(--muted);font-size:13px}.foot{margin-top:24px;color:var(--muted);font-size:12px}
@media print{body{background:#fff;color:#111;padding:0}.item,.verdict{background:#fff;border-color:#bbb}.sub,ul,.foot{color:#444}
.s-pass{color:#0a7a4a}.s-warn,.adv{color:#9a5b00}.s-fail{color:#b00020}.s-info{color:#1a5fb4}.v-good b{color:#0a7a4a}.v-some b{color:#9a5b00}.v-problems b{color:#b00020}}
</style>`

// reportHTML renders a finished report as one self-contained page. Every value from the
// report is escaped with html.EscapeString (text and attribute values alike).
func reportHTML(r *NetReport) ([]byte, error) {
	e := html.EscapeString
	var b strings.Builder
	when := r.Started.Format("Monday 2 January 2006, 15:04")
	b.WriteString(`<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Network check · ` + e(when) + `</title>
` + reportCSS + `</head><body><div class="wrap">
<h1>Network check</h1>
<div class="sub">` + e(when))
	if r.Profile != "" {
		b.WriteString(" · profile " + e(r.Profile))
	}
	if r.Range != "" {
		b.WriteString(" · " + e(r.Range))
	}
	b.WriteString(" · took " + e(fmtDuration(r.Finished.Sub(r.Started))) + "</div>\n")
	b.WriteString(`<div class="verdict v-` + e(r.Verdict) + `"><b>` + e(r.VerdictText) + `</b><span>` + e(r.countsText()))
	if r.Stopped {
		b.WriteString(" · the check was stopped early")
	}
	b.WriteString("</span></div>\n")
	for _, it := range sortedItems(r.Items) {
		b.WriteString(`<div class="item"><div class="ih"><span class="tag s-` + e(it.Status) + `">` + e(statusWord[it.Status]) + `</span><span class="title">` + e(it.Title) + "</span></div>\n")
		b.WriteString(`<div class="text">` + e(it.Text) + "</div>")
		if it.Advice != "" && (it.Status == stWarn || it.Status == stFail || it.ID == "guessed") {
			b.WriteString(`<div class="adv">` + e(it.Advice) + "</div>")
		}
		if len(it.Details) > 0 {
			b.WriteString("\n<ul>")
			for _, d := range it.Details {
				b.WriteString("<li>" + e(d.Text) + "</li>")
			}
			b.WriteString("</ul>")
		}
		b.WriteString("</div>\n")
	}
	b.WriteString(`<div class="foot">Made by ` + e(r.App) + ` on this PC. Everything towards devices only reads; no device was signed in to.</div>
</div></body></html>
`)
	return []byte(b.String()), nil
}

// saveReport writes the report file and keeps the newest reportsKeep.
func saveReport(top string, r *NetReport) (string, error) {
	if r == nil || r.Finished.IsZero() {
		return "", errors.New("no finished check to save")
	}
	dir := filepath.Join(top, reportsDir)
	if err := mkdirAll(dir); err != nil {
		return "", err
	}
	page, err := reportHTML(r)
	if err != nil {
		return "", err
	}
	name := "IPScanner-report-" + r.ID + ".html"
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, page, 0o644); err != nil {
		return "", err
	}
	names := listReports(top)
	if !writesAllowed() {
		names = nil // read-only: a new report is saved, old ones are left alone
	}
	for _, old := range names[min(len(names), reportsKeep):] {
		_ = os.Remove(filepath.Join(dir, old))
	}
	return path, nil
}

// listReports: saved report file names, newest first.
func listReports(top string) []string {
	ents, _ := os.ReadDir(filepath.Join(top, reportsDir))
	out := []string{}
	for _, e := range ents {
		if !e.IsDir() && isReportName(e.Name()) {
			out = append(out, e.Name())
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(out)))
	return out
}

// ---- API ----

func (a *App) registerNetCheck(api func(path, method string, fn func(w http.ResponseWriter, r *http.Request))) {
	api("/api/netcheck", "GET|POST", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" { // the last finished report and the running job, if any
			a.mu.Lock()
			last, job := a.lastReport, a.checkJob
			a.mu.Unlock()
			out := map[string]any{"last": last, "reports": listReports(a.topDir())}
			if job != nil {
				out["job"] = job.view()
			}
			writeJSON(w, 200, out)
			return
		}
		var req struct {
			Ports bool `json:"ports"`
		}
		if err := readJSON(r, &req); err != nil {
			fail(w, 400, "bad request")
			return
		}
		j := a.jobm().start("netcheck", func(ctx context.Context, j *Job) (any, error) {
			rep, err := a.runNetCheck(ctx, j, req.Ports)
			if rep != nil && !rep.Stopped {
				a.mu.Lock()
				a.lastReport = rep
				a.mu.Unlock()
				kind := "check-good"
				if rep.Counts[stFail] > 0 {
					kind = "check-bad"
				} else if rep.Counts[stWarn] > 0 {
					kind = "check-warn"
				}
				a.logEvent(Event{Kind: kind, Text: "Network check: " + rep.countsText()})
			}
			return rep, err
		})
		a.mu.Lock()
		a.checkJob = j
		a.mu.Unlock()
		writeJSON(w, 200, j.view())
	})
	api("/api/netcheck/save", "POST", func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		last := a.lastReport
		a.mu.Unlock()
		path, err := saveReport(a.topDir(), last)
		if err != nil {
			fail(w, 400, err.Error())
			return
		}
		opened := shellOpenFn(path) == nil
		writeJSON(w, 200, map[string]any{"ok": true, "name": filepath.Base(path), "path": path, "opened": opened, "reports": listReports(a.topDir())})
	})
	api("/api/netcheck/open", "POST", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Name string `json:"name"`
		}
		if err := readJSON(r, &req); err != nil {
			fail(w, 400, "bad request")
			return
		}
		top := a.topDir()
		found := false
		for _, n := range listReports(top) {
			found = found || n == req.Name
		}
		if !found || strings.ContainsAny(req.Name, `/\`) {
			fail(w, 400, "unknown report")
			return
		}
		if err := shellOpenFn(filepath.Join(top, reportsDir, req.Name)); err != nil {
			fail(w, 500, err.Error())
			return
		}
		writeJSON(w, 200, map[string]bool{"ok": true})
	})
}
