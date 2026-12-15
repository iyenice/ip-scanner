package main

import (
	"regexp"
	"strings"
	"testing"
)

// The regular expressions the 1.4 matchers replace; kept here to prove they agree.
var (
	tokenRe      = regexp.MustCompile(`([?&]t=)[0-9a-fA-F]{16,}`)
	exportNameRe = regexp.MustCompile(`^IPScanner-(iperf3-)?[0-9]{4}-[0-9]{2}-[0-9]{2}-[0-9]{4,6}\.csv$`)
	historyIDRe  = regexp.MustCompile(`^scan-\d{8}-\d{6}(-\d{1,3})?\.json$`)
	titleRe      = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	reportNameRe = regexp.MustCompile(`^IPScanner-report-\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}\.html$`)
	hostnameRe   = regexp.MustCompile(`^([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.?$`)
)

func agree(t *testing.T, s string) {
	t.Helper()
	if got, want := isExportName(s), exportNameRe.MatchString(s); got != want {
		t.Errorf("export %q: %v want %v", s, got, want)
	}
	if got, want := isHistoryID(s), historyIDRe.MatchString(s); got != want {
		t.Errorf("history %q: %v want %v", s, got, want)
	}
	if got, want := isReportName(s), reportNameRe.MatchString(s); got != want {
		t.Errorf("report %q: %v want %v", s, got, want)
	}
	if got, want := isHostname(s), hostnameRe.MatchString(s); got != want {
		t.Errorf("hostname %q: %v want %v", s, got, want)
	}
	if got, want := redactToken(s), tokenRe.ReplaceAllString(s, "${1}…"); got != want {
		t.Errorf("redact %q: %q want %q", s, got, want)
	}
	m := titleRe.FindStringSubmatch(s)
	got, ok := htmlTitle([]byte(s))
	if (m != nil) != ok || (ok && got != m[1]) {
		t.Errorf("title %q: %q %v want %v", s, got, ok, m)
	}
}

func TestMatchersAgreeWithRegexps(t *testing.T) {
	for _, s := range []string{
		"", ".", "a", "a.", "a..b", "-a", "a-", "a-b", "nas.local", "x" + strings.Repeat("y", 62), "x" + strings.Repeat("y", 63), "ab_c", "plex.tv.", "1.1.1.1", "ÄBC",
		"IPScanner-2026-12-12-1530.csv", "IPScanner-iperf3-2026-12-12-153012.csv", "IPScanner-iperf3-x2026-12-12-1530.csv", "IPScanner-iperf3-iperf3-2026-12-12-1530.csv", "IPScanner-2026-12-12-153012.csv", "IPScanner-2026-12-12-153.csv", "IPScanner-2026-12-12-1530123.csv", "IPScanner-2026-1-12-1530.csv",
		"scan-20261212-153012.json", "scan-20261212-153012-1.json", "scan-20261212-153012-123.json", "scan-20261212-153012-1234.json", "scan-20261212-153012-.json", "scan-2026121-153012.json",
		"IPScanner-report-2026-12-12_15-30-12.html", "IPScanner-report-2026-12-12_15-30-12.htm", "../IPScanner-report-2026-12-12_15-30-12.html",
		"at x (http://127.0.0.1:1/?t=cd0e19c2d04e8767de0de2eb49c6c0b2:5:3)", "?t=abc", "&t=0123456789abcdefXYZ", "?t=0123456789ABCDEF0&t=0123456789abcdef", "?t?t=0123456789abcdef0",
		"<title>NAS</title>", "<TITLE lang=en>Router\nhome</Title>", "<title>a", "<title>a<title>b</title>", "<titlex>z</title>", "<title>x</title><title>y</title>", "<title</title>", "<ti<title>q</title>",
	} {
		agree(t, s)
	}
}

func FuzzMatchers(f *testing.F) {
	f.Add("IPScanner-iperf3-2026-12-12-153012.csv")
	f.Add("scan-20261212-153012-12.json")
	f.Add("<title id=1>Hello</TITLE>")
	f.Add("a.b-c.d")
	f.Add("x?t=0123456789abcdef0123")
	f.Fuzz(func(t *testing.T, s string) { agree(t, s) })
}
