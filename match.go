package main

import "strings"

// Hand-written matchers for the few fixed patterns IP Scanner checks (1.4: they replace
// regexp, which cost about 115 KB in the exe). Each is tested against the regular
// expression it replaces (match_test.go, fuzzed).

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func isHex(c byte) bool { return isDigit(c) || (c|0x20) >= 'a' && (c|0x20) <= 'f' }

func isAlnum(c byte) bool { return isDigit(c) || (c|0x20) >= 'a' && (c|0x20) <= 'z' }

// digitsAt reports whether s[i:i+n] are all digits.
func digitsAt(s string, i, n int) bool {
	if i < 0 || i+n > len(s) {
		return false
	}
	for k := i; k < i+n; k++ {
		if !isDigit(s[k]) {
			return false
		}
	}
	return true
}

// shapeMatch checks s against a fixed shape where 'D' is one digit and every other byte
// must match itself (for names like "scan-DDDDDDDD-DDDDDD").
func shapeMatch(s, shape string) bool {
	if len(s) != len(shape) {
		return false
	}
	for i := 0; i < len(s); i++ {
		if shape[i] == 'D' {
			if !isDigit(s[i]) {
				return false
			}
		} else if s[i] != shape[i] {
			return false
		}
	}
	return true
}

// isExportName: ^IPScanner-\d{4}-\d{2}-\d{2}-\d{4,6}\.csv$
func isExportName(s string) bool {
	if rest, ok := strings.CutPrefix(s, "IPScanner-iperf3-"); ok { // the iPerf3 history export
		s = "IPScanner-" + rest
	}
	const pre = "IPScanner-DDDD-DD-DD-"
	if len(s) < len(pre)+4+4 || !shapeMatch(s[:len(pre)], pre) || !strings.HasSuffix(s, ".csv") {
		return false
	}
	mid := s[len(pre) : len(s)-4]
	return len(mid) >= 4 && len(mid) <= 6 && digitsAt(mid, 0, len(mid))
}

// isHistoryID: ^scan-\d{8}-\d{6}(-\d{1,3})?\.json$
func isHistoryID(s string) bool {
	const pre = "scan-DDDDDDDD-DDDDDD"
	if len(s) < len(pre)+5 || !shapeMatch(s[:len(pre)], pre) || !strings.HasSuffix(s, ".json") {
		return false
	}
	mid := s[len(pre) : len(s)-5]
	if mid == "" {
		return true
	}
	return mid[0] == '-' && len(mid) >= 2 && len(mid) <= 4 && digitsAt(mid, 1, len(mid)-1)
}

// isReportName: ^IPScanner-report-\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}\.html$
func isReportName(s string) bool {
	return shapeMatch(s, "IPScanner-report-DDDD-DD-DD_DD-DD-DD.html")
}

// isHostname: one or more dot-separated labels of letters, digits and inner hyphens
// (1-63 characters, no hyphen at either end), with an optional final dot.
func isHostname(s string) bool {
	s = strings.TrimSuffix(s, ".")
	if s == "" {
		return false
	}
	for _, l := range strings.Split(s, ".") {
		if len(l) == 0 || len(l) > 63 || !isAlnum(l[0]) || !isAlnum(l[len(l)-1]) {
			return false
		}
		for i := 0; i < len(l); i++ {
			if !isAlnum(l[i]) && l[i] != '-' {
				return false
			}
		}
	}
	return true
}

// redactToken removes the per-launch token from page addresses in stack traces, so the log
// can be shared: "?t=" or "&t=" followed by 16 or more hex digits becomes "?t=…".
func redactToken(s string) string {
	var b strings.Builder
	i := 0
	for i < len(s) {
		if i+3 <= len(s) && (s[i] == '?' || s[i] == '&') && s[i+1] == 't' && s[i+2] == '=' {
			j := i + 3
			for j < len(s) && isHex(s[j]) {
				j++
			}
			if j-(i+3) >= 16 {
				b.WriteString(s[i : i+3])
				b.WriteString("…")
				i = j
				continue
			}
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

// htmlTitle returns what is between the first <title…> and the next </title> (any case),
// like (?is)<title[^>]*>(.*?)</title>.
func htmlTitle(body []byte) (string, bool) {
	lower := asciiLower(body) // same byte offsets as body; "title" has no non-ASCII case forms
	from := 0
	for {
		i := strings.Index(lower[from:], "<title")
		if i < 0 {
			return "", false
		}
		i += from
		gt := strings.IndexByte(lower[i:], '>')
		if gt < 0 {
			return "", false
		}
		start := i + gt + 1
		end := strings.Index(lower[start:], "</title>")
		if end < 0 {
			from = i + 1 // like the regexp, try the next <title
			continue
		}
		return string(body[start : start+end]), true
	}
}

func asciiLower(b []byte) string {
	out := make([]byte, len(b))
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		out[i] = c
	}
	return string(out)
}
