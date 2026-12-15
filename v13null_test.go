package main

import (
	"encoding/json"
	"io"
	"net/http"
	"sort"
	"strings"
	"testing"
	"time"
)

// nullPaths lists every place in a JSON document that holds null.
func nullPaths(v any, path string, out *[]string) {
	switch x := v.(type) {
	case nil:
		*out = append(*out, path)
	case map[string]any:
		for k, e := range x {
			nullPaths(e, path+"."+k, out)
		}
	case []any:
		for i, e := range x {
			nullPaths(e, path+"["+itoa(i)+"]", out)
		}
	}
}

func getJSON(t *testing.T, url string) any {
	t.Helper()
	req, _ := http.NewRequest("GET", url, nil)
	req.Header.Set("X-Token", "secret-token")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatalf("%s: %v (%s)", url, err, b)
	}
	return v
}

func TestNullAudit(t *testing.T) {
	fakeNet(t, map[string]string{"192.0.2.1": "74:AC:B9:00:00:01", "192.0.2.20": "00:11:32:7A:44:C2"})
	adaptersFn = func() []Adapter {
		return []Adapter{{ID: "Ethernet", Kind: "Ethernet", IP: "192.0.2.42", Bits: 24, Prefix: "192.0.2.0/24", Gateway: "192.0.2.1", Range: "192.0.2.1 - 192.0.2.30"}}
	}
	_, srv := newProfileApp(t)
	paths := []string{"/api/info", "/api/state", "/api/health", "/api/events", "/api/history", "/api/profiles", "/api/netcheck", "/api/wifi", "/api/igd",
		"/api/tools/subnet?q=10.0.0.0/24", "/api/tools/mac?q=001132", "/api/learned"}
	check := func(label string) {
		for _, p := range paths {
			var nulls []string
			nullPaths(getJSON(t, srv.URL+p), "", &nulls)
			sort.Strings(nulls)
			for _, n := range nulls {
				// Objects that may be absent; every list must be [].
				if n != ".firstSample" && n != ".last" && n != ".igd" {
					t.Errorf("%s %s: null at %s", label, p, n)
				}
			}
		}
	}
	check("empty")
	call(t, srv, "POST", "/api/scan", "secret-token", ScanRequest{Range: "192.0.2.1-30", ScanPorts: false})
	waitIdle(t, srv)
	time.Sleep(100 * time.Millisecond)
	paths = append(paths, "/api/device/history?ip=192.0.2.20")
	check("scanned")
	var nulls []string
	b, _ := json.Marshal((&Host{}).clone())
	var v any
	json.Unmarshal(b, &v)
	nullPaths(v, "host", &nulls)
	if len(nulls) > 0 {
		t.Errorf("zero host: %v", nulls)
	}
	// A recognised device without fields keeps "fields":[] through clone and finalize.
	h := &Host{IP: "192.0.2.5", Ports: []Port{}, Kind: &KindCard{Kind: "UniFi access point"}}
	b, _ = json.Marshal(h.clone())
	if !strings.Contains(string(b), `"fields":[]`) {
		t.Errorf("%s", b)
	}
}
