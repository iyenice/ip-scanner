package main

import (
	"bytes"
	"compress/gzip"
	"io"
	"os"
	"testing"
)

func gzipBest(b []byte) []byte {
	var out bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&out, gzip.BestCompression)
	zw.Write(b)
	zw.Close()
	return out.Bytes()
}

// IPSCANNER_GEN=1 go test -run TestGenerateAssets . rewrites ui.html.gz (after editing
// ui.html) and oui.bin (after updating res/oui.txt.gz).
func TestGenerateAssets(t *testing.T) {
	if os.Getenv("IPSCANNER_GEN") == "" {
		t.Skip("set IPSCANNER_GEN=1 to rewrite ui.html.gz and oui.bin")
	}
	ui, err := os.ReadFile("ui.html")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("ui.html.gz", gzipBest(ui), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("oui.bin", encodeOUI(readOUISource(t)), 0o644); err != nil {
		t.Fatal(err)
	}
}

// The exe serves ui.html.gz: it must be ui.html exactly.
func TestUIGzipUpToDate(t *testing.T) {
	src, err := os.ReadFile("ui.html")
	if err != nil {
		t.Fatal(err)
	}
	zr, err := gzip.NewReader(bytes.NewReader(uiGz))
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(zr)
	if !bytes.Equal(got, src) {
		t.Fatal("ui.html.gz is out of date: run IPSCANNER_GEN=1 go test -run TestGenerateAssets .")
	}
}
