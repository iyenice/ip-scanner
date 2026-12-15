package main

import (
	"testing"
	"unsafe"
)

// Struct sizes the Windows calls depend on (64-bit).
func TestWindowsLayouts(t *testing.T) {
	if s := unsafe.Sizeof(ipOptionInformation{}); s != 16 {
		t.Errorf("IP_OPTION_INFORMATION is %d bytes, want 16", s)
	}
}
