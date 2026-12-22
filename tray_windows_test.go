package main

import (
	"testing"
	"time"
)

func TestTrayStartStop(t *testing.T) {
	for i := 0; i < 3; i++ {
		if err := platformTrayStart(func(string, string) {}); err != nil {
			t.Skip("no notification area here: ", err)
		}
		if currentTray() == nil {
			t.Fatal("no icon after start")
		}
		platformTrayNotify("IP Scanner", "test", "")
		t0 := time.Now()
		platformTrayStop()
		if currentTray() != nil {
			t.Fatal("the icon is still there after stop")
		}
		t.Logf("round %d: gone after %v", i+1, time.Since(t0))
	}
}
