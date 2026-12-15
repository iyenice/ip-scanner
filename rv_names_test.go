package main

import "testing"

// Review RV10: the reviewer's list (logged only) turned into assertions. Product, model and
// place names are generic; owner names and per-device default names with a random part
// (Windows DESKTOP-xxxxxxx, Android android-<hex>, ESP_<mac>) are distinctive.
func TestRVGenericNames(t *testing.T) {
	generic := []string{"iPhone", "iPhone15", "iPhone-15-Pro", "MacBookPro", "MacBookAir", "Galaxy-S23-Ultra", "GalaxyS23", "Pixel-8-Pro",
		"HomePod", "Apple-Watch", "iPad", "Chromecast", "Living-Room", "Kitchen", "Nintendo-Switch", "PS5", "XboxOne", "Samsung-TV",
		"Redmi-Note-12", "HUAWEI_P30", "OnePlus-Nord", "Galaxy-Tab-A8", "Mi-10T", "MacBook Pro (2)", "Echo-Dot", "Watch",
		"Surface-Pro-9", "ThinkPad-X1", "Yoga-Slim",
		// R2-10: every room word is generic, so a room plus a device word is too.
		"Hallway-Tablet", "Hallway", "Kids-Room", "Master-Bedroom", "Garden-Speaker", "Basement-TV"}
	distinct := []string{"android-1a2b3c4d5e6f7a8b", "DESKTOP-1A2B3C4", "LAPTOP-ABCDEFG", "iPhone-de-Juan", "Ilkers-iPhone",
		"amazon-1234abcd", "ESP_1A2B3C", "Martas-Tablet"}
	for _, n := range generic {
		if nn := normName(n); !nameIsGeneric(nn) {
			t.Errorf("%q (%q) should be generic", n, nn)
		}
	}
	for _, n := range distinct {
		if nn := normName(n); nameIsGeneric(nn) {
			t.Errorf("%q (%q) should be distinctive", n, nn)
		}
	}
}
