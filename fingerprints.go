package main

import (
	"strconv"
	"strings"
)

// Fingerprints: evidence → device type, with how sure it is and why. Two tables:
//
//   - ouiFamilies: address blocks whose IEEE registrant is a product-specific company (Sony
//     Interactive Entertainment, Sonos, Roku, Signify, Raspberry Pi, Hikvision, Yealink, ...).
//     Only these may decide a type from the MAC address alone. The prefixes are not typed in
//     by hand: TestGenerateFingerprintOUIs (IPSCANNER_GEN=1) takes every prefix whose registrant
//     matches the family's Registrant pattern from the IEEE list and writes fingerprint_oui.go
//     and res/fingerprint-ouis.txt; TestFingerprintOUIsVerified checks them on every test run.
//   - fpRules: evidence rules. Broad makers (Apple, Samsung, LG, Sony, Amazon, Google, TP-Link,
//     Xiaomi, Microsoft, HP) always need a second piece of evidence: a self-description, a
//     name, a service or open ports.
//
// Confidence: certain = product-specific address block, the device describing itself (Bonjour
// model, UPnP model/device type, SNMP, Ubiquiti/MikroTik/ONVIF answers), the gateway, this PC,
// set by the user. likely = maker plus matching ports, services or name. guess = maker alone,
// a private address, ports alone.

const (
	confCertain = "certain"
	confLikely  = "likely"
	confGuess   = "guess"
)

func confRank(c string) int {
	switch c {
	case confCertain:
		return 3
	case confLikely:
		return 2
	case confGuess:
		return 1
	}
	return 0
}

// ouiFamily is a product-specific IEEE registrant.
type ouiFamily struct {
	Key        string
	Registrant string // regular expression for the IEEE registrant (used by the generator and the test only)
	Company    string // shown in the evidence line
	Type       string
	Label      string
	Conf       string
	Prefixes   string // optional: only these prefixes of the registrant (space separated), e.g. Hyper-V
}

var ouiFamilies = []ouiFamily{
	{"sony-interactive", `^Sony (Interactive Entertainment Inc\.|Computer Entertainment America)$`, "Sony Interactive Entertainment", typeConsole, "PlayStation", confCertain, ""},
	{"nintendo", `^Nintendo Co\., ?Ltd\.?$`, "Nintendo", typeConsole, "Nintendo", confCertain, ""},
	{"valve", `^Valve Corporation$`, "Valve", typeConsole, "Steam Deck", confLikely, ""},
	{"sonos", `^Sonos, Inc\.$`, "Sonos", typeSpeaker, "Sonos", confCertain, ""},
	{"bose", `^Bose Corporation$`, "Bose", typeSpeaker, "Bose", confCertain, ""},
	{"libratone", `^Libratone A/S$`, "Libratone", typeSpeaker, "Libratone", confCertain, ""},
	{"lenbrook", `^Lenbrook Industries Limited$`, "Lenbrook (Bluesound, NAD)", typeSpeaker, "Bluesound / NAD", confCertain, ""},
	{"dm-holdings", `^D&M Holdings Inc\.$`, "D&M Holdings (Denon, Marantz)", typeTV, "Denon / Marantz", confCertain, ""},
	{"roku", `^Roku, Inc\.?$`, "Roku", typeTV, "Roku", confCertain, ""},
	{"ring", `^Ring LLC$`, "Ring", typeCamera, "Ring", confCertain, ""},
	{"blink", `^Blink by Amazon$`, "Blink by Amazon", typeCamera, "Blink", confCertain, ""},
	{"hikvision", `^(Hangzhou Hikvision Digital Technology Co\.,Ltd\.|Prama Hikvision India Private Limited)$`, "Hikvision", typeCamera, "Hikvision", confCertain, ""},
	{"dahua", `^(Zhejiang Dahua Technology Co\., Ltd\.|ZHEJIANG DAHUA TECHNOLOGYCO\.,LTD)$`, "Dahua", typeCamera, "Dahua", confCertain, ""},
	{"axis", `^Axis Communications AB$`, "Axis Communications", typeCamera, "Axis", confCertain, ""},
	{"reolink", `^Reolink Innovation Limited$`, "Reolink", typeCamera, "Reolink", confCertain, ""},
	{"ezviz", `^Hangzhou Ezviz Software Co\.,Ltd\.$`, "EZVIZ", typeCamera, "EZVIZ", confCertain, ""},
	{"amcrest", `^Amcrest Technologies$`, "Amcrest", typeCamera, "Amcrest", confCertain, ""},
	{"uniview", `^Zhejiang Uniview Technologies Co\., ?Ltd\.$`, "Uniview", typeCamera, "Uniview", confCertain, ""},
	{"arlo", `^Arlo Technology$`, "Arlo", typeCamera, "Arlo", confCertain, ""},
	{"wyze", `^Wyze Labs Inc$`, "Wyze", typeCamera, "Wyze", confLikely, ""},
	{"synology", `^Synology Incorporated$`, "Synology", typeNAS, "Synology", confCertain, ""},
	{"qnap", `^QNAP Systems, Inc\.$`, "QNAP", typeNAS, "QNAP", confCertain, ""},
	{"raspberry-pi", `^Raspberry Pi (Trading Ltd|\(Trading\) Ltd|Foundation)$`, "Raspberry Pi", typeBoard, "Raspberry Pi", confCertain, ""},
	{"arduino", `^ARDUINO AG$`, "Arduino", typeBoard, "Arduino", confLikely, ""},
	{"seeed", `^Seeed Technology Inc\.$`, "Seeed Studio", typeBoard, "Seeed", confLikely, ""},
	{"yealink", `^(YEALINK\(XIAMEN\) NETWORK TECHNOLOGY CO\.,LTD\.|XIAMEN YEALINK NETWORK TECHNOLOGY CO\.,LTD)$`, "Yealink", typeVoIP, "Yealink", confCertain, ""},
	{"snom", `^snom technology GmbH$`, "Snom", typeVoIP, "Snom", confCertain, ""},
	{"polycom", `^Polycom$`, "Polycom", typeVoIP, "Poly", confCertain, ""},
	{"fanvil", `^Fanvil Technology Co\., Ltd\.$`, "Fanvil", typeVoIP, "Fanvil", confCertain, ""},
	{"obihai", `^Obihai Technology, Inc\.$`, "Obihai", typeVoIP, "Obihai phone adapter", confCertain, ""},
	{"gigaset", `^Gigaset Communications GmbH$`, "Gigaset", typeVoIP, "Gigaset", confLikely, ""},
	{"nest", `^Nest Labs Inc\.$`, "Nest Labs", typeIoT, "Google Nest", confCertain, ""},
	{"signify", `^(Signify B\.V\.|Philips Lighting BV)$`, "Signify (Philips Hue)", typeIoT, "Philips Hue", confCertain, ""},
	{"ikea", `^IKEA of Sweden AB$`, "IKEA of Sweden", typeIoT, "IKEA smart home", confCertain, ""},
	{"tuya", `^Tuya Smart Inc\.$`, "Tuya", typeIoT, "Tuya smart device", confCertain, ""},
	{"lumi", `^Lumi United Technology Co\., Ltd$`, "Lumi United (Aqara)", typeIoT, "Aqara", confCertain, ""},
	{"nanoleaf", `^Nanoleaf$`, "Nanoleaf", typeIoT, "Nanoleaf", confCertain, ""},
	{"wiz", `^(WiZ|WiZ Connected Lighting Company Limited)$`, "WiZ", typeIoT, "WiZ light", confCertain, ""},
	{"meross", `^Chengdu Meross Technology Co\., Ltd\.$`, "Meross", typeIoT, "Meross", confCertain, ""},
	{"broadlink", `^(Hangzhou BroadLink Technology Co\.,Ltd|Broadlink Pty Ltd)$`, "BroadLink", typeIoT, "BroadLink", confCertain, ""},
	{"ecobee", `^ecobee inc$`, "ecobee", typeIoT, "ecobee thermostat", confCertain, ""},
	{"tado", `^tado GmbH$`, "tado", typeIoT, "tado thermostat", confCertain, ""},
	{"netatmo", `^Netatmo$`, "Netatmo", typeIoT, "Netatmo", confCertain, ""},
	{"athom", `^Athom B\.V\.$`, "Athom", typeIoT, "Homey", confCertain, ""},
	{"fibaro", `^Fibar Group sp\. z o\.o\.$`, "Fibaro", typeIoT, "Fibaro", confCertain, ""},
	{"smartthings", `^SmartThings, Inc\.$`, "SmartThings", typeIoT, "SmartThings hub", confCertain, ""},
	{"loxone", `^Loxone Electronics GmbH$`, "Loxone", typeIoT, "Loxone", confCertain, ""},
	{"espressif", `^Espressif Inc\.$`, "Espressif (ESP chips)", typeIoT, "ESP-based smart device", confGuess, ""},
	{"irobot", `^iRobot Corporation$`, "iRobot", typeIoT, "iRobot Roomba", confCertain, ""},
	{"roborock", `^Beijing Roborock Technology Co\., Ltd\.$`, "Roborock", typeIoT, "Roborock vacuum", confCertain, ""},
	{"dreame", `^Dreame Technology \(Suzhou\) Limited$`, "Dreame", typeIoT, "Dreame vacuum", confCertain, ""},
	{"dyson", `^Dyson Limited$`, "Dyson", typeIoT, "Dyson", confCertain, ""},
	{"miele", `^Miele & Cie\. KG$`, "Miele", typeIoT, "Miele appliance", confCertain, ""},
	{"bsh", `^BSH Hausger(ae|ä)te GmbH$`, "BSH (Bosch, Siemens home appliances)", typeIoT, "Home appliance", confCertain, ""},
	{"withings", `^Withings$`, "Withings", typeIoT, "Withings", confCertain, ""},
	{"sma", `^SMA Solar Technology AG$`, "SMA Solar Technology", typeIoT, "SMA solar inverter", confCertain, ""},
	{"fronius", `^Fronius Schweissmaschinen$`, "Fronius", typeIoT, "Fronius inverter", confCertain, ""},
	{"enphase", `^Enphase Energy$`, "Enphase Energy", typeIoT, "Enphase solar", confCertain, ""},
	{"solaredge", `^SolarEdge Technologies$`, "SolarEdge", typeIoT, "SolarEdge inverter", confCertain, ""},
	{"goodwe", `^GoodWe Technologies CO\., Ltd$`, "GoodWe", typeIoT, "GoodWe inverter", confCertain, ""},
	{"sungrow", `^SUNGROW POWER SUPPLY CO\.,LTD\.$`, "Sungrow", typeIoT, "Sungrow inverter", confCertain, ""},
	{"victron", `^VICTRON BV$`, "Victron Energy", typeIoT, "Victron energy system", confCertain, ""},
	{"evbox", `^EVBox BV$`, "EVBox", typeIoT, "EV charger", confCertain, ""},
	{"myenergi", `^myenergi Ltd$`, "myenergi", typeIoT, "myenergi (EV charger, energy)", confCertain, ""},
	{"keba", `^KEBA GmbH$`, "KEBA", typeIoT, "KEBA wallbox", confLikely, ""},
	{"xerox", `^(XEROX CORPORATION|Xerox Corporation)$`, "Xerox", typePrinter, "Xerox", confCertain, ""},
	{"lexmark", `^LEXMARK INTERNATIONAL, INC\.$`, "Lexmark", typePrinter, "Lexmark", confCertain, ""},
	{"kyocera-docs", `^KYOCERA Document Solutions Inc\.$`, "Kyocera Document Solutions", typePrinter, "Kyocera", confCertain, ""},
	{"brother", `^Brother [Ii]ndustries, LTD\.$`, "Brother Industries", typePrinter, "Brother", confLikely, ""},
	{"epson", `^Seiko Epson Corporation$`, "Seiko Epson", typePrinter, "Epson", confLikely, ""},
	// Virtual network cards: they tell what the device is (a virtual machine), not what it does.
	{"vm-vmware", `^VMware, Inc\.$`, "VMware", "", "Virtual machine (VMware)", confLikely, ""},
	{"vm-hyperv", `^Microsoft Corporation$`, "Microsoft (Hyper-V)", "", "Virtual machine (Hyper-V)", confLikely, "00155D"},
	{"vm-virtualbox", `^PCS Systemtechnik GmbH$`, "VirtualBox", "", "Virtual machine (VirtualBox)", confLikely, "080027"},
	{"vm-parallels", `^Parallels, Inc\.$`, "Parallels", "", "Virtual machine (Parallels)", confLikely, ""},
	{"vm-xen", `^Xensource, Inc\.$`, "Xen", "", "Virtual machine (Xen)", confLikely, ""},
}

var ouiFamilyByKey = func() map[string]*ouiFamily {
	m := map[string]*ouiFamily{}
	for i := range ouiFamilies {
		m[ouiFamilies[i].Key] = &ouiFamilies[i]
	}
	return m
}()

// ouiIndex: prefix ("AABBCC") → family, from the generated fpOUIs.
var ouiIndex = func() map[string]*ouiFamily {
	m := map[string]*ouiFamily{}
	for key, list := range fpOUIs {
		f := ouiFamilyByKey[key]
		if f == nil {
			continue
		}
		for _, p := range strings.Fields(list) {
			m[p] = f
		}
	}
	return m
}()

// macPrefix returns "AABBCC" for a MAC address in any common notation.
func macPrefix(mac string) string {
	var b [6]byte
	n := 0
	for i := 0; i < len(mac) && n < 6; i++ {
		c := mac[i]
		switch {
		case c == ':' || c == '-' || c == '.':
			continue
		case c >= 'a' && c <= 'z':
			c -= 'a' - 'A'
		}
		b[n] = c
		n++
	}
	if n < 6 {
		return ""
	}
	return string(b[:])
}

func ouiFamilyOf(mac string) *ouiFamily {
	if mac == "" || isPrivateMAC(mac) {
		return nil
	}
	return ouiIndex[macPrefix(mac)]
}

// isQEMUMAC: QEMU/KVM's default range is locally administered, so it is not in the IEEE list.
func isQEMUMAC(mac string) bool { return macPrefix(mac) == "525400" }

// ---- evidence rules ----

// fpRule: every non-empty condition must hold. Say is searched first in what the device says
// about itself (model, UPnP, Bonjour TXT, SNMP, discovery answers: the rule's Conf), then in its
// names (at most likely).
type fpRule struct {
	Type, Label, Conf string
	Vendor            []string // the maker's short name contains one of these
	Say               []string // self-description or name contains one of these
	Self              []string // self-description only
	Svc               []string // an announced service contains one of these
	Ports             []int    // all of these open
	Any               []int    // at least one of these open
	Not               []string // none of these anywhere (near misses)
}

var (
	vApple     = []string{"apple"}
	vAmazon    = []string{"amazon"}
	vGoogle    = []string{"google"}
	vSamsung   = []string{"samsung"}
	vLG        = []string{"lg"}
	vSony      = []string{"sony"}
	vTPLink    = []string{"tp-link", "tplink"}
	vXiaomi    = []string{"xiaomi"}
	vHP        = []string{"hp", "hewlett"}
	vMicrosoft = []string{"microsoft"}
	appliances = []string{"family hub", "refrigerator", "fridge", "washer", "dryer", "dishwasher", "oven", "airdresser", "air conditioner", "thinq", "bespoke", "styler"}
)

var fpRules = []fpRule{
	// Game consoles
	{Type: typeConsole, Label: "Xbox", Conf: confCertain, Say: []string{"xbox"}},
	{Type: typeConsole, Label: "PlayStation", Conf: confCertain, Say: []string{"playstation", "ps5-", "ps4-"}},
	{Type: typeConsole, Label: "Nintendo", Conf: confCertain, Say: []string{"nintendo"}},
	{Type: typeConsole, Label: "Steam Deck", Conf: confCertain, Say: []string{"steamdeck", "steam deck"}},
	// Apple: the address blocks say nothing, the model identifier and services do.
	{Type: typeTV, Label: "Apple TV", Conf: confCertain, Self: []string{"appletv"}},
	{Type: typeSpeaker, Label: "HomePod", Conf: confCertain, Self: []string{"audioaccessory", "homepod"}},
	{Type: typePhone, Label: "iPhone", Conf: confCertain, Self: []string{"iphone"}},
	{Type: typePhone, Label: "iPad", Conf: confCertain, Self: []string{"ipad"}},
	{Type: typeLaptop, Label: "MacBook", Conf: confCertain, Self: []string{"macbook"}},
	{Type: typePC, Label: "Mac", Conf: confCertain, Self: []string{"imac", "macmini", "mac mini", "macpro", "mac pro", "macstudio", "mac studio"}},
	{Type: typeTV, Label: "Apple TV", Conf: confLikely, Vendor: vApple, Svc: []string{"apple tv remote"}},
	{Type: typeTV, Label: "Apple TV", Conf: confLikely, Say: []string{"apple-tv", "apple tv", "appletv"}},
	{Type: typePhone, Label: "iPhone", Conf: confLikely, Say: []string{"iphone"}},
	{Type: typePhone, Label: "iPad", Conf: confLikely, Say: []string{"ipad"}},
	// Amazon: Echo vs Fire TV vs Kindle need their own evidence.
	{Type: typeTV, Label: "Amazon Fire TV", Conf: confCertain, Svc: []string{"amazon fire tv"}},
	{Type: typeTV, Label: "Amazon Fire TV", Conf: confLikely, Vendor: vAmazon, Say: []string{"fire tv", "firetv", "fire-tv"}},
	{Type: typeSpeaker, Label: "Amazon Echo", Conf: confCertain, Svc: []string{"amazon echo"}},
	{Type: typeSpeaker, Label: "Amazon Echo", Conf: confLikely, Vendor: vAmazon, Say: []string{"echo", "alexa"}},
	{Type: typePhone, Label: "Kindle", Conf: confLikely, Vendor: vAmazon, Say: []string{"kindle"}},
	// Google: the Cast "md" field names the product.
	{Type: typeTV, Label: "Chromecast", Conf: confCertain, Self: []string{"chromecast", "google tv streamer"}},
	{Type: typeSpeaker, Label: "Google Nest Hub", Conf: confCertain, Self: []string{"nest hub"}},
	{Type: typeSpeaker, Label: "Google Nest speaker", Conf: confCertain, Self: []string{"google home", "nest mini", "nest audio", "home mini", "google nest"}},
	{Type: typeTV, Label: "Chromecast", Conf: confLikely, Vendor: vGoogle, Svc: []string{"google cast"}},
	{Type: typePhone, Label: "Google Pixel", Conf: confLikely, Vendor: vGoogle, Say: []string{"pixel"}},
	// Roku
	{Type: typeTV, Label: "Roku", Conf: confCertain, Say: []string{"roku"}},
	// Smart home
	{Type: typeIoT, Label: "Philips Hue", Conf: confCertain, Svc: []string{"philips hue"}},
	{Type: typeIoT, Label: "Philips Hue", Conf: confCertain, Say: []string{"philips hue", "hue bridge"}},
	{Type: typeIoT, Label: "IKEA smart home", Conf: confCertain, Say: []string{"tradfri", "dirigera"}},
	{Type: typeIoT, Label: "Shelly", Conf: confCertain, Svc: []string{"shelly"}},
	{Type: typeIoT, Label: "Shelly", Conf: confCertain, Say: []string{"shelly"}},
	{Type: typeIoT, Label: "Sonoff / eWeLink", Conf: confCertain, Svc: []string{"ewelink"}},
	{Type: typeIoT, Label: "ESPHome device", Conf: confCertain, Svc: []string{"esphome"}},
	{Type: typeIoT, Label: "ESP-based smart device", Conf: confCertain, Say: []string{"esphome", "tasmota", "wled", "openbeken"}},
	{Type: typeIoT, Label: "Tuya smart device", Conf: confLikely, Say: []string{"tuya"}},
	{Type: typeCamera, Label: "TP-Link Tapo camera", Conf: confLikely, Vendor: vTPLink, Say: []string{"tapo c", "tapo_c", "tapo-c", "tc60", "tc70"}},
	{Type: typeCamera, Label: "TP-Link Tapo camera", Conf: confLikely, Vendor: vTPLink, Ports: []int{554, 2020}},
	{Type: typeIoT, Label: "TP-Link Kasa / Tapo smart device", Conf: confLikely, Vendor: vTPLink, Say: []string{"tapo", "kasa", "hs100", "hs103", "hs105", "hs110", "kp105", "kp115", "kp125", "p100", "p110", "p115", "l510", "l530", "l900"}},
	{Type: typeIoT, Label: "TP-Link Kasa smart device", Conf: confLikely, Vendor: vTPLink, Ports: []int{9999}},
	{Type: typeIoT, Label: "Robot vacuum", Conf: confCertain, Say: []string{"roborock", "rockrobo", "roomba", "ecovacs", "deebot", "dreame", "robot vacuum"}},
	{Type: typeIoT, Label: "Xiaomi smart home", Conf: confLikely, Vendor: vXiaomi, Say: []string{"vacuum", "mijia", "yeelight", "air purifier", "zhimi", "chuangmi"}},
	{Type: typeIoT, Label: "Dyson", Conf: confCertain, Say: []string{"dyson"}},
	{Type: typeIoT, Label: "EV charger", Conf: confLikely, Say: []string{"wallbox", "easee", "zaptec", "go-echarger", "go-e charger", "openwb", "ev charger", "ev-charger", "keba"}},
	{Type: typeIoT, Label: "Victron energy system", Conf: confCertain, Say: []string{"victron", "venus gx", "cerbo"}},
	{Type: typeIoT, Label: "Solar inverter", Conf: confLikely, Say: []string{"sunny boy", "sunny tripower", "fronius", "enphase", "envoy", "solaredge", "goodwe", "growatt", "sungrow"}},
	// Audio
	{Type: typeSpeaker, Label: "Sonos", Conf: confCertain, Svc: []string{"sonos"}},
	{Type: typeSpeaker, Label: "Bose", Conf: confCertain, Svc: []string{"bose"}},
	{Type: typeTV, Label: "Denon / Marantz", Conf: confCertain, Say: []string{"denon", "marantz", "heos"}},
	{Type: typeTV, Label: "Yamaha MusicCast", Conf: confLikely, Vendor: []string{"yamaha"}, Say: []string{"musiccast", "rx-v", "rx-a", "yamaha"}},
	// Samsung / LG / Sony: TV vs phone vs appliance
	{Type: typeIoT, Label: "Samsung appliance", Conf: confLikely, Vendor: vSamsung, Say: appliances},
	{Type: typeIoT, Label: "LG appliance", Conf: confLikely, Vendor: vLG, Say: appliances},
	{Type: typeTV, Label: "Samsung TV", Conf: confCertain, Vendor: vSamsung, Self: []string{"tizen", "qled", "samsung tv", "the frame", "crystal uhd", "smart tv"}},
	{Type: typeTV, Label: "Samsung TV", Conf: confLikely, Vendor: vSamsung, Any: []int{8001, 8002}},
	{Type: typePhone, Label: "Samsung Galaxy", Conf: confLikely, Vendor: vSamsung, Say: []string{"galaxy", "sm-"}, Not: []string{"tab s", "watch"}},
	{Type: typePhone, Label: "Samsung Galaxy Tab", Conf: confLikely, Vendor: vSamsung, Say: []string{"galaxy tab", "tab s"}},
	{Type: typeTV, Label: "LG webOS TV", Conf: confCertain, Vendor: vLG, Self: []string{"webos", "lg tv", "oled"}},
	{Type: typeTV, Label: "LG webOS TV", Conf: confLikely, Vendor: vLG, Any: []int{3000, 3001}},
	{Type: typeTV, Label: "LG webOS TV", Conf: confLikely, Say: []string{"lgwebostv", "webos tv", "[lg] webos"}},
	{Type: typeTV, Label: "Sony BRAVIA", Conf: confCertain, Say: []string{"bravia"}},
	{Type: typeTV, Label: "Sony TV", Conf: confLikely, Vendor: vSony, Svc: []string{"google cast", "media renderer"}},
	// Microsoft (shared with Surface): only by name
	{Type: typeLaptop, Label: "Surface", Conf: confLikely, Vendor: vMicrosoft, Say: []string{"surface"}},
	// Printers
	{Type: typePrinter, Label: "HP printer", Conf: confCertain, Vendor: vHP, Self: []string{"laserjet", "officejet", "deskjet", "envy", "smart tank", "designjet", "pagewide"}},
	{Type: typePrinter, Label: "HP printer", Conf: confLikely, Vendor: vHP, Any: []int{9100, 631, 515}},
	{Type: typePrinter, Label: "HP printer", Conf: confLikely, Vendor: vHP, Svc: []string{"printer"}},
	{Type: typePrinter, Label: "Canon printer", Conf: confLikely, Vendor: []string{"canon"}, Any: []int{9100, 631, 515}},
	{Type: typePrinter, Label: "Canon printer", Conf: confCertain, Vendor: []string{"canon"}, Self: []string{"pixma", "maxify", "imageclass", "i-sensys", "imagerunner", "selphy"}},
	{Type: typePrinter, Label: "Epson printer", Conf: confCertain, Self: []string{"ecotank", "workforce", "expression home", "epson et-", "epson xp-", "epson wf-"}},
	{Type: typePrinter, Label: "Brother printer", Conf: confCertain, Self: []string{"brother mfc", "brother dcp", "brother hl"}},
	// Cameras
	{Type: typeCamera, Label: "UniFi Protect camera", Conf: confCertain, Self: []string{"uvc-g", "uvc g", "unifi protect"}},
	{Type: typeCamera, Label: "IP camera", Conf: confCertain, Svc: []string{"axis camera"}},
	{Type: typeIoT, Label: "Arlo base station", Conf: confLikely, Say: []string{"vmb4000"}}, // the hub Arlo cameras connect to
	// NAS
	{Type: typeNAS, Label: "TrueNAS", Conf: confCertain, Say: []string{"truenas", "freenas"}},
	{Type: typeNAS, Label: "WD My Cloud", Conf: confLikely, Vendor: []string{"western digital"}, Say: []string{"mycloud", "my cloud", "wdmycloud"}},
	{Type: typeNAS, Label: "Asustor", Conf: confCertain, Say: []string{"asustor"}},
	{Type: typeNAS, Label: "Buffalo NAS", Conf: confLikely, Vendor: []string{"buffalo"}, Say: []string{"linkstation", "terastation"}},
	{Type: typeNAS, Label: "QNAP", Conf: confCertain, Svc: []string{"qnap"}},
	// Small computers
	{Type: typeBoard, Label: "Raspberry Pi", Conf: confLikely, Say: []string{"raspberrypi", "raspberry pi", "raspberry-pi"}},
	// VoIP phones
	{Type: typeVoIP, Label: "Grandstream phone", Conf: confLikely, Vendor: []string{"grandstream"}, Any: []int{5060}},
	{Type: typeVoIP, Label: "Grandstream phone", Conf: confLikely, Vendor: []string{"grandstream"}, Say: []string{"gxp", "grp2", "gxv", "ht80", "ht81", "dp75"}},
	{Type: typeVoIP, Label: "Cisco IP phone", Conf: confLikely, Vendor: []string{"cisco"}, Say: []string{"spa5", "spa3", "spa1", "cp-7", "cp-8", "sep"}},
	{Type: typeVoIP, Label: "VoIP phone", Conf: confLikely, Say: []string{"yealink", "snom", "fanvil", "voip phone", "sip phone"}},
}

// fpIn is a device prepared for matching.
type fpIn struct {
	h      *Host
	vendor string // lower case
	names  []string
	self   []fpText
	svc    []string
	lnames []string // names and svc in lower case (matched by every rule)
	lsvc   []string
	open   map[int]bool
}

type fpText struct{ src, text, lower string }

func newFPIn(h *Host) *fpIn {
	in := &fpIn{h: h, vendor: strings.ToLower(h.Vendor), open: map[int]bool{}}
	for _, n := range h.Names {
		in.names = append(in.names, n.Name)
		in.lnames = append(in.lnames, strings.ToLower(n.Name))
	}
	add := func(src, s string) {
		if s = strings.TrimSpace(s); s != "" {
			in.self = append(in.self, fpText{src, s, strings.ToLower(s)})
		}
	}
	add("model", h.Model)
	if h.SNMP != nil {
		add("SNMP", h.SNMP.Descr)
	}
	for _, k := range sortedFactKeys(h.Facts) {
		add(factSource(k), h.Facts[k])
	}
	for _, s := range h.Services {
		in.svc = append(in.svc, s)
		in.lsvc = append(in.lsvc, strings.ToLower(s))
	}
	for _, p := range h.Ports {
		if p.Proto == "" {
			in.open[p.Port] = true
		}
	}
	if !h.PortsScanned {
		for _, p := range h.identPorts { // last known ports of a device seen without a port scan
			in.open[p] = true
		}
	}
	return in
}

func sortedFactKeys(m map[string]string) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	for i := 1; i < len(ks); i++ { // small: insertion sort keeps the evidence order stable
		for j := i; j > 0 && ks[j] < ks[j-1]; j-- {
			ks[j], ks[j-1] = ks[j-1], ks[j]
		}
	}
	return ks
}

// factSource names where an announced fact came from, in plain words.
func factSource(k string) string {
	switch {
	case strings.HasPrefix(k, "upnp."):
		return "UPnP"
	case strings.HasPrefix(k, "mdns:"):
		return "Bonjour"
	case strings.HasPrefix(k, "onvif."):
		return "ONVIF"
	case strings.HasPrefix(k, "mndp."):
		return "MikroTik discovery"
	case strings.HasPrefix(k, "ubnt."):
		return "Ubiquiti discovery"
	case strings.HasPrefix(k, "netbios."):
		return "NetBIOS"
	}
	return "the network"
}

func anyIn(s string, words []string) string {
	for _, w := range words {
		if strings.Contains(s, w) {
			return w
		}
	}
	return ""
}

func (in *fpIn) findSelf(words []string) *fpText {
	for i := range in.self {
		if anyIn(in.self[i].lower, words) != "" {
			return &in.self[i]
		}
	}
	return nil
}

func (in *fpIn) findName(words []string) string {
	for i, n := range in.names {
		if anyIn(in.lnames[i], words) != "" {
			return n
		}
	}
	return ""
}

func (in *fpIn) findSvc(words []string) string {
	for i, s := range in.svc {
		if anyIn(in.lsvc[i], words) != "" {
			return s
		}
	}
	return ""
}

func (in *fpIn) mentions(words []string) bool {
	if in.findSelf(words) != nil || in.findName(words) != "" || in.findSvc(words) != "" {
		return true
	}
	return false
}

func shorten(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}

func portList(ps []int) string {
	var b strings.Builder
	for i, p := range ps {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString(strconv.Itoa(p))
	}
	return b.String()
}

func sayAs(t *fpText) string {
	if t.src == "model" {
		return "Announces its model as “" + shorten(t.text, 60) + "”"
	}
	return "Announces itself as “" + shorten(t.text, 60) + "” over " + t.src
}

// match tests one rule; ok with the confidence reached and the evidence lines.
func (r *fpRule) match(in *fpIn) (bool, string, []string) {
	conf := r.Conf
	var ev []string
	if len(r.Not) > 0 && in.mentions(r.Not) {
		return false, "", nil
	}
	if len(r.Vendor) > 0 {
		if in.vendor == "" || anyIn(in.vendor, r.Vendor) == "" {
			return false, "", nil
		}
		ev = append(ev, "Made by "+in.h.Vendor)
	}
	if len(r.Self) > 0 {
		t := in.findSelf(r.Self)
		if t == nil {
			return false, "", nil
		}
		ev = append(ev, sayAs(t))
	}
	if len(r.Say) > 0 {
		if t := in.findSelf(r.Say); t != nil {
			ev = append(ev, sayAs(t))
		} else if n := in.findName(r.Say); n != "" {
			ev = append(ev, "Its name “"+shorten(n, 50)+"” points to "+r.Label)
			if confRank(conf) > confRank(confLikely) {
				conf = confLikely
			}
		} else {
			return false, "", nil
		}
	}
	if len(r.Svc) > 0 {
		s := in.findSvc(r.Svc)
		if s == "" {
			return false, "", nil
		}
		ev = append(ev, "Offers the “"+s+"” service")
	}
	if len(r.Ports) > 0 {
		for _, p := range r.Ports {
			if !in.open[p] {
				return false, "", nil
			}
		}
		ev = append(ev, "Open ports "+portList(r.Ports))
	}
	if len(r.Any) > 0 {
		var hit []int
		for _, p := range r.Any {
			if in.open[p] {
				hit = append(hit, p)
			}
		}
		if len(hit) == 0 {
			return false, "", nil
		}
		if len(hit) == 1 {
			ev = append(ev, "Open port "+portList(hit))
		} else {
			ev = append(ev, "Open ports "+portList(hit))
		}
	}
	return true, conf, ev
}

// fingerprint returns the best matching rule or address block (nil: nothing matched).
func fingerprint(in *fpIn) *classResult {
	var best *classResult
	consider := func(c classResult) {
		if best == nil || confRank(c.Confidence) > confRank(best.Confidence) {
			cc := c
			best = &cc
		}
	}
	if f := ouiFamilyOf(in.h.MAC); f != nil && f.Type != "" {
		consider(classResult{Type: f.Type, Confidence: f.Conf, Label: f.Label,
			Evidence: []string{"Address block belongs to " + f.Company + " (" + f.Label + ")"}})
	}
	for i := range fpRules {
		r := &fpRules[i]
		if ok, conf, ev := r.match(in); ok {
			consider(classResult{Type: r.Type, Confidence: conf, Label: r.Label, Evidence: ev})
		}
	}
	return best
}
