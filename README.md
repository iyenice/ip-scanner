# IP Scanner 1.0.0

A portable Windows tool for your local network. It finds the devices, the open ports ("access points") on each and their weak spots. It also watches the network's health and has the usual network tools in one window. One exe, no install, no admin rights needed.

SHA-256 of `IPScanner.exe` (1.0.0):
`2c79a2c8f7ef76c46af15cf18f4e8a534e6511382c2500e4c7faadb3fe599861`

## How to use

1. Put `IPScanner.exe` in any folder and double-click it. A window opens (Microsoft Edge app window; your default browser if Edge is missing).
2. Click **IP Scanner** at the top left for **About** (version, who made it, how much memory and CPU IP Scanner uses, its folder). The header has four tabs: **Devices · Health · Tools · Wi-Fi**. It also has the **network profile** list (for example "Home · 192.168.2.0/24"). The Wi-Fi tab only shows on a PC with Wi-Fi.
3. **Devices**: choose the networks and the ports to check, then press **Scan**. Devices appear as they are found. Click a device to open its panel on the right.
   - **List / Groups** switches between one long table and groups: Infrastructure, Computers, Phones and tablets, Media, speakers and storage, Cameras, Printers, Smart home and IoT, and Unknown or untrusted (unknown types, IP conflicts and new untrusted devices). Click a group to fold it.
   - **Only untrusted** hides the devices you ticked as trusted. **Only guesses** shows only the devices whose type IP Scanner is guessing, so you can check and correct them. **Show offline** shows or hides devices that went away.
4. The device panel shows, from top to bottom:
   - **Type** with how sure IP Scanner is (**certain**, **likely** or **guess**), **Why** (the evidence in plain words) and a list to set the type yourself (see Device types below);
   - your name and notes;
   - **Trusted device** and **Watch this device** (Health tab);
   - what the device is, from what it announces itself (for example "Synology NAS · DS716+II · DSM 7.2"), with **Open web interface**, **Open DSM** or **Browse shares**;
   - **History**: first and last seen, the IP addresses it had, uptime over 30 days;
   - **LAN speed**: the last iPerf3 result with this device (for example "941 Mbit/s down · 936 up · 12 Dec"), and **Speed test to this device** when its port 5201 is open;
   - weak spots, open ports with actions, shared folders, names and services.
5. **Health**: at the top, **Start monitoring** / **Stop monitoring** and **Check my network** (see below). Then tiles for the internet, gateway, DNS, devices and weak spots; **This PC** (live CPU, memory and network graphs, see below); and a 24-hour timeline with a one-line diagnosis. It also has a ping monitor (every 2 s) with **Add device**, and a list of events (devices online/offline, new devices, IP conflicts, new open ports, profile switches, network checks).
6. **Tools**: Ping, Traceroute / MTR, DNS lookup, Port scanner, Subnet calculator, MAC lookup, Wake-on-LAN, Internet speed and **iPerf3 speed test** (see below). Each one runs when you press its button. **Stop** ends a running tool.
7. **Wi-Fi**: your connection (network, signal, channel, speed, security), a channel chart of the networks around you, the nearby networks, and **Channel advice**: the best channel per band and what to do with each of your own access points.
8. The gear button: port timeout, public IP on/off, **Monitor the internet** (off by default), **Keep watching in the tray**, how often device details are looked at again (24 hours by default) with **Refresh all details now**, the size of the window data with **Clear window data**, and **About**.

Closing the window closes the program, unless "Keep watching in the tray" is on. Starting the exe again while it runs brings the window back.

### Device types: how sure, why, and setting them yourself

Every device gets a type (PC, phone, TV, camera, game console, …) and a confidence:
- **certain**: the device says what it is (its Bonjour model, UPnP model or device type, SNMP description, UniFi, MikroTik or ONVIF answers), its network card's address block belongs to a company that makes only one kind of product (for example Sony Interactive Entertainment = PlayStation, Sonos, Roku, Signify = Philips Hue, Raspberry Pi, Hikvision, Yealink), it is the gateway or this PC, or you set it.
- **likely**: the maker plus matching open ports, services or a name (a Samsung with the TV remote ports 8001/8002, an Amazon device called "Echo-Dot").
- **guess**: the maker alone, a private (randomised) address, or ports alone. In the table these types are lighter and end with "?".

**Why** in the device panel lists the evidence, for example "Address block belongs to Sony Interactive Entertainment (PlayStation)", "Announces itself as "Chromecast" over Bonjour", "Set by you" or "Learned from "Office AP"". Makers that sell many kinds of devices (Apple, Samsung, LG, Sony, Amazon, Google, TP-Link, Xiaomi, Microsoft, HP) are never enough on their own.

**Set the type yourself** with the Type list in the device panel. Your choice always wins for that device and shows **set by you**; **Automatic** gives the decision back to IP Scanner. IP Scanner also learns from it: another device with the same maker's address block and exactly the same open ports among the **Common** port list gets that type too, marked **learned**, but only when IP Scanner is not certain of it, never for the gateway or this PC, and never from devices with a private address or whose ports were never scanned. Only the Common ports count, so a rule learned after a Common scan still matches after a Top 1000 or All-ports scan. A scan without ports uses each device's ports from its last port scan to recognise it (they are not shown as open ports). If you give two such devices different types, the rule is dropped. **Settings > Learned device types** lists what was learned, with **Remove** and **Clear all**.

Check my network has an information item "N devices are only guessed", with a button that shows them.

### Faster repeat scans

IP Scanner remembers what each device told it (names and where they came from, model, announced details, services, SNMP, web page titles, certificates and the other weak-spot checks of its ports) in `device-cache.json` in the profile folder.

- On the next scan, a known device that answers shows at once with that identity. Its row gets a small **cached** tag, and its panel says when the details are from.
- **Open ports are never taken from the cache**: with **Scan ports** on they are always checked live.
- When the details are older than the interval in Settings (24 hours by default), IP Scanner looks again in the background after the list is complete. The summary says "Scan finished in X s · refreshing details…" until that is done.
- It looks again at once when another device answers on that IP (other MAC or maker) or the device's open ports changed.
- **Rescan this device** and **Refresh all details now** (Settings) always look again.

Measured on a test network of 42 devices whose name lookups time out, like silent real devices:

| | First scan | Repeat scan |
|---|---|---|
| Without ports | 4.5 s | 0.06 s |
| With ports | 6.8 s | 1.6 s (the live UDP check of each device) |

### This PC: live graphs

The Health tab shows three live graphs for the PC IP Scanner runs on, one reading a second, for the last 60 seconds (or 5 minutes):

- **CPU**: all programs, plus IP Scanner's own share as a second line.
- **Memory**: in use and total (GB and %), plus IP Scanner's own memory.
- **Network**: download and upload of the selected network adapter(s), with the current and peak values.

The scale adjusts to the traffic. Under the graphs are each adapter's link speed and its totals since the PC started. Readings are taken only while the Health tab is open, and nothing is stored.

### Check my network

One click runs every check once and gives a report. The button is at the top of the Health tab and in the Devices toolbar. Pressing it is your consent for the internet parts of that one run (listed under Network traffic).

- A checklist ticks off each step as it runs: this PC's connection (adapter, IP, gateway, DNS servers, Wi-Fi signal), the router (10 pings: loss, average, jitter), the router's DNS (3 names), the internet (pings to 1.1.1.1 and 8.8.8.8, DNS via 1.1.1.1, one HTTPS request), a sign-in page (captive portal), the public IP, a scan of the profile's range (devices only, or with ports when **Include ports** is ticked), IP conflicts, new and untrusted devices, weak spots (from the last port data), devices whose type is only guessed (information, not a warning), the router's UPnP port forwardings, Wi-Fi channel crowding and double NAT.
- The report gives an overall verdict (**Good**, **Some problems** or **Problems**) and one plain sentence per item, with what to do where that helps. Click a device in the report to open it.
- **Save report** writes one self-contained HTML page (dark, printable) to `IPScanner-reports\` next to the exe and opens it in your browser. The last 20 are kept; **Past reports** lists them. **Copy summary** copies a plain-text version.
- A note goes into the Health events, for example "Network check: 2 warnings".

### Monitoring: Start and Stop

Health monitoring runs only after you press **Start monitoring** on the Health tab (or **Start monitoring** in the tray menu). The line next to the button says what it does, for example "Monitoring since 15:20 · every minute · 6 devices". The choice is saved per network profile. New installs start with monitoring off.

- While monitoring is stopped nothing is sampled, and the timeline shows that time as "not monitored". The ping monitor still works while the Health tab is open (it is live and separate).
- Monitoring keeps running in the tray when "Keep watching in the tray" is on; otherwise it stops when you close the window.
- Watched devices stay watched when they go away: the router, access points, switches, controllers and NAS (watched by default), and any device you tick. The timeline shows them as down and the events say when they are back. A device not seen for 30 days (90 when you ticked it) is no longer pinged. While a scan runs, monitoring uses the result of the last finished scan.

### Opening IP Scanner in another browser

While IPScanner.exe runs, `IPScanner-session.txt` next to the exe holds the address of the window, for example `http://127.0.0.1:52344/?t=…`. Open it in any browser **on this PC** to use IP Scanner there as well. Several pages can be open at once: IP Scanner ends only when the last one is closed. The token in the address is new each time the program starts, only works from this PC (127.0.0.1) and only while the exe runs; the file is deleted when IP Scanner exits.

To start IP Scanner in your default browser instead of the Edge app window, run `IPScanner.exe --browser` (or `IPScanner.exe browser`). If IP Scanner is already running, this opens the running session in the browser.

### Network profiles

Each network you use (home, office, a customer site) gets its own profile, with its own devices, names, notes, trusted ticks, history and health data. The first profile is called **Home**.

- **Add profile…** in the profile list creates a new, empty one and switches to it.
- The profile remembers the MAC address of its router after the first scan. When IP Scanner sees a router that belongs to another profile, it switches to that profile by itself and notes this in the events.
- A router it has not seen before means a new network: IP Scanner makes a new profile for it, so the devices there do not all show up as NEW in the current one. It is named after the Wi-Fi network, or "<router maker> · <subnet>", and IP Scanner switches to it. A banner says so, with **Rename** and **Use "<previous>" instead** (that profile then also means this router; the new profile is removed if nothing was scanned or named in it). This happens at most once per router. With 20 profiles already, IP Scanner stays where it is and the banner only offers to use the current profile for this network.
- When the saved IP range does not belong to the network the PC is on now (for example after moving to another network), the range is filled from the network adapter and a note says "Network changed: range updated to …". Scans from the tray and Check my network do the same.
- When the network adapter you chose is gone, IP Scanner uses the first connected adapter that has a router (not virtual, VPN or WSL adapters), in the window and in the background alike.
- Public IP, internet monitoring and tray watching are app-wide settings, not per profile.

### Keep watching in the tray

Settings > **Keep watching in the tray** (off by default), check every 5, 15, 30 or 60 minutes. Closing the window then leaves IP Scanner in the tray. It looks for devices on the remembered networks (no port scan) and shows a Windows notification for unknown devices. Health monitoring keeps running in the tray as well. Right-click the tray icon for **Open IP Scanner**, **Scan now**, **Pause watching**, **Start/Stop monitoring** and **Exit**.

### iPerf3 speed test

Tools > **iPerf3 speed test** measures the real speed between this PC and another device on your network, for example a NAS, another PC or a second access point. It speaks the iperf3 protocol itself: there is no separate iperf3.exe, and it works with ordinary iperf3 3.x programs on the other side.

**Test** (this PC is the client):
- **iperf3 server**: pick a device from the list or type an address. Devices with port 5201 open come first, then devices you tested before. **Port** is 5201 unless the server uses another one.
- **Duration**: 5, 10, 30 or 60 seconds, or Custom (up to an hour).
- **Direction**: **Send (upload)** from this PC, **Receive (download)** to this PC (iperf3 `-R`), or **Both, one after the other**. Sending and receiving at the same time (iperf3 `--bidir`) is not offered.
- **Parallel streams**: 1 to 16 (iperf3 `-P`). Several streams fill fast links better than one.
- **Protocol**: TCP or UDP. For UDP choose the **bitrate per stream** (1, 10, 100 or 1000 Mbit/s, or Custom), as iperf3 `-b` does.
- **Advanced**: **TCP no-delay** (`-N`) and **Skip first seconds** (`-O`, the seconds while TCP speeds up are left out of the result).
- While it runs you see the speed of every second in a chart. **Stop** ends the test early and keeps what was measured so far.
- The result shows the average, the lowest and highest second, how much was transferred, sender and receiver speeds, and a table per stream when more than one stream ran. For TCP it shows retransmits when the sending side reports them (a real iperf3 server does when it sends; otherwise "–"). For UDP it shows jitter and lost / total datagrams.
- Clear messages for the usual problems: nothing listening on that port, the server busy with another test, a server that does not speak iperf3, or no answer at all (device off, or a firewall dropping the connection).

**Server** (this PC is the server, for testing from another device):
- Press **Start server**. IP Scanner then listens on the port (5201 by default) on TCP and UDP and shows the addresses to use, for example "Listening on 192.168.1.10:5201 (Ethernet)". On the other device run `iperf3 -c 192.168.1.10` (add `-R` for the other direction), or use IP Scanner's Test tab on another PC.
- **Listen on**: All interfaces (as before) or one network adapter. The panel lists every interface of this PC with its kind (Ethernet, Wi-Fi, VPN/tunnel, virtual, other) and whether the server is reachable there, and warns when a VPN/tunnel, a virtual adapter or a public address is among them.
- It answers one test at a time (a second client is told the server is busy) and accepts TCP and UDP, several streams and reverse mode. Tests run at most an hour with at most 32 streams.
- The list shows each test as it runs and when it ends: client and device name, direction, speed and time.
- **The server never starts by itself**, not even in tray mode. It stops when you press **Stop server**, when IP Scanner closes, and after 30 minutes without tests (untick **Stop after 30 minutes without tests** to keep it running).
- **Windows Firewall asks once** the first time the server starts, whether IP Scanner may accept connections. Allow it on private networks. If you said no, the other device gets no answer; allow IP Scanner in Windows Security > Firewall & network protection > Allow an app through firewall.

**History** (under both tabs): the last 500 results in `iperf-history.json` in the profile folder, tests from this PC and tests other devices ran against its server. Pick a **Device** to see only its tests, tick two results and press **Compare** to see them side by side, or **Export CSV** (saved in `IPScanner-exports\` next to the exe).

## Features

### Devices
- **Discovery**: ARP, ping and a TCP fallback per address (128 at a time); Bonjour/mDNS, UPnP/SSDP, the IPv6 neighbour table. Also **ONVIF** cameras (WS-Discovery) and **MikroTik** neighbour discovery (MNDP, UDP 5678).
- **Port scan** (optional), **UDP check** of 10 well-known services, **SNMP** (`public`, read only), **weak spots** (old TLS, self-signed or expired certificates, SMBv1, VNC without a password, risky services, SNMP `public`, router UPnP).
- **Names** from NetBIOS, Bonjour, UPnP (Sonos rooms), UniFi discovery, SNMP, DNS (system and router), LLMNR and web titles, plus your own names and notes.
- **Device recognition** (new): a card in the panel says what the device is, using only what it announces. It never signs in.
  - **Synology** NAS: model, DSM version, services (Plex, Drive, Photos…), **Open DSM**.
  - **Sonos**: room, model, software.
  - **UniFi**: model, firmware, controller.
  - **MikroTik**: identity, board, RouterOS version.
  - **Printers**: model, how it prints (IPP, raw 9100).
  - **IP cameras** (ONVIF): maker, model, RTSP port.
  - **Home Assistant**: version, address.
  - **Apple**: model name from the model code (for example "iPhone16,2" → iPhone 15 Pro Max).
  - **Windows PCs**: computer name, workgroup, Remote Desktop on or off, **Browse shares**.
  - **Open web interface** picks the best web port (HTTPS before HTTP, the device's own admin port first).
- **Device types** with confidence and evidence: a fingerprint list of 75 product-specific address blocks (633 IEEE prefixes, checked against the IEEE list) and 79 rules for Bonjour, UPnP, names and ports: game consoles (PlayStation, Nintendo, Xbox, Steam Deck), Apple TV vs iPhone/iPad/Mac/HomePod, Amazon Echo vs Fire TV vs Kindle vs Ring, Google Chromecast and Nest, Roku, Philips Hue, IKEA, Shelly, Tuya and ESP-based plugs, TP-Link Kasa/Tapo plugs and cameras (vs TP-Link routers), robot vacuums, Dyson, Sonos, Bose, Denon/Marantz, Yamaha MusicCast, Samsung and LG TVs vs phones vs appliances, printers, IP cameras, NAS, Raspberry Pi (**Mini PC / board**), VoIP phones (**VoIP phone**), solar inverters and battery systems, EV chargers, and virtual machines (VMware, Hyper-V, VirtualBox, Parallels, Xen, QEMU). Types can be set by hand and are learned (see above).
- **Trusted devices** (new): tick a device as trusted; the table shows a TRUSTED chip, and **Only untrusted** hides them.
- **IP conflicts** (new): when two network cards answer for the same IP address, a red banner appears above the table. The rows get a **SAME IP** chip and the conflict goes into the events. The check uses ARP vs NetBIOS/UniFi/MikroTik replies in the same scan, and an address that flips between two MACs across the last scans. Virtual (Hyper-V, VMware…) and private MAC addresses are ignored.
- **Device history** (new): first seen, last seen, IP addresses over time, 30-day uptime (once there are 6 hours of samples).
- List or **Groups** view, CSV export (with Trusted, Recognised as, IP conflict, and the type's confidence, who set it, the evidence and the product), history and compare, offline rows, Wake-on-LAN, shared folders, live ping, tray watch.

### Health
- **Monitoring** (after **Start monitoring**) takes one sample a minute while IP Scanner runs, also in the tray. Each sample pings the gateway and every monitored device, and times one DNS question to the router.
  - The gateway, routers, access points, switches, controllers and NAS are monitored by default. Turn it on or off per device with **Watch this device**.
  - The internet (1.1.1.1) is only pinged when **Monitor the internet** is on in settings. It is off by default. While it is off, the Internet tile and its timeline row show "Not monitored · Check now". **Check now** runs one check.
  - Samples are kept for 30 days, one small file per day.
- **Tiles**: internet, gateway (latency, drops today), DNS (router answer time), devices online, weak spots.
- **Timeline**: the last 24 hours, one block per hour per row: up, slow, down or no data. Under it is a one-line diagnosis, for example "Internet dropped at 03:00 but the gateway stayed up, so the problem is on the internet side, not your network."
- **Ping monitor**: live table with a sparkline per target, every 2 s while the Health tab is open. **Add device** adds any device from the results, or the internet.
- **Events**: the last 30 events (1000 kept on disk): online/offline (with how long), new devices, IP conflicts, new open ports, internet down/up, profile switches.

- **Check my network**: see above.

### Tools
- **Ping**: one ping a second until you press Stop, with min/avg/max, loss and a chart.
- **Traceroute** with names, loss and latency per hop, and a plain explanation (for example "Hop 3 drops some pings but later hops do not: that router just answers pings slowly. Your connection is fine."). **MTR** keeps tracing until you press Stop.
- **DNS lookup**: A, AAAA, MX, TXT, CNAME, PTR, NS, SOA. It asks your router; the tick box **Also ask 1.1.1.1 and 8.8.8.8** compares the answers.
- **Port scanner** for any host or IP, with port lists such as `1-1024,3389,8080`.
- **Subnet calculator**: CIDR, IP + mask, or a range (`10.0.0.5 - 10.0.0.20` gives the smallest CIDR list). It also splits a network into smaller ones.
- **MAC lookup**: maker, private (randomised) or not, multicast.
- **Wake-on-LAN** for any MAC address, with broadcast address and port.
- **Internet speed**: download, upload, latency, jitter and latency under load, against Cloudflare's speed test (about 20 s).
- **iPerf3 speed test**: iperf3 client and server built in, TCP and UDP, 1 to 16 streams, upload, download or both, live chart, history with compare and CSV export. See above.

### Wi-Fi
- Current connection: network, access point (named from your scan when it is one of yours), signal in dBm and %, band, channel and width, link speed, Wi-Fi standard, security.
- Channel chart for 2.4 GHz and 5 GHz (6 GHz listed where present) and the nearby networks table.
- **Summary** at the top: the few things worth knowing or doing in plain sentences, most important first (signal, band, security, neighbours on your channel, which access point to move).
- **Refresh / Rescan** say "Scanning…" while Windows looks for networks (about 4 seconds) and report how many were seen.
- **Channel advice**, always shown when networks are seen:
  - One card per band (bands where networks are seen, plus the one you are on) with the best channel, a score out of 100, why, the width to use, and an alternative or a channel to avoid.
  - How it scores: every network seen that is not yours counts, weighted by its signal strength and by how much it overlaps the channel. On 2.4 GHz only 1, 6 and 11 are suggested; channels up to 4 apart overlap. On 5 and 6 GHz the networks' widths are taken into account. Your own access points count separately: two of your radios on one channel take turns, which is always bad.
  - 5 GHz prefers channels without radar detection (36–48, 149–161). DFS channels (52–144) are offered as alternatives, with the note that they can pause for a minute after radar. 6 GHz suggests preferred-scanning channels (5, 21, 37, …).
  - Width: 2.4 GHz → 20 MHz; 5 GHz → 80 MHz if that block is clear, else 40; 6 GHz → 160 MHz if clear.
  - **Your access points**: one row per radio, named from your device list (Hallway AP, Office AP …), with the channel now, the suggested one, why, and a priority: **HIGH** (two of your radios share a channel, or the channel is busy), **LOW** (a channel at least 15 points better exists) or **KEEP**. When two of yours share a channel, the stronger one keeps it and the other moves.
  - IP Scanner only suggests, from what this PC saw in its last scan (**Rescan** scans again). Change channels in your UniFi controller or router; the panel links to its web interface.
- Windows 11 (24H2 and later) only gives Wi-Fi scan results to apps that may use the location. When that is blocked, the tab says so and has a button that opens **Settings > Privacy > Location**.

## Files it writes

IP Scanner is portable: everything is kept next to the exe and nothing is written anywhere else (not AppData, not Temp, not Downloads). To move it, move the folder; to remove it, delete the folder.

Next to the exe:
- `IPScanner-profiles.json`: profiles and app-wide settings
- `IPScanner-profiles\<profile>\`: per profile `IPScanner-settings.json`, `IPScanner-last.json`, `known-devices.json` (names, notes, trusted, IP history, types you set), `learned-types.json` (types learned from them, at most 200), `device-cache.json` (what devices told about themselves, at most 2000), `IPScanner-history\` (last 30 scans), `IPScanner-events.jsonl` (last 1000 events), `IPScanner-monitor\` (one file per day, 30 days), `iperf-history.json` (last 500 iPerf3 results)
- `IPScanner-reports\`: saved network-check reports (last 20), only when you press Save report
- `IPScanner-session.txt`: the current window address with its token, only while the exe runs (deleted on exit). It is written even in read-only mode (see below); it is harmless if a sync service copies it.
- `IPScanner-lock.json`: which PC and Windows user run IP Scanner from this folder, refreshed every minute while it runs (deleted on exit)
- `IPScanner-errors.log`: only if something goes wrong in the window

- `IPScanner-exports\`: CSV exports (devices and iPerf3 history), only when you press Export CSV
- `IPScanner-window\`: the data Edge keeps for the IP Scanner window (its own profile, separate from your normal Edge).
  - IP Scanner trims it at every start (before the window opens) and after the window closes. Caches, downloaded components, crash reports and metrics go; it keeps only what remembers the window's size and place (`Local State`, `Default\Preferences`).
  - Settings shows its size, and **Clear window data** empties the caches at once.

If the folder cannot be written to (for example inside Program Files or on a read-only drive), IP Scanner says so and does not start.

**Dropbox, OneDrive, Google Drive:** IP Scanner can run from a synced folder, but not on two PCs at the same time: the sync service would make conflicting copies of the settings, device names and history. When it is already running from the folder on another PC, or under another Windows user on the same PC (`IPScanner-lock.json` refreshed in the last 3 minutes), IP Scanner asks: **Quit**, or **Run anyway (read-only)**. Read-only scans and shows everything but saves nothing to the shared files (a banner says so); the window then uses its own `IPScanner-window-<PC name>` folder. A lock that has not been refreshed for 3 minutes (the other copy crashed) is taken over. Settings › Window data tells when the folder is synced and suggests excluding `IPScanner-window` from syncing.

**Damaged files:** files are saved through a temporary file and only replace the old one when complete, so a failed save never destroys the old file. A file that cannot be read (for example a half-synced copy) is kept as `<name>.corrupt-<date-time>` rather than overwritten, and IP Scanner starts that list afresh; the copy can be restored by hand. A damaged profile list is rebuilt from the profile folders.

## Network traffic

Everything that touches devices only reads: no logins, no changes, no SNMP SET, no UPnP mapping changes.

**On your network** (automatic): the addresses you scan; Bonjour, SSDP, WS-Discovery and MNDP multicast/broadcast on the selected networks; IPv6 `ff02::1`; DNS questions to your router and the system resolver. Monitoring sends one ping per minute to the gateway and each monitored device, and one non-recursive DNS question (RD=0) to the router, which therefore never forwards it to the internet.

**Ports it listens on:** the window talks to the exe over `127.0.0.1` on a random port, which other devices cannot reach. IP Scanner listens on TCP+UDP 5201 (or the port you choose) only while the iPerf3 server is started. It listens on nothing else.

**To the internet**, exactly these, and only when listed:

| Host | When | Can be turned off |
|---|---|---|
| `api.ipify.org` (fallback `checkip.amazonaws.com`) | once per start, and again when this PC joins another network, for the public IP | yes, settings: Show my public IP |
| `1.1.1.1` (fallback `8.8.8.8`), ICMP ping | once a minute, only with **Monitor the internet** on (off by default) | it is opt-in |
| `1.1.1.1`, then `8.8.8.8`, ICMP ping | when you press **Check now** (Health) | runs only on click |
| `1.1.1.1`, ICMP ping every 2 s | only if you add "Internet" to the ping monitor, while the Health tab is open | remove it from the monitor |
| `1.1.1.1` and `8.8.8.8`, DNS (UDP 53) | DNS lookup tool with **Also ask 1.1.1.1 and 8.8.8.8** ticked, on click | runs only on click |
| `speed.cloudflare.com` (HTTPS) | **Internet speed** tool, on click (about 20 s, up to a few hundred MB on fast lines) | runs only on click |
| **Check my network** (all on the one click): `1.1.1.1` and `8.8.8.8` (4 ICMP pings each), `1.1.1.1` DNS (one question), `https://www.cloudflare.com/cdn-cgi/trace` (one small HTTPS request), `http://www.msftconnecttest.com/connecttest.txt` (Windows' own connection test, for sign-in pages), `api.ipify.org` / `checkip.amazonaws.com` (public IP), and one ping towards `1.1.1.1` that stops at the second hop (double NAT). The router's DNS is asked for `www.google.com`, `www.microsoft.com` and `www.cloudflare.com`, which it forwards to your provider. | runs only on click |
| any host you type | Ping, Traceroute/MTR, Port scanner, iPerf3 speed test, on click; the traceroute also asks your normal DNS for the names of the hops | runs only on click |

No telemetry, no update checks, nothing else.

**Edge's own traffic:** the window is Microsoft Edge, started with flags that switch off its background extras. With them, Edge does not download components, optimization hints or Safe Browsing lists for the window, and sends no pings, crash reports, domain-reliability or metrics uploads: `--disable-component-update`, `--disable-background-networking`, `--disable-features=OptimizationHints,…,Translate,MediaRouter`, `--no-pings`, `--disable-domain-reliability`, `--disable-breakpad`, `--metrics-recording-only`. This also keeps `IPScanner-window\` small.

## Known limits

- **Devices behind some Wi-Fi extenders share one MAC address.** Such an extender answers with its own MAC for everything behind it. Names found on the network, ports and changes are kept apart by address, but your own name, notes and the Trusted mark belong to the MAC, so those devices share them.
- **Tested by programs more than by people.** The full test suite passes on Windows 11 and on Linux, and the program itself has been started, used and closed on Windows by a script. Not yet confirmed by hand on a real PC: the tray menu and notifications, sleep and wake, changing networks, the Wi-Fi tab with channel advice while connected, Wake-on-LAN, two PCs sharing one folder, and iPerf3 through the Windows firewall.
- Cached device details can be up to the refresh interval old (a renamed device shows its old name until then); open ports are always live. TLS versions and certificate details taken from an earlier look say so with their age ("checked 3 days ago") in the device panel and in the weak-spot sentences; a certificate whose stored expiry date has passed counts as expired.
- This PC: the network graph counts the adapters selected on the Devices tab. IP Scanner's memory is its working set (close to Task Manager's figure, not identical).
- Check my network: a check that was stopped, or did not run every step, shows **Incomplete** (or **Problems** if it found one), never **Good**. The scan replaces the device list like a normal scan; without **Include ports** the weak-spot item uses the port data from before the check. A router that blocks ping shows as a warning, not a problem. Double NAT can only be told for sure when the router speaks UPnP; otherwise the second hop is used as a hint. The MTU / fragmentation test is not included.
- Channel advice: one scan is a snapshot; busy times differ. The country is not known, so 2.4 GHz channels 12/13 and 5 GHz channel 165 are never suggested. 6 GHz neighbours count as 20 MHz wide (their width is not read). Own access points are recognised by having the same network name as your connection, or a MAC close to an access point in your device list.
- No logins to any device, ever. So a recognition card only shows what the device announces. A Synology without Bonjour, for example, shows no DSM version.
- Wi-Fi: Windows 11 24H2 and later need location access for nearby networks (see above). The 6 GHz channel width is not read (shows 20 MHz). The tab is hidden on PCs without Wi-Fi.
- Monitoring only runs while IP Scanner runs (window or tray). Uptime figures appear after 6 hours of samples.
- Internet speed depends on Cloudflare's servers and your PC; on very fast lines (over 1 Gbit/s) the result may be lower than the line. The iPerf3 test needs an iperf3 3.x server on the other side, or IP Scanner's own server.
- iPerf3: sending and receiving at the same time (`--bidir`) is not offered, and the server refuses it. TCP retransmits are only known when the sending side reports them: IP Scanner does not count its own, so they show as "–" when this PC sends. For UDP, jitter and loss cover the whole test, including skipped first seconds.
- IP conflicts are only seen when the second device answers ARP, NetBIOS, UniFi or MikroTik discovery, or across scans.
- Profile auto-switch needs one scan per network first (to learn the router's MAC). Two networks with the same router MAC (rare) cannot be told apart.
- Phones and tablets with a private (changing) MAC address are recognised again by their own name (from Bonjour, NetBIOS, LLMNR or the router's DNS) when that name is distinctive, so their name, notes and type carry over. They stay NEW, and are not trusted, until you confirm the match in the device panel: **Same device** (which also gives back an earlier trust) or **Not the same device** (which undoes it). Generic names such as "iPhone", "Galaxy-S23" or "MacBook-Pro" are never used for this, and two devices online at the same time with the same name are kept apart. The device history shows "Matched by name".
- Windows Defender Firewall may ask once whether IP Scanner may use the network, and once more when the iPerf3 server first starts. "Allow on private networks" is fine.
- Devices on other subnets give no MAC, vendor or Wake-on-LAN. Phones asleep on Wi-Fi may not answer the first scan.
- Device types: a "guess" is only that; set the type by hand where it is wrong. A learned type needs exactly the same open ports among the Common ports, so a device whose ports were never scanned is not matched, and one whose common ports change no longer matches. Phones and many tablets use private addresses and are never learned from.
- The CSV is comma-separated UTF-8 (Turkish Excel: use Data > From Text/CSV).

## Release notes

### 1.0.0 (22 Dec 2026)
First public release.
