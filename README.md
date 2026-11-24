# NetSentry 3

An open-source, local-only network monitor and firewall for your own Windows PC and home network.

Current version: **3.1.3** · see [CHANGELOG.md](CHANGELOG.md) for what's new.

| Inspired by | What NetSentry gives you |
|---|---|
| **GlassWire** | Live traffic graph, per-app bandwidth, app firewall, all "premium" alert monitors, resource monitor, tray icon |
| **Fing** | Device discovery with real names and models, new-device alerts |
| **Sniffnet** | Packet capture with filters, hosts/countries/ASN, PCAP import and export |
| **Ookla** | A speed test with an Ookla-style dial, bufferbloat grade and history |

Everything runs on your machine. The dashboard listens on `127.0.0.1` only, and nothing is sent anywhere unless you turn on an optional lookup.

---

## Quick start (Windows 10/11)

**Option A: installer.** Run `NetSentry-Setup-<version>.exe` (see [Building the installer](#building-the-installer)), then install [Npcap](https://npcap.com/#download) with the defaults when it reminds you. Start NetSentry from the Start menu. No Python needed. The dashboard opens in its own window (Edge app mode, separate profile), like GlassWire; choose a browser tab instead in Settings.

**Option B: run from the folder.**

1. **Install Python 3.10+** from <https://www.python.org/downloads/>. Tick **"Add python.exe to PATH"**.
2. **Install Npcap** from <https://npcap.com/#download>, keeping the defaults. This enables packet capture.
3. Unzip NetSentry, for example to `C:\Tools\NetSentry`, then double-click **`run_netsentry.bat`**.
   * It asks for Administrator rights.
   * On the first run it installs dependencies into a private `.venv` folder and downloads the free GeoIP, MAC-vendor and threat-intel data.
   * It then opens <http://127.0.0.1:8765/>.
4. Optional: in **Settings**, tick **"Start NetSentry when I sign in"** to monitor in the background from the tray.

Command-line options:

| Command | What it does |
|---|---|
| `run_netsentry.bat` | Dashboard, with a console window |
| `run_netsentry.bat --tray` | Background mode with a tray icon |
| `.venv\Scripts\python -m netsentry --update-geoip --update-oui --update-feeds` | Refresh the data files |
| `.venv\Scripts\python -m netsentry --unlock` | Emergency undo for firewall Lockdown |
| `.venv\Scripts\python -m netsentry --remove-rules` | Remove every NetSentry firewall rule (and Lockdown) |
| `--startup on` / `--startup off` | Turn Start-with-Windows on or off |
| `--import-settings backup.json` | Restore a settings backup |

With the installed app, use `NetSentryCLI.exe` in place of `.venv\Scripts\python -m netsentry`.

Other flags: `--port`, `--iface "Wi-Fi"`, `--no-browser`, `-v`.

---

## Tabs

| Tab | What it does |
|---|---|
| **Graph** | Download and upload as two easy-to-read panels on one time line, each with its own labelled scale. Hover for exact rates and the busiest apps at that moment; peak labels; **MB/s or Mbps**; smoothing; a table view; total/average/peak tiles. Live at 1-second resolution, history of 24 h, 7 d and 30 d+. **Data used this month** per day, with a projection and an optional **monthly data limit** (alerts at 80% / 100%). Per-app filter, top apps, top services, protocol mix (TCP, UDP, **QUIC**, ICMP, **ICMPv6**, IGMP, GRE, IPsec …) and a WAN/LAN split. |
| **Apps** | Every networked app with risk score, badges, publisher/version, signature, VirusTotal result, hosts and traffic, plus an **Actions ▾** menu: **Allow**, **Block** (permanently / 1 h / 24 h / **internet only**, allowing the local network), **extend or make permanent**, **Trust**, **Ignore** (mute alerts), **Watch** (alert on every new host), **Check on VirusTotal**, **Show in Explorer**, **Copy path / SHA-256**, **End process**, Details. |
| **Firewall** | **Apps** table with the same Actions ▾ menu; **Lockdown** (only trusted apps may connect); block **new apps** automatically; block a **domain**, **IP/CIDR** or **country** (permanently or for a while); trusted apps; active rules, each with a menu to remove, extend or make permanent. **Temporary blocks end on time even when NetSentry is closed** (a one-shot Windows scheduled task per rule). **Remove all NetSentry rules** in one click. |
| **Hosts** | Every remote host with: <ul><li>domain (from TLS/QUIC SNI, DNS or the cache)</li><li>country and ASN</li><li>which apps contacted it, and services used</li><li>threat-feed match</li><li>a one-click **Block**</li></ul>Also shows traffic by country. |
| **DNS** | Every domain looked up, with lookup count, what it resolved to and which apps used it. Flags throwaway TLDs, DGA-like (random) names, paste/messaging services, DNS-over-HTTPS resolvers and known-bad domains. Also has a live query log. **Whole network:** with Pi-hole or AdGuard Home on your network, see what *every* device looks up (per-device view) and get alerts when one looks up a known-bad domain. |
| **Connections** | Every kind of traffic: TCP, UDP, **QUIC/HTTP3**, **WebSocket** (ws://), **ICMP/ICMPv6** (with message type), **SCTP**, **DCCP**, **tunnels** (GRE, IPIP, 6in4, IPsec ESP/AH, WireGuard, OpenVPN, L2TP, PPTP, VXLAN, GENEVE, Teredo) and **routing** protocols (OSPF, BGP, RIP, EIGRP, VRRP, HSRP, PIM). Filter by type, **sort by any column**, show listening ports, and see **suspicious ports** flagged. Everything except TCP needs packet capture. |
| **Network Scanner** | ARP sweep plus **mDNS/Bonjour, SSDP/UPnP and NetBIOS** to learn real names and models, plus passive DHCP and mDNS listening. Shows: <ul><li>names like "Kitchen speaker", "[TV] Living Room" or "Pixel-8"</li><li>models like "Google Home Mini"</li><li>services, randomized-MAC detection, first and last seen, custom names</li><li>a port check, plus the surrounding Wi-Fi networks (evil-twin check)</li><li>**Important** devices: alert when one goes offline and when it's back</li><li>an online timeline (24 h / 7 days) per device, and its top DNS lookups (with Pi-hole / AdGuard)</li></ul> |
| **Speed Test** | Ookla-style dial showing download, upload, ping, jitter, **latency under load** and a **bufferbloat grade**. Keeps a history chart and can run on a schedule (off by default). **Measured from your own traffic:** the fastest speed your connection actually reached each day and the ping to the sites you use (from TCP handshakes), with no test traffic at all. Uses the Cloudflare engine (built in), or **Ookla's official CLI** if you install it and accept its license. |
| **Alerts** | Every monitor can be toggled. Desktop/tray notifications are available. A **"While you were away"** summary appears when you come back. |
| **Resources** | CPU, memory, disk, GPU (Intel/AMD/NVIDIA via Windows counters) and top processes, with hover read-outs. |
| **Capture** | Choose the adapter, set a BPF filter, pause or resume, **export PCAP** and **analyze an imported PCAP** (including SNI and QUIC names). |
| **Help** | Built-in guide: a live setup checklist, every tab explained, **what each alert means and what to do**, risk score, glossary, troubleshooting. Searchable. Press **?** or **F1** for help on the page you're on, and every alert has a "What should I do?" link. |
| **Settings** | <ul><li>**Diagnostics**: one-click self-check of everything that depends on your PC, with a saveable report (no secrets)</li><li>**Phone & email alerts** via ntfy, Pushover or SMTP</li><li>**Network-wide DNS** (Pi-hole v6/v5, AdGuard Home)</li><li>**Monthly data limit**</li><li>**Backup & restore** of settings, firewall blocks and device names</li><li>Threat feeds and ThreatFox key</li><li>VirusTotal key</li><li>Start with Windows</li><li>Speed-test schedule and engine</li><li>Upload-alert threshold and allow-list</li><li>Your own blacklist</li><li>**Reports** (7/30 days, printable) and **CSV exports**</li></ul> |

### Alert monitors

All of these are included free:

* First network activity of an app
* New device on the network
* `hosts`/`lmhosts` file changed
* DNS server settings changed
* Proxy settings changed
* New startup program
* Inbound RDP session
* ARP spoofing
* Evil-twin Wi-Fi
* Suspicious-app heuristics
* Known-bad host (threat feeds)
* **Beaconing**: an app checking in with one host at a near-constant interval, which is the typical pattern of malware command-and-control
* **Suspicious ports**: connections to backdoor/RAT, Metasploit, Tor, IRC-botnet or crypto-mining ports; risky services (RDP, VNC, Telnet, SSH, proxies) opened to your network; plus your own watch list
* **Heavy upload**: a likely sign of data theft
* **VirusTotal detection**
* **Important device offline / back online**
* **Monthly data limit** reached (80% and 100%)
* **Network device looked up a known-bad domain** (with Pi-hole / AdGuard Home)
* **Internet slower than usual**
* Weekly report reminder

### Risk score

The score is a triage hint, not a verdict. Each signal adds points:

| Signal | Points |
|---|---|
| Not validly signed | +2 |
| No version or publisher information | +1 |
| Random-looking file name | +1 |
| Runs from Temp, Public or Downloads, or sits loose in the root of ProgramData or AppData | +1 |
| A non-browser contacting paste, blog or messaging services commonly used as malware "dead drops" ([MITRE T1102.001](https://attack.mitre.org/techniques/T1102/001)) | +2 |
| A non-browser contacting throwaway TLDs | +2 |
| Talking to a host listed by a threat feed or your blacklist | +3 |
| Uses DNS-over-HTTPS directly | +1 |
| Beaconing | +1 if signed, +2 if not |
| VirusTotal: 1–2 engines detect it | +2 |
| VirusTotal: 3 or more engines detect it | +4 |
| Uploads far more than it downloads | +1 |

Scores of **2–3 are Medium** and **4 or more are High**.

### Threat intelligence

These feeds are on by default, need no account, refresh every 12 hours, and never match private or LAN ranges:

| Feed | License |
|---|---|
| [abuse.ch Feodo Tracker](https://feodotracker.abuse.ch/blocklist/): botnet C2 IPs | CC0 |
| [FireHOL Level 1](https://github.com/firehol/blocklist-ipsets): attacking and abusive IPs | – |
| [Hagezi Threat Intelligence Feeds (mini)](https://github.com/hagezi/dns-blocklists): about 230k malware and phishing domains | GPL-3.0 |

**Optional:** [ThreatFox](https://threatfox.abuse.ch/api/), which needs a free Auth-Key from auth.abuse.ch.

---

## How the "gaps" are closed

* **Encrypted DNS no longer hides names.** NetSentry reads the server name from each TLS ClientHello. For QUIC/HTTP3, which most Chrome, Edge and YouTube traffic uses, it decrypts the QUIC Initial packet. Those keys are public by design (RFC 9001), and Chrome's split and shuffled ClientHellos are reassembled.
* **Basic mode still names hosts.** Without packet capture, names come from the Windows DNS cache.
* **Short-lived connections are still seen.** Beaconing is detected from TCP SYNs in capture mode, or from socket polling in basic mode.

## Firewall safety

* Every rule is named `NetSentry …` (visible in `wf.msc`) and is removable from the Firewall tab.
* Lockdown keeps Windows networking (svchost) and NetSentry itself working.
* You can undo Lockdown from the red bar at the top, the tray menu, or `python -m netsentry --unlock`.

## Security and privacy of NetSentry itself

* The web UI binds to **127.0.0.1 only**.
* Every API call needs a **random per-session token**. A Host-header check and a strict Content-Security-Policy (no inline scripts) stop websites from controlling NetSentry through CSRF or DNS-rebinding.
* All network-derived text is HTML-escaped. CSV exports are guarded against formula injection.
* Firewall actions only apply to executables NetSentry has observed. Private and LAN addresses can't be blocked by mistake.
* Outbound requests NetSentry makes:
  * the data downloads (db-ip.com, ieee.org and the feed URLs above)
  * reverse DNS of hosts you already talk to
  * the speed test (Cloudflare or Ookla, only when you run one)
  * VirusTotal **hash** lookups, only if you add a key; files are never uploaded
  * phone / email alerts, only if you turn them on (title only unless you choose to include details)
  * your own Pi-hole / AdGuard Home, only if you connect it (read-only)
* Data lives in `%LOCALAPPDATA%\NetSentry`, including `netsentry.log`. Delete that folder to reset.

## Building the installer

On a Windows PC with Python 3.10+, double-click **`build_exe.bat`**. It creates a private build environment, runs PyInstaller with `packaging/netsentry.spec` and produces:

* `dist\NetSentry\` – the app folder: `NetSentry.exe` (tray + dashboard, no console) and `NetSentryCLI.exe` (command-line options). Both ask for Administrator.
* `dist\NetSentry-Setup-<version>.exe` – the installer, if [Inno Setup 6](https://jrsoftware.org/isinfo.php) is installed (`winget install JRSoftware.InnoSetup`).

The installer adds Start-menu shortcuts, can enable Start with Windows, checks for Npcap (its license doesn't allow bundling it), and on uninstall removes NetSentry's firewall rules and start-up task. `.github/workflows/build-windows.yml` builds the same files on GitHub if you keep NetSentry in a repository. Newly built programs are sometimes flagged by antivirus; add an exclusion for the NetSentry folder if that happens.

## Limitations

* Wi-Fi capture on Windows sees *your PC's* traffic. Other devices are discovered, but their traffic isn't visible without a router tap or a mirror port.
* Encrypted Client Hello (ECH), used by some Cloudflare sites in Firefox and Chrome, hides the real server name. NetSentry then shows the public outer name.
* Firewall control, Wi-Fi survey, proxy, autostart, signature checks and GPU counters are Windows-only. The rest works on Linux and macOS (run with `sudo`).
* The port check and ARP scan are for **your own network only**.

## Tests

```
.venv\Scripts\python tests\run_all.py
```

The suite covers:
* the RFC 9001 QUIC key test vectors and QUIC/TLS SNI parsing (including shuffled, split ClientHellos)
* mDNS and SSDP parsing
* threat-feed matching (correctness and speed)
* beaconing, DGA and upload heuristics
* the speed-test engine against a local fake server
* the packet buffer's memory cap and PCAP writer, idle-host pruning, and the firewall expiry tasks
* Pi-hole v6 / v5 and AdGuard Home log parsing, Pi-hole login and re-login, and bad-domain alerts
* passive speed (10-second sustained peaks, speed tests excluded) and handshake ping (retransmitted SYNs ignored)
* phone alerts (severity filter, hourly limit, ntfy format), settings backup round-trip, data-cap maths, device presence, diagnostics redaction

## Project layout

```
netsentry/
  __main__.py   entry point / CLI           tray.py      tray icon + start with Windows
  monitor.py    capture engine & accounting tlsparse.py  TLS + QUIC SNI extraction
  apps.py       process info & risk score   discovery.py mDNS / SSDP / NetBIOS / DHCP names
  detection.py  beaconing, DNS log, uploads feeds.py     threat-intel feeds + matcher
  alerts.py     alert store + monitors      vt.py        VirusTotal hash lookups
  firewall.py   rules, lockdown, trust      speedtest.py Cloudflare / Ookla speed test
  scanner.py    ARP scan, devices, Wi-Fi    report.py    reports + CSV export
  geo.py        names, country, ASN         server.py    local API + dashboard
  system.py     CPU/mem/disk/GPU            static/      dashboard (vanilla JS, no CDN)
  pcapbuf.py    memory-capped packet buffer diagnostics.py self-check + report
  notifier.py   ntfy / Pushover / email     netdns.py    Pi-hole / AdGuard Home query logs
  backup.py     settings export / import    usage.py     monthly data usage + cap
  passive.py    speed + ping from your own traffic
packaging/      PyInstaller spec, Inno Setup script, icon     build_exe.bat  one-click Windows build
```

License: MIT. IP geolocation by [DB-IP](https://db-ip.com) (CC BY 4.0). Threat feeds belong to their respective owners under the licenses listed above.
