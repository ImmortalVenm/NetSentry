# What's new in NetSentry

## 3.1.4

**Capture tab: filters and VPN adapters**
- The filter box accepts shorthand. A port (`1023`), several ports (`80, 443`), a range (`1000-2000`) or an IP address is turned into a proper filter automatically. Invalid filters now come with examples.
- **Fixed:** VPN adapters such as Proton VPN didn't appear in the adapter list:
  - The list hid adapters that weren't connected.
  - It didn't refresh when the VPN connected later.
  - It now updates live, marks VPN adapters, and lists unconnected adapters separately.
- When a VPN is connected but capture is on Wi-Fi or Ethernet, the Capture tab explains that only the encrypted tunnel is visible and which adapter to choose instead.
- **Fixed:** capture used to stop silently when its adapter disappeared (VPN disconnected, adapter unplugged). It now restarts by itself, uses the automatic adapter in the meantime, and switches back when the adapter returns.

## 3.1.3

**Capture tab fixes**
- Analyzing a PCAP file no longer ends in "Failed to fetch":
  - Large files are read a little at a time instead of all at once, which could use several GB of memory and stop NetSentry.
  - Very large captures are analysed up to 2 million packets or 2 minutes, and the report says so.
  - Files over 300 MB get a clear message before uploading.
- **Start / restart** with a mistyped filter or a missing adapter now says exactly what's wrong and keeps capture running on the previous settings. Before, it switched capture off and saved the bad setting.
- If NetSentry doesn't answer at all, every tab now says so in plain words instead of "Failed to fetch".

## 3.1.2

**App window**
- NetSentry opens in its own window, like GlassWire, instead of a browser tab.
  - It uses the Microsoft Edge engine built into Windows, with a separate profile.
  - Closing the window keeps NetSentry running in the tray.
  - Starting it again from the Start menu brings the existing window to the front.
- The tray menu has a new **Open in web browser** item.
- To use a browser tab instead, go to Settings → Background & startup.

**Speed Test**
- New **Measured from your own traffic** panel, using no test traffic:
  - the fastest download and upload your connection actually held for 10 seconds each day
  - ping to the sites you use, timed from TCP handshakes
  - a 30-day history
- Cloudflare's rate limit on download tests is now handled properly:
  - NetSentry stops at once instead of retrying, and remembers how long to wait.
  - The card says why the download wasn't measured.
  - If the Ookla engine is set up, NetSentry switches to it automatically.
- The button always reads **GO**; it no longer changes to "AGAIN".

**Installer**
- "Start NetSentry now" at the end of setup no longer fails with error 740.
- The installer is named and labelled with the right version, also when compiled in the Inno Setup app.

## 3.0.0

**Reliability**
- The packet buffer is capped at about 16 MB.
- Idle hosts are pruned, so long runs in the tray stay small.
- Temporary firewall blocks end on time even when NetSentry is closed.
- **Remove all NetSentry rules** in the Firewall tab, and `--remove-rules` on the command line.

**New features**
- **Diagnostics:** a self-check with a saveable report.
- **Phone and email alerts:** ntfy, Pushover or SMTP.
- **Backup and restore** of your settings.
- **Network-wide DNS:** Pi-hole or AdGuard Home.
- **Important devices:** offline alerts and an online timeline.
- **Monthly data usage**, with an optional limit.
- **Windows installer:** `build_exe.bat`, PyInstaller and Inno Setup.

**Polish**
- All charts now share the Graph tab's readable style.
- The GeoIP data downloads automatically.
