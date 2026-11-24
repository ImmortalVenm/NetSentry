"""Firewall control via Windows Defender Firewall (GlassWire "Firewall" + more).

Rule types (all created as rules named "NetSentry ..." so they're easy to
audit in wf.msc and never touch your own rules):
  * app      - block an executable (in + out), optionally for N minutes
  * ip       - block a remote IP / CIDR
  * domain   - block a domain: its IPs are resolved and kept fresh every minute
               (note: CDN-hosted domains share IPs with other sites)
  * country  - block all IP ranges of a country (needs the DB-IP GeoIP database)
Lockdown   - default-deny outbound; only apps you marked "trusted" (plus
             Windows networking services and NetSentry itself) may connect.
             Undo any time from the UI, the tray, or:  python -m netsentry --unlock
Requires running NetSentry as Administrator.
"""
from __future__ import annotations

import hashlib
import ipaddress
import logging
import ntpath
import os
import socket
import sys
import tempfile
import time
import uuid
from xml.sax.saxutils import escape as _xesc

from .util import IS_WINDOWS, is_admin, run, run_rc

log = logging.getLogger("netsentry.firewall")
CHUNK = 500  # remote addresses per rule (keeps the netsh command line well under limits)


def _h(s: str) -> str:
    return hashlib.sha1(s.lower().encode()).hexdigest()[:8]


def internet_ranges() -> list[str]:
    """Every public IPv4 range (the whole address space minus private / LAN / reserved blocks) + global IPv6.
    Used for 'block internet only' rules, so the app can still reach printers, NAS, smart-home devices."""
    keep_local = [ipaddress.ip_network(n) for n in (
        "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
        "192.0.0.0/24", "192.168.0.0/16", "198.18.0.0/15", "224.0.0.0/4", "240.0.0.0/4")]
    nets = [ipaddress.ip_network("0.0.0.0/0")]
    for ex in keep_local:
        nxt = []
        for n in nets:
            if ex.subnet_of(n):
                nxt.extend(n.address_exclude(ex))
            elif not n.subnet_of(ex):
                nxt.append(n)
        nets = nxt
    return [str(n) for n in ipaddress.collapse_addresses(nets)] + ["2000::/3"]


def _netsh(*args) -> tuple[bool, str]:
    rc, txt = run_rc(["netsh", "advfirewall", *args], timeout=60)
    return rc == 0, txt.strip()


# ------------------------------------------------------------------ expiry tasks
# A temporary block must end on time even if NetSentry is closed or the PC was off. For each timed rule we register
# a one-shot Task Scheduler task that runs netsh directly as SYSTEM. The action is netsh.exe with fixed arguments -
# never a script file in a user-writable folder, which would let any program run code as SYSTEM.
# StartWhenAvailable makes a missed expiry (PC off) run at the next start-up.
TASK_FOLDER = "\\NetSentry\\"
MAX_ACTIONS = 30   # Task Scheduler allows 32 actions per task; keep one for the self-delete


def expiry_task_xml(names: list[str], when: float, task_name: str) -> str:
    start = time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(when))  # no zone suffix = local time
    root = os.environ.get("SystemRoot", r"C:\Windows")
    netsh = ntpath.join(root, "System32", "netsh.exe")
    schtasks = ntpath.join(root, "System32", "schtasks.exe")
    acts = "".join(f"<Exec><Command>{_xesc(netsh)}</Command><Arguments>advfirewall firewall delete rule "
                   f"name=\"{_xesc(n)}\"</Arguments></Exec>" for n in names)
    acts += f"<Exec><Command>{_xesc(schtasks)}</Command><Arguments>/Delete /TN \"{_xesc(task_name)}\" /F</Arguments></Exec>"
    return f"""<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>NetSentry: end a temporary firewall block</Description></RegistrationInfo>
  <Triggers><TimeTrigger><StartBoundary>{start}</StartBoundary><Enabled>true</Enabled></TimeTrigger></Triggers>
  <Principals><Principal id="System"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <StartWhenAvailable>true</StartWhenAvailable>
    <ExecutionTimeLimit>PT10M</ExecutionTimeLimit>
    <Enabled>true</Enabled>
  </Settings>
  <Actions Context="System">{acts}</Actions>
</Task>"""


def _task_names(rule_id: str, n_names: int) -> list[str]:
    parts = max(1, -(-n_names // MAX_ACTIONS))
    return [f"{TASK_FOLDER}Expire {rule_id}" + (f" {i + 1}" if parts > 1 else "") for i in range(parts)]


class Firewall:
    def __init__(self, db):
        self.db = db
        self.enr = None  # set by __main__ (needed for domain/country rules)
        self._migrate()
        # per-app policies that live in NetSentry (not in Windows Firewall), keyed by app key (lower-case exe path)
        self._ignored = set(db.get_setting("ignored_apps", []) or [])
        self._watched = set(db.get_setting("watched_apps", []) or [])

    # ------------------------------------------------------------------ storage
    def _migrate(self):
        legacy = self.db.get_setting("blocked_apps", None)
        if legacy:
            rules = self.rules()
            for exe in legacy:
                if not any(r["type"] == "app" and r["target"].lower() == exe.lower() for r in rules):
                    h = _h(exe)
                    rules.append({"id": uuid.uuid4().hex[:10], "type": "app", "target": exe, "created": time.time(),
                                  "expires": None, "names": [f"NetSentry Block {h} {ntpath.basename(exe)}"]})
            self._save(rules)
            self.db.set_setting("blocked_apps", None)

    def rules(self) -> list[dict]:
        return self.db.get_setting("fw_rules", []) or []

    def _save(self, rules):
        self.db.set_setting("fw_rules", rules)

    @property
    def supported(self):
        return IS_WINDOWS

    def _check(self):
        if not IS_WINDOWS:
            return "Firewall control is only implemented for Windows."
        if not is_admin():
            return "Run NetSentry as Administrator to change firewall rules."
        return None

    # ------------------------------------------------------------------ status
    def status(self) -> dict:
        d = {"supported": IS_WINDOWS, "admin": is_admin(), "profiles": {},
             "mode": self.db.get_setting("firewall_mode", "off"), "lockdown": self.db.get_setting("lockdown", {}) or {},
             "trusted": self.trusted(), "rules": self.rules()}
        if IS_WINDOWS:
            out = run(["netsh", "advfirewall", "show", "allprofiles", "state"])
            prof = None
            for line in out.splitlines():
                if "Profile Settings" in line:
                    prof = line.split()[0]
                elif line.strip().lower().startswith("state") and prof:
                    d["profiles"][prof] = line.split()[-1]
        return d

    # ------------------------------------------------------------------ app rules
    def block_info(self, exe: str):
        if not exe:
            return None
        for r in self.rules():
            if r["type"] == "app" and r["target"].lower() == exe.lower():
                return {"id": r["id"], "expires": r.get("expires"), "scope": r.get("scope", "all")}
        return None

    def is_blocked(self, exe: str) -> bool:
        return self.block_info(exe) is not None

    def blocked(self) -> list[str]:
        return [r["target"] for r in self.rules() if r["type"] == "app"]

    def block(self, exe: str, minutes: int | None = None, scope: str = "all") -> tuple[bool, str]:
        """scope 'all' = no network at all; 'internet' = internet blocked, local network still allowed."""
        err = self._check()
        if err:
            return False, err
        if not exe or not os.path.isfile(exe):
            return False, "Executable path not found."
        if scope not in ("all", "internet"):
            return False, "Unknown block scope."
        if self.is_blocked(exe):
            self.unblock(exe)
        base = f"NetSentry Block {_h(exe)} {ntpath.basename(exe)}"
        names = []
        if scope == "all":
            for direction in ("in", "out"):
                ok, txt = _netsh("firewall", "add", "rule", f"name={base}", f"dir={direction}", "action=block",
                                 f"program={exe}", "enable=yes", "profile=any")
                if not ok:
                    _netsh("firewall", "delete", "rule", f"name={base}")
                    return False, txt
            names.append(base)
        else:
            ranges = internet_ranges()
            for i in range(0, len(ranges), CHUNK):
                name = f"{base} (internet #{i // CHUNK + 1})"
                for direction in ("in", "out"):
                    ok, txt = _netsh("firewall", "add", "rule", f"name={name}", f"dir={direction}", "action=block",
                                     f"program={exe}", f"remoteip={','.join(ranges[i:i + CHUNK])}", "enable=yes", "profile=any")
                    if not ok:
                        for n in names + [name]:
                            _netsh("firewall", "delete", "rule", f"name={n}")
                        return False, txt
                names.append(name)
        self._add_rule("app", exe, names, minutes, scope=scope)
        what = "internet access for " if scope == "internet" else ""
        return True, f"Blocked {what}{ntpath.basename(exe)}" + (f" for {minutes} min." if minutes else ".")

    def extend(self, rule_id: str, minutes: int | None) -> tuple[bool, str]:
        """Extend a temporary block by N minutes, or make it permanent (minutes=None)."""
        rules = self.rules()
        r = next((x for x in rules if x["id"] == rule_id), None)
        if not r:
            return False, "Rule not found."
        if minutes is None:
            r["expires"] = None
            msg = f"Block on {ntpath.basename(r['target'])} is now permanent."
            self._unschedule_expiry(r)
        else:
            base = max(r.get("expires") or time.time(), time.time())
            r["expires"] = base + minutes * 60
            msg = f"Block on {ntpath.basename(r['target'])} extended until {time.strftime('%H:%M', time.localtime(r['expires']))}."
            self._schedule_expiry(r)
        self._save(rules)
        return True, msg

    # ------------------------------------------------------------------ NetSentry-only policies
    def is_ignored(self, key: str) -> bool:
        return bool(key) and key.lower() in self._ignored

    def is_watched(self, key: str) -> bool:
        return bool(key) and key.lower() in self._watched

    def set_ignored(self, key: str, on: bool):
        (self._ignored.add if on else self._ignored.discard)(key.lower())
        self.db.set_setting("ignored_apps", sorted(self._ignored))
        return True, ("Alerts muted for " if on else "Alerts back on for ") + ntpath.basename(key)

    def set_watched(self, key: str, on: bool):
        (self._watched.add if on else self._watched.discard)(key.lower())
        self.db.set_setting("watched_apps", sorted(self._watched))
        return True, ("Watching " if on else "Stopped watching ") + ntpath.basename(key) + \
            (" - you'll be alerted whenever it contacts a new host." if on else ".")

    def unblock(self, exe: str) -> tuple[bool, str]:
        for r in self.rules():
            if r["type"] == "app" and r["target"].lower() == exe.lower():
                return self.remove(r["id"])
        return True, "Not blocked."

    # ------------------------------------------------------------------ address rules
    def _add_rule(self, rtype, target, names, minutes, **extra):
        rules = self.rules()
        r = {"id": uuid.uuid4().hex[:10], "type": rtype, "target": target, "created": time.time(),
             "expires": time.time() + minutes * 60 if minutes else None, "names": names, **extra}
        rules.append(r)
        self._save(rules)
        if r["expires"]:
            self._schedule_expiry(r)

    # ---- expiry tasks (see expiry_task_xml)
    def _schedule_expiry(self, r) -> bool:
        if not (IS_WINDOWS and is_admin()):
            return False
        self._unschedule_expiry(r)
        names = r.get("names", [])
        ok_all = True
        for i, tn in enumerate(_task_names(r["id"], len(names))):
            chunk = names[i * MAX_ACTIONS:(i + 1) * MAX_ACTIONS]
            fd, path = tempfile.mkstemp(suffix=".xml")
            os.close(fd)
            try:
                with open(path, "w", encoding="utf-16") as f:
                    f.write(expiry_task_xml(chunk, r["expires"], tn))
                rc, txt = run_rc(["schtasks", "/Create", "/TN", tn, "/XML", path, "/F"])
                if rc != 0:
                    ok_all = False
                    log.warning("Could not schedule expiry for %s: %s", r["target"], txt.strip())
            finally:
                os.remove(path)
        return ok_all

    def _unschedule_expiry(self, r):
        if not (IS_WINDOWS and is_admin()):
            return
        for tn in _task_names(r["id"], len(r.get("names", []))):
            run_rc(["schtasks", "/Delete", "/TN", tn, "/F"])

    def _addr_rules(self, label: str, addrs: list[str]) -> tuple[bool, list[str], str]:
        names = []
        for i in range(0, len(addrs), CHUNK):
            name = f"NetSentry {label} #{i // CHUNK + 1}" if len(addrs) > CHUNK else f"NetSentry {label}"
            joined = ",".join(addrs[i:i + CHUNK])
            for direction in ("out", "in"):
                ok, txt = _netsh("firewall", "add", "rule", f"name={name}", f"dir={direction}", "action=block",
                                 f"remoteip={joined}", "enable=yes", "profile=any")
                if not ok:
                    for n in names + [name]:
                        _netsh("firewall", "delete", "rule", f"name={n}")
                    return False, [], txt
            names.append(name)
        return True, names, ""

    def block_ip(self, ip: str, minutes=None):
        err = self._check()
        if err:
            return False, err
        try:
            net = ipaddress.ip_network(ip.strip(), strict=False)
        except ValueError:
            return False, "Not a valid IP or CIDR."
        if net.is_private or net.is_loopback:
            return False, "Refusing to block a private/LAN address (that could cut off your own network)."
        ok, names, txt = self._addr_rules(f"Block IP {net}", [str(net)])
        if not ok:
            return False, txt
        self._add_rule("ip", str(net), names, minutes)
        return True, f"Blocked {net}" + (f" for {minutes} min." if minutes else ".")

    def _resolve_domain(self, domain: str) -> list[str]:
        ips = set(self.enr.ips_for(domain)) if self.enr else set()
        for host in (domain, "www." + domain):
            try:
                for ai in socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP):
                    ips.add(ai[4][0].split("%")[0])
            except OSError:
                pass
        return sorted(ip for ip in ips if not ipaddress.ip_address(ip).is_private)

    def block_domain(self, domain: str, minutes=None):
        err = self._check()
        if err:
            return False, err
        domain = domain.strip().lower().rstrip(".")
        if domain.startswith(("http://", "https://")):
            domain = domain.split("/")[2]
        if "." not in domain or len(domain) > 253:
            return False, "Not a valid domain."
        ips = self._resolve_domain(domain)
        if not ips:
            return False, "Could not resolve that domain to any public IP right now."
        ok, names, txt = self._addr_rules(f"Block domain {domain}", ips)
        if not ok:
            return False, txt
        self._add_rule("domain", domain, names, minutes, ips=ips)
        return True, f"Blocked {domain} ({len(ips)} IPs, kept up to date)."

    def country_ranges(self, cc: str) -> list[str]:
        db = getattr(self.enr, "country_db", None) if self.enr else None
        if db is None:
            raise RuntimeError("GeoIP database missing - it downloads automatically when online; restart NetSentry and try again")
        cc = cc.upper()
        nets4, nets6 = [], []
        try:
            for network, rec in db:  # maxminddb >= 2.3 supports iteration
                if ((rec or {}).get("country") or {}).get("iso_code") == cc:
                    (nets4 if network.version == 4 else nets6).append(network)
        except TypeError:
            raise RuntimeError("Upgrade maxminddb (pip install -U maxminddb) to enable country blocking")
        out = [str(n) for n in ipaddress.collapse_addresses(nets4)] + [str(n) for n in ipaddress.collapse_addresses(nets6)]
        return out

    def block_country(self, cc: str, minutes=None):
        err = self._check()
        if err:
            return False, err
        cc = cc.strip().upper()
        if len(cc) != 2 or not cc.isalpha():
            return False, "Use a 2-letter country code (e.g. RU, CN, KP)."
        try:
            ranges = self.country_ranges(cc)
        except RuntimeError as e:
            return False, str(e)
        if not ranges:
            return False, f"No IP ranges found for {cc}."
        ok, names, txt = self._addr_rules(f"Block country {cc}", ranges)
        if not ok:
            return False, txt
        self._add_rule("country", cc, names, minutes, count=len(ranges))
        return True, f"Blocked {cc}: {len(ranges)} IP ranges in {len(names)} rule(s)."

    def remove(self, rule_id: str):
        rules = self.rules()
        r = next((x for x in rules if x["id"] == rule_id), None)
        if not r:
            return False, "Rule not found."
        if IS_WINDOWS and is_admin():
            for n in r.get("names", []):
                _netsh("firewall", "delete", "rule", f"name={n}")
            if r.get("expires"):
                self._unschedule_expiry(r)
        self._save([x for x in rules if x["id"] != rule_id])
        return True, f"Removed block on {r['target']}."

    def remove_all(self) -> tuple[bool, str]:
        """Undo everything NetSentry ever put in Windows Firewall: Lockdown, every 'NetSentry ...' rule (including
        ones NetSentry has lost track of) and all expiry tasks. Trusted/ignored/watched lists are kept."""
        err = self._check()
        if err:
            return False, err
        lk = self.db.get_setting("lockdown", {}) or {}
        if lk.get("on"):
            self.lockdown(False)
        known = {n for r in self.rules() for n in r.get("names", [])}
        for r in self.rules():
            if r.get("expires"):
                self._unschedule_expiry(r)
        for n in known:
            _netsh("firewall", "delete", "rule", f"name={n}")
        # sweep leftovers by display name (locale-independent, unlike parsing netsh output)
        ps = ("$r = Get-NetFirewallRule -DisplayName 'NetSentry *' -ErrorAction SilentlyContinue; "
              "$n = @($r).Count; if ($n) { $r | Remove-NetFirewallRule }; "
              "Get-ScheduledTask -TaskPath '\\NetSentry\\' -ErrorAction SilentlyContinue | "
              "Where-Object TaskName -like 'Expire *' | Unregister-ScheduledTask -Confirm:$false; Write-Output $n")
        rc, out = run_rc(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps], timeout=120)
        extra = 0
        try:
            extra = int(out.strip().splitlines()[-1])
        except (ValueError, IndexError):
            pass
        count = len(self.rules())
        self._save([])
        return True, f"Removed {count} NetSentry block(s)" + (f" and {extra} leftover Windows Firewall rule(s)" if extra else "") + \
            ". Lockdown is off. Your trusted, ignored and watched app lists were kept."

    def host_blocked(self, ip: str, name: str | None):
        for r in self.rules():
            if r["type"] == "ip":
                try:
                    if ipaddress.ip_address(ip) in ipaddress.ip_network(r["target"], strict=False):
                        return r["id"]
                except ValueError:
                    pass
            elif r["type"] == "domain" and (ip in r.get("ips", []) or (name and (name == r["target"] or name.endswith("." + r["target"])))):
                return r["id"]
        return None

    # ------------------------------------------------------------------ trust + lockdown
    def trusted(self) -> list[str]:
        return self.db.get_setting("trusted_apps", []) or []

    def is_trusted(self, exe: str) -> bool:
        return bool(exe) and exe.lower() in (t.lower() for t in self.trusted())

    def set_trusted(self, exe: str, on: bool):
        lst = [t for t in self.trusted() if t.lower() != exe.lower()]
        if on:
            lst.append(exe)
        self.db.set_setting("trusted_apps", lst)
        if (self.db.get_setting("lockdown", {}) or {}).get("on") and IS_WINDOWS and is_admin():
            name = f"NetSentry Allow {_h(exe)} {ntpath.basename(exe)}"
            _netsh("firewall", "delete", "rule", f"name={name}")
            if on:
                _netsh("firewall", "add", "rule", f"name={name}", "dir=out", "action=allow", f"program={exe}", "enable=yes")
        return True, ("Trusted " if on else "Untrusted ") + ntpath.basename(exe)

    def _essentials(self):
        root = os.environ.get("SystemRoot", r"C:\Windows")
        items = {os.path.join(root, "System32", "svchost.exe"), os.path.join(root, "System32", "lsass.exe")}
        for exe in (sys.executable, getattr(sys, "_base_executable", None)):
            if exe:
                items.add(exe)
                for sib in ("pythonw.exe", "NetSentry.exe", "NetSentryCLI.exe"):   # venv or installed app
                    items.add(os.path.join(os.path.dirname(exe), sib))
        return [p for p in items if os.path.isfile(p)]

    def lockdown(self, on: bool, minutes: int | None = None):
        err = self._check()
        if err:
            return False, err
        state = self.db.get_setting("lockdown", {}) or {}
        if on:
            if state.get("on"):
                return True, "Lockdown already active."
            prev = {}
            out = run(["netsh", "advfirewall", "show", "allprofiles", "firewallpolicy"])
            prof = None
            for line in out.splitlines():
                if "Profile Settings" in line:
                    prof = line.split()[0].lower()
                elif "firewall policy" in line.lower() and prof:
                    prev[prof] = line.split()[-1]
            names = []
            for exe in self.trusted() + self._essentials():
                name = f"NetSentry Allow {_h(exe)} {ntpath.basename(exe)}"
                ok, txt = _netsh("firewall", "add", "rule", f"name={name}", "dir=out", "action=allow", f"program={exe}", "enable=yes")
                if ok:
                    names.append(name)
            ok, txt = _netsh("set", "allprofiles", "firewallpolicy", "blockinbound,blockoutbound")
            if not ok:
                for n in names:
                    _netsh("firewall", "delete", "rule", f"name={n}")
                return False, txt
            self.db.set_setting("lockdown", {"on": True, "since": time.time(), "prev": prev, "allow_rules": names,
                                             "until": time.time() + minutes * 60 if minutes else None})
            return True, f"Lockdown ON: only {len(self.trusted())} trusted app(s) + Windows networking may connect out."
        # turn off
        prev = state.get("prev") or {}
        if prev:
            for prof, pol in prev.items():
                _netsh("set", f"{prof}profile", "firewallpolicy", pol)
        else:
            _netsh("set", "allprofiles", "firewallpolicy", "blockinbound,allowoutbound")
        for n in state.get("allow_rules", []):
            _netsh("firewall", "delete", "rule", f"name={n}")
        self.db.set_setting("lockdown", {"on": False})
        return True, "Lockdown OFF - normal outbound access restored."

    def set_mode(self, mode: str):
        if mode not in ("off", "block_new"):
            raise ValueError("mode must be 'off' or 'block_new'")
        self.db.set_setting("firewall_mode", mode)

    # ------------------------------------------------------------------ housekeeping
    def maintain(self, enr=None):
        """Called every minute: expire temporary blocks, refresh domain IPs, end timed lockdown."""
        if enr is not None:
            self.enr = enr
        if not IS_WINDOWS or not is_admin():
            return
        now = time.time()
        if not getattr(self, "_expiry_synced", False):   # once per run: rules made by older versions get a task too
            self._expiry_synced = True
            for r in self.rules():
                if r.get("expires") and r["expires"] > now:
                    self._schedule_expiry(r)
        for r in list(self.rules()):
            if r.get("expires") and now >= r["expires"]:
                self.remove(r["id"])
                log.info("Temporary block on %s expired", r["target"])
            elif r["type"] == "domain":
                ips = self._resolve_domain(r["target"])
                if ips and set(ips) - set(r.get("ips", [])):
                    merged = sorted(set(r.get("ips", [])) | set(ips))[-CHUNK:]
                    for n in r.get("names", [])[:1]:
                        _netsh("firewall", "set", "rule", f"name={n}", "new", f"remoteip={','.join(merged)}")
                    rules = self.rules()
                    for x in rules:
                        if x["id"] == r["id"]:
                            x["ips"] = merged
                    self._save(rules)
        lk = self.db.get_setting("lockdown", {}) or {}
        if lk.get("on") and lk.get("until") and now >= lk["until"]:
            self.lockdown(False)
