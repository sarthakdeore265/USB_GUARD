#!/usr/bin/env python3
"""
USB GUARD - USB Device Control & Monitoring Framework   (single-file edition)
==============================================================================
Everything in ONE file: no package, no folders, no pip installs (Python 3.9+, standard library only).

    python usb_guard.py            desktop app (Demo + Live modes). No screen? falls back to the text demo.
    python usb_guard.py simulate   ANIMATED guided simulation that explains each step (best for presenting)
    python usb_guard.py explain    the same explanation as narrated text (works anywhere, e.g. Colab):  explain 4 --step
    python usb_guard.py demo       text demo of every scenario + audit report (works anywhere, e.g. Colab)
    python usb_guard.py list       list connected USB devices (VID:PID:serial)
    python usb_guard.py enroll     print allowlist entries for connected devices
    python usb_guard.py monitor    real-time monitoring in the terminal   (add --enforce to really block)
    python usb_guard.py report     rebuild HTML / Markdown / CSV report from the latest log
    python usb_guard.py verify-log check the hash-chained log for tampering

In a notebook:  %run usb_guard.py   or   run_headless_demo()
Config, logs and reports are created automatically next to this file (./config, ./logs).
"""
import argparse
import csv
import hashlib
import html
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Callable, Dict, List, Optional

try:
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk
    HAVE_TK = True
except Exception:                      # tkinter missing (e.g. minimal Linux / cloud notebook)
    tk = ttk = messagebox = filedialog = None
    HAVE_TK = False
_TkBase = tk.Tk if HAVE_TK else object
_TopBase = tk.Toplevel if HAVE_TK else object

# ---------------------------------------------------------------- paths (work from a script OR a notebook cell)
try:
    BASE = os.path.dirname(os.path.abspath(__file__))
except NameError:
    BASE = os.getcwd()
if not os.access(BASE, os.W_OK):
    BASE = os.path.join(tempfile.gettempdir(), "usb_guard_data")
os.makedirs(BASE, exist_ok=True)
CFG_PATH = os.path.join(BASE, "config", "policy.json")
LOGDIR = os.path.join(BASE, "logs")
IN_NOTEBOOK = "ipykernel" in sys.modules

DEFAULT_CFG = json.loads(r'''{
  "default_action": "block",
  "non_storage_action": "log",
  "settle_polls": 3,
  "allowlist": [
    {
      "vid": "0781",
      "pid": "5581",
      "serial": "4C530001230912105325",
      "owner": "IT Dept - SanDisk Ultra (Asset #U-014)"
    },
    {
      "vid": "0951",
      "pid": "1666",
      "serial": "*",
      "owner": "Kingston DataTraveler - any unit (company-issued batch)"
    }
  ],
  "blocklist": [
    {
      "vid": "1234",
      "pid": "*",
      "serial": "*",
      "reason": "Vendor ID reserved for known rogue implants"
    }
  ],
  "suspicious_serials": [
    "0000000000",
    "123456789ABC",
    "AAAAAAAAAAAA",
    "0123456789"
  ],
  "enforcement": {
    "dry_run": true,
    "lockdown_storage_on_critical": false
  },
  "audit": {
    "source_dirs": [],
    "bulk_files": 20,
    "bulk_mb": 50,
    "bulk_window_sec": 60,
    "hash_limit_mb": 100,
    "sensitive_extensions": [
      ".docx",
      ".xlsx",
      ".pdf",
      ".pptx",
      ".db",
      ".sql",
      ".key",
      ".pem",
      ".csv",
      ".kdbx"
    ]
  }
}''')


def load_config() -> dict:
    """Load config/policy.json; create it with sane defaults on first run."""
    if not os.path.exists(CFG_PATH):
        os.makedirs(os.path.dirname(CFG_PATH), exist_ok=True)
        with open(CFG_PATH, "w") as fh:
            json.dump(DEFAULT_CFG, fh, indent=2)
    with open(CFG_PATH) as fh:
        return json.load(fh)

# ============================================================================
# DATA MODELS
# ============================================================================
from dataclasses import dataclass, field
from typing import List, Optional

# Severity ordering used for alerts and reports
SEVERITY = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass
class USBDevice:
    vid: str                      # Vendor ID, 4 hex chars, lowercase
    pid: str                      # Product ID, 4 hex chars, lowercase
    serial: str = ""              # Serial number ("" if device has none)
    name: str = ""
    manufacturer: str = ""
    classes: List[str] = field(default_factory=list)  # mass_storage, hid, ...
    instance_id: str = ""         # OS handle (PnP InstanceId / sysfs path)
    mount: Optional[str] = None   # mount point / drive letter if storage

    @property
    def fingerprint(self) -> str:
        return f"{self.vid}:{self.pid}:{self.serial or 'NOSERIAL'}"

    @property
    def is_storage(self) -> bool:
        return "mass_storage" in self.classes

    def brief(self) -> dict:
        return {"vid": self.vid, "pid": self.pid, "serial": self.serial,
                "name": self.name, "classes": self.classes,
                "instance_id": self.instance_id, "mount": self.mount}


@dataclass
class Decision:
    action: str                   # "allow" | "block" | "monitor"
    reason: str
    severity: str = "info"
    flags: List[str] = field(default_factory=list)  # spoofing / policy flags

# ============================================================================
# OS BACKENDS - discover connected USB devices (Windows / Linux / simulated)
# ============================================================================
import json
import os
import platform
import re
import subprocess
from typing import List


LINUX_CLASS = {"08": "mass_storage", "03": "hid", "09": "hub", "01": "audio",
               "0e": "video", "e0": "wireless", "02": "cdc", "0a": "cdc_data",
               "07": "printer", "ff": "vendor_specific"}
WIN_CLASS = {"DiskDrive": "mass_storage", "WPD": "mass_storage", "HIDClass": "hid",
             "Keyboard": "hid", "Mouse": "hid", "USB": None, "Net": "cdc",
             "Bluetooth": "wireless", "Camera": "video", "Image": "video",
             "MEDIA": "audio", "AudioEndpoint": "audio"}


def _read(path: str) -> str:
    try:
        with open(path, "r", errors="ignore") as fh:
            return fh.read().strip()
    except OSError:
        return ""


class LinuxBackend:
    ROOT = "/sys/bus/usb/devices"

    def _mounts(self):
        """Map block device name -> mountpoint."""
        out = {}
        for line in _read("/proc/mounts").splitlines():
            p = line.split()
            if p and p[0].startswith("/dev/"):
                out[os.path.basename(p[0])] = p[1].replace("\\040", " ")
        return out

    def list_devices(self) -> List[USBDevice]:
        devices, mounts = [], self._mounts()
        if not os.path.isdir(self.ROOT):
            return devices
        for entry in sorted(os.listdir(self.ROOT)):
            base = os.path.join(self.ROOT, entry)
            vid, pid = _read(base + "/idVendor"), _read(base + "/idProduct")
            if not vid or ":" in entry:         # skip interfaces (1-1:1.0)
                continue
            classes = set()
            for sub in os.listdir(base):
                if sub.startswith(entry + ":"):
                    c = LINUX_CLASS.get(_read(f"{base}/{sub}/bInterfaceClass").lower())
                    if c:
                        classes.add(c)
            if not classes:
                c = LINUX_CLASS.get(_read(base + "/bDeviceClass").lower())
                if c:
                    classes.add(c)
            if "hub" in classes:                # root hubs / hubs are not "devices"
                continue
            serial = _read(base + "/serial")
            mount = None
            for blk, mp in mounts.items():      # match block device to this USB node
                real = os.path.realpath(f"/sys/class/block/{blk}") if os.path.exists(f"/sys/class/block/{blk}") else ""
                if f"/{entry}/" in real:
                    mount = mp
                    break
            devices.append(USBDevice(vid.lower(), pid.lower(), serial,
                                     _read(base + "/product"), _read(base + "/manufacturer"),
                                     sorted(classes), base, mount))
        return devices


class WindowsBackend:
    PS_DEVICES = ("Get-PnpDevice -PresentOnly | Where-Object { $_.InstanceId -like 'USB\\VID_*' } | "
                  "Select-Object InstanceId,FriendlyName,Class,Manufacturer | ConvertTo-Json -Compress")
    PS_MOUNTS = (
        "Get-CimInstance Win32_DiskDrive | Where-Object { $_.InterfaceType -eq 'USB' } | ForEach-Object { "
        "$d=$_; $q=\"ASSOCIATORS OF {Win32_DiskDrive.DeviceID='\" + $d.DeviceID.Replace('\\','\\\\') + \"'} "
        "WHERE AssocClass=Win32_DiskDriveToDiskPartition\"; "
        "foreach($p in (Get-CimInstance -Query $q)){ "
        "$q2=\"ASSOCIATORS OF {Win32_DiskPartition.DeviceID='\" + $p.DeviceID + \"'} "
        "WHERE AssocClass=Win32_LogicalDiskToPartition\"; "
        "foreach($l in (Get-CimInstance -Query $q2)){ [pscustomobject]@{Pnp=$d.PNPDeviceID;Mount=$l.DeviceID+'\\'} } } } "
        "| ConvertTo-Json -Compress")

    @staticmethod
    def _ps(cmd: str):
        r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", cmd],
                           capture_output=True, text=True, timeout=30)
        txt = r.stdout.strip()
        if not txt:
            return []
        data = json.loads(txt)
        return data if isinstance(data, list) else [data]

    def list_devices(self) -> List[USBDevice]:
        rows, mounts = self._ps(self.PS_DEVICES), self._ps(self.PS_MOUNTS)
        devs = {}
        for r in rows:
            iid = r["InstanceId"]
            m = re.match(r"USB\\VID_([0-9A-F]{4})&PID_([0-9A-F]{4})(&MI_\w+)?\\(.+)", iid, re.I)
            if not m:
                continue
            vid, pid, mi, tail = m.group(1).lower(), m.group(2).lower(), m.group(3), m.group(4)
            cls = WIN_CLASS.get(r.get("Class") or "")
            if mi:                                   # interface of a composite device
                for d in devs.values():
                    if d.vid == vid and d.pid == pid and cls and cls not in d.classes:
                        d.classes.append(cls)
                continue
            serial = "" if "&" in tail else tail     # generated IDs contain '&'
            devs[iid] = USBDevice(vid, pid, serial, r.get("FriendlyName") or "",
                                  r.get("Manufacturer") or "", [cls] if cls else [], iid)
        for mnt in mounts:                           # attach drive letters
            pnp = mnt["Pnp"].upper()
            for d in devs.values():
                if d.serial and d.serial.upper() in pnp:
                    d.mount = mnt["Mount"]
                    if "mass_storage" not in d.classes:
                        d.classes.append("mass_storage")
        return list(devs.values())


class SimBackend:
    """Scripted backend: the demo mutates `.present` between monitor steps."""
    def __init__(self):
        self.present: List[USBDevice] = []

    def list_devices(self) -> List[USBDevice]:
        return list(self.present)


def get_backend():
    return WindowsBackend() if platform.system() == "Windows" else LinuxBackend()

# ============================================================================
# POLICY ENGINE - allowlist / blocklist / spoof detection
# ============================================================================
import json
import os
import re
from typing import List



class PolicyEngine:
    def __init__(self, cfg: dict, state_path: str):
        self.cfg = cfg
        self.state_path = state_path
        self.state = {"serial_map": {}}
        if os.path.exists(state_path):
            with open(state_path) as fh:
                self.state = json.load(fh)

    # ---------- helpers ----------
    @staticmethod
    def _match(entry: dict, d: USBDevice) -> bool:
        def ok(field, value):
            want = str(entry.get(field, "*")).lower()
            return want in ("*", "") or want == value.lower()
        return ok("vid", d.vid) and ok("pid", d.pid) and ok("serial", d.serial)

    def _save(self):
        with open(self.state_path, "w") as fh:
            json.dump(self.state, fh, indent=2)

    # ---------- spoof / anomaly detection ----------
    def detect_spoofing(self, d: USBDevice, connected: List[USBDevice]) -> List[tuple]:
        """Return list of (flag, severity, explanation)."""
        flags = []
        serial = d.serial
        # 1. Serial previously seen on a different VID:PID -> cloned / forged serial
        seen = self.state["serial_map"].get(serial) if serial else None
        if seen and seen != f"{d.vid}:{d.pid}":
            flags.append(("SERIAL_REUSE", "critical",
                          f"Serial {serial} was previously bound to {seen}, now presented by {d.vid}:{d.pid}"))
        # 2. Same fingerprint present twice at once -> duplicate / cloned device
        dup = [c for c in connected if c.fingerprint == d.fingerprint and c.instance_id != d.instance_id]
        if serial and dup:
            flags.append(("DUPLICATE_SERIAL", "high", "Identical VID/PID/serial connected on two ports"))
        # 3. Known-allowed VID:PID but unexpected serial -> clone attempt
        for e in self.cfg.get("allowlist", []):
            if e.get("serial", "*") not in ("*", "") and \
               e["vid"].lower() == d.vid and e["pid"].lower() == d.pid and e["serial"].lower() != serial.lower():
                flags.append(("ALLOWLIST_SERIAL_MISMATCH", "high",
                              f"VID:PID matches approved device '{e.get('owner', '?')}' but serial differs"))
                break
        # 4. Placeholder / low-entropy serials typical of cheap clones & implants
        if serial and (serial.lower() in [s.lower() for s in self.cfg.get("suspicious_serials", [])]
                       or len(set(serial)) <= 2 or len(serial) < 4 or re.fullmatch(r"0+|1234\w*", serial)):
            flags.append(("GENERIC_SERIAL", "medium", f"Placeholder-looking serial '{serial}'"))
        # 5. Storage device without serial -> cannot be fingerprinted
        if d.is_storage and not serial:
            flags.append(("NO_SERIAL", "medium", "Storage device exposes no serial number"))
        # 6. BadUSB indicator: keyboard/HID + mass storage in one device
        if "hid" in d.classes and "mass_storage" in d.classes:
            flags.append(("HID_STORAGE_COMBO", "critical",
                          "Device presents both HID (keyboard) and mass-storage interfaces - BadUSB pattern"))
        elif "hid" in d.classes and d.name and re.search(r"flash|disk|drive|storage", d.name, re.I):
            flags.append(("HID_DISGUISED", "critical", f"'{d.name}' claims to be storage but enumerates as HID"))
        return flags

    # ---------- main decision ----------
    def evaluate(self, d: USBDevice, connected: List[USBDevice]) -> Decision:
        spoof = self.detect_spoofing(d, connected)
        names = [f[0] for f in spoof]
        worst = max((f[1] for f in spoof), key=lambda s: ["medium", "high", "critical"].index(s), default=None)

        for e in self.cfg.get("blocklist", []):
            if self._match(e, d):
                return Decision("block", f"Blocklisted: {e.get('reason', 'policy')}", "high", names)

        if worst in ("high", "critical"):
            return Decision("block", "; ".join(f[2] for f in spoof if f[1] in ("high", "critical")),
                            worst, names)

        # Keyboards, mice, hubs, webcams ... are logged but never auto-blocked unless blocklisted or
        # critically flagged, so enforcement can not lock the operator out of their own machine.
        if not d.is_storage and self.cfg.get("non_storage_action", "log") == "log":
            return Decision("allow", "Non-storage USB peripheral - logged only (no enforcement)",
                            "low" if names else "info", names)

        for e in self.cfg.get("allowlist", []):
            if self._match(e, d):
                if d.serial:
                    self.state["serial_map"][d.serial] = f"{d.vid}:{d.pid}"
                    self._save()
                return Decision("allow", f"Allowlisted ({e.get('owner', 'approved device')})",
                                "low" if names else "info", names)

        default = self.cfg.get("default_action", "block")
        if default == "monitor":
            return Decision("monitor", "Unknown device - allowed in monitor-only mode", "medium", names)
        return Decision("block", "Not on allowlist (default deny)", "medium" if not names else worst, names)

# ============================================================================
# ENFORCER - disable devices (dry-run by default)
# ============================================================================
import platform
import subprocess



class Enforcer:
    def __init__(self, dry_run: bool = True):
        self.dry_run = dry_run
        self.os = platform.system()

    def block(self, d: USBDevice) -> str:
        if self.dry_run:
            return f"DRY-RUN: would disable {d.fingerprint} ({d.instance_id})"
        try:
            if self.os == "Windows":
                cmd = ["powershell", "-NoProfile", "-Command",
                       f"Disable-PnpDevice -InstanceId '{d.instance_id}' -Confirm:$false"]
                r = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
                return "BLOCKED via Disable-PnpDevice" if r.returncode == 0 else f"FAILED: {r.stderr.strip()}"
            with open(d.instance_id + "/authorized", "w") as fh:   # Linux sysfs
                fh.write("0")
            return "BLOCKED via sysfs authorized=0"
        except Exception as exc:  # permissions, missing tools, ...
            return f"FAILED: {exc}"

    def lockdown_storage(self, enable: bool = True) -> str:
        """Temporarily disable ALL USB mass-storage (optional policy action)."""
        if self.dry_run:
            return f"DRY-RUN: would {'disable' if enable else 'enable'} all USB storage"
        try:
            if self.os == "Windows":
                import winreg
                key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                                     r"SYSTEM\CurrentControlSet\Services\USBSTOR", 0, winreg.KEY_SET_VALUE)
                winreg.SetValueEx(key, "Start", 0, winreg.REG_DWORD, 4 if enable else 3)
                return "USB storage " + ("DISABLED" if enable else "ENABLED") + " (USBSTOR Start value)"
            subprocess.run(["modprobe", "-r" if enable else "", "usb_storage"], check=True)
            return "USB storage module " + ("unloaded" if enable else "loaded")
        except Exception as exc:
            return f"FAILED: {exc}"

# ============================================================================
# FILE AUDITOR - SHA-256 hashing, origin tracing, bulk-transfer detection
# ============================================================================
import getpass
import hashlib
import os
import time
from typing import Callable, Dict, Optional


def sha256_file(path: str, limit_mb: int = 100) -> Optional[str]:
    try:
        if os.path.getsize(path) > limit_mb * 1024 * 1024:
            return None
        h = hashlib.sha256()
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


class FileAuditor:
    def __init__(self, mount: str, device_fp: str, emit: Callable, cfg: dict):
        self.mount, self.fp, self.emit = mount, device_fp, emit
        self.cfg = cfg
        self.user = getpass.getuser()
        self.snapshot: Dict[str, tuple] = self._scan()   # baseline: existing files are not "transfers"
        self.window: list = []                            # (timestamp, size) of recent creations
        self.bulk_alerted = False
        self.totals = {"created": 0, "modified": 0, "deleted": 0, "bytes": 0}
        self.source_index = self._index_sources(cfg.get("source_dirs", []))

    # --- build an index of system-side files so USB copies can be traced to their origin ---
    def _index_sources(self, dirs):
        idx, n = {}, 0
        for base in dirs:
            for root, _, files in os.walk(base):
                for f in files:
                    if n >= self.cfg.get("max_index_files", 5000):
                        return idx
                    p = os.path.join(root, f)
                    h = sha256_file(p, self.cfg.get("hash_limit_mb", 100))
                    if h:
                        idx.setdefault(h, p)
                        n += 1
        return idx

    def _scan(self) -> Dict[str, tuple]:
        snap = {}
        for root, _, files in os.walk(self.mount):
            for f in files:
                p = os.path.join(root, f)
                try:
                    st = os.stat(p)
                    snap[p] = (st.st_size, st.st_mtime_ns)
                except OSError:
                    pass
        return snap

    def scan(self):
        """Diff against the last snapshot and emit events."""
        now, cur = time.time(), self._scan()
        old = self.snapshot
        lim = self.cfg.get("hash_limit_mb", 100)
        sens = tuple(x.lower() for x in self.cfg.get("sensitive_extensions", []))
        for p, (size, mt) in cur.items():
            rel = os.path.relpath(p, self.mount)
            if p not in old or old[p] != (size, mt):
                kind = "FILE_CREATED" if p not in old else "FILE_MODIFIED"
                h = sha256_file(p, lim)
                origin = self.source_index.get(h) if h else None
                self.totals["created" if kind == "FILE_CREATED" else "modified"] += 1
                if kind == "FILE_CREATED":
                    self.totals["bytes"] += size
                    self.window.append((now, size))
                sev = "medium" if p.lower().endswith(sens) else "info"
                self.emit(kind, sev, device=self.fp, file=rel, size=size, sha256=h, user=self.user,
                          copied_from=origin, sensitive=p.lower().endswith(sens))
        for p in old:
            if p not in cur:
                self.totals["deleted"] += 1
                self.emit("FILE_DELETED", "low", device=self.fp, file=os.path.relpath(p, self.mount), user=self.user)
        self.snapshot = cur
        self._check_bulk(now)

    def _check_bulk(self, now):
        w = self.cfg.get("bulk_window_sec", 60)
        self.window = [(t, s) for t, s in self.window if now - t <= w]
        files, mb = len(self.window), sum(s for _, s in self.window) / 1048576
        if not self.bulk_alerted and (files >= self.cfg.get("bulk_files", 20) or mb >= self.cfg.get("bulk_mb", 50)):
            self.bulk_alerted = True
            self.emit("BULK_TRANSFER", "high", device=self.fp, files=files, megabytes=round(mb, 2),
                      window_sec=w, user=self.user,
                      message=f"{files} files ({mb:.1f} MB) copied to USB within {w}s")
        elif files < self.cfg.get("bulk_files", 20) // 2:
            self.bulk_alerted = False

    def summary(self) -> dict:
        return dict(self.totals, megabytes=round(self.totals["bytes"] / 1048576, 2))

# ============================================================================
# TAMPER-EVIDENT LOG + REPORTS
# ============================================================================
import csv
import hashlib
import html
import json
import os
from collections import Counter
from datetime import datetime


COLORS = {"info": "#6b7280", "low": "#2563eb", "medium": "#d97706", "high": "#dc2626", "critical": "#7f1d1d"}


class EventLog:
    """Append-only JSONL log. Every record carries the SHA-256 of the previous one (hash chain),
    so deleting/editing a line is detectable with `verify`."""
    def __init__(self, path: str, echo: bool = True, callback=None):
        self.path, self.echo, self.callback = path, echo, callback
        self.seq, self.prev = 0, "0" * 64
        if os.path.exists(path):
            for line in open(path):
                rec = json.loads(line)
                self.seq, self.prev = rec["seq"], rec["hash"]

    def log(self, etype: str, severity: str = "info", clock=None, **data):
        self.seq += 1
        ts = (clock() if clock else datetime.now()).isoformat(timespec="seconds")
        rec = {"seq": self.seq, "ts": ts, "type": etype, "severity": severity, "data": data, "prev": self.prev}
        rec["hash"] = hashlib.sha256(json.dumps(rec, sort_keys=True).encode()).hexdigest()
        self.prev = rec["hash"]
        with open(self.path, "a") as fh:
            fh.write(json.dumps(rec) + "\n")
        if self.callback:
            self.callback(rec)          # lets a GUI receive every event live
        if self.echo:
            print(f"[{ts}] {severity.upper():8} {etype:18} {self._short(data)}")
        return rec

    @staticmethod
    def _short(d):
        if d.get("message"):
            return d["message"][:140]
        if d.get("file"):
            extra = f" <- {d['copied_from']}" if d.get("copied_from") else ""
            sz = f" ({d['size']} B)" if "size" in d else ""
            return f"{d['file']}{sz}{extra}"[:140]
        return str(d.get("device") or d.get("fingerprint") or "")


def load(path):
    return [json.loads(l) for l in open(path) if l.strip()]


def verify(path):
    prev = "0" * 64
    for rec in load(path):
        h = rec.pop("hash")
        if rec["prev"] != prev or hashlib.sha256(json.dumps(rec, sort_keys=True).encode()).hexdigest() != h:
            return False, rec["seq"]
        prev = h
    return True, None


def build_summary(events):
    t = Counter(e["type"] for e in events)
    sev = Counter(e["severity"] for e in events)
    devices = {}
    for e in events:
        d = e["data"]
        if e["type"] == "DEVICE_CONNECTED":
            devices[d["instance_id"]] = {"fingerprint": d["fingerprint"], "name": d.get("name", ""), "decision": "?",
                                         "flags": [], "first_seen": e["ts"], "port": d["instance_id"]}
        if e["type"] == "DECISION" and d.get("instance_id") in devices:
            devices[d["instance_id"]].update(decision=d["action"].upper(), flags=d.get("flags", []), reason=d["reason"])
    files = [e for e in events if e["type"] in ("FILE_CREATED", "FILE_MODIFIED", "FILE_DELETED")]
    mb = sum(e["data"].get("size", 0) for e in events if e["type"] == "FILE_CREATED") / 1048576
    alerts = [e for e in events if SEVERITY[e["severity"]] >= SEVERITY["medium"]]
    return {"types": t, "severity": sev, "devices": list(devices.values()), "files": files,
            "megabytes": round(mb, 2), "alerts": alerts, "total": len(events)}


def _line(e):
    d = e["data"]
    msg = d.get("message") or d.get("file") or d.get("reason") or d.get("fingerprint") or ""
    if d.get("copied_from"):
        msg += f"  [copied from {d['copied_from']}]"
    if d.get("sha256"):
        msg += f"  sha256={d['sha256'][:12]}..."
    return f"{e['ts']} | {e['severity'].upper()} | {e['type']} | {msg}"


def generate(log_path, out_dir, title="USB Security Audit Report"):
    events = load(log_path)
    ok, bad = verify(log_path)
    s = build_summary(events)
    os.makedirs(out_dir, exist_ok=True)
    blocked = sum(1 for d in s["devices"] if d["decision"] == "BLOCK")
    allowed = sum(1 for d in s["devices"] if d["decision"] in ("ALLOW", "MONITOR"))
    integrity = "VERIFIED (hash chain intact)" if ok else f"TAMPERING DETECTED at record #{bad}"
    # ---- CSV ----
    with open(os.path.join(out_dir, "usb_events.csv"), "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["seq", "timestamp", "severity", "type", "details"])
        for e in events:
            w.writerow([e["seq"], e["ts"], e["severity"], e["type"], json.dumps(e["data"])])
    # ---- Markdown ----
    md = [f"# {title}", "", f"Generated: {datetime.now():%Y-%m-%d %H:%M}  |  Log integrity: **{integrity}**", "",
          "## Executive Summary", "",
          f"- Total events recorded: **{s['total']}**",
          f"- Devices seen: **{len(s['devices'])}** (allowed: {allowed}, blocked: {blocked})",
          f"- Alerts (medium or higher): **{len(s['alerts'])}**",
          f"- Files written to USB: **{s['types'].get('FILE_CREATED', 0)}** ({s['megabytes']} MB)",
          f"- Bulk-transfer alerts: **{s['types'].get('BULK_TRANSFER', 0)}**", "",
          "## Device Inventory", "", "| Device fingerprint | Port | Name | Decision | Flags |", "|---|---|---|---|---|"]
    for d in s["devices"]:
        md.append(f"| `{d['fingerprint']}` | {d['port']} | {d['name']} | {d['decision']} | {', '.join(d['flags']) or '-'} |")
    md += ["", "## Alerts & Violations", ""] + [f"- {_line(e)}" for e in s["alerts"]]
    md += ["", "## File Transfer Log", ""] + [f"- {_line(e)}" for e in s["files"]]
    md += ["", "## Full Timeline", ""] + [f"- {_line(e)}" for e in events]
    open(os.path.join(out_dir, "usb_audit_report.md"), "w").write("\n".join(md))
    # ---- HTML ----
    def rows(evs):
        return "".join(f"<tr><td>{e['ts']}</td><td><span class='b' style='background:{COLORS[e['severity']]}'>"
                       f"{e['severity']}</span></td><td>{e['type']}</td><td>{html.escape(_line(e).split(' | ', 3)[3])}</td></tr>"
                       for e in evs)
    dev_rows = "".join(f"<tr><td><code>{html.escape(d['fingerprint'])}</code></td><td>{html.escape(d['port'])}</td><td>{html.escape(d['name'])}</td>"
                       f"<td><b style='color:{'#16a34a' if d['decision'] != 'BLOCK' else '#dc2626'}'>{d['decision']}</b></td>"
                       f"<td>{html.escape(', '.join(d['flags']) or '-')}</td></tr>" for d in s["devices"])
    page = f"""<!doctype html><html><head><meta charset=utf-8><title>{title}</title><style>
body{{font-family:Segoe UI,Arial,sans-serif;margin:32px;color:#111827;max-width:1100px}}
h1{{border-bottom:4px solid #1e3a8a;padding-bottom:8px}} h2{{color:#1e3a8a;margin-top:32px}}
.k{{display:flex;gap:14px;flex-wrap:wrap}} .c{{background:#f3f4f6;border-radius:10px;padding:14px 20px;min-width:150px}}
.c b{{font-size:28px;display:block}} table{{border-collapse:collapse;width:100%;font-size:13px}}
td,th{{border-bottom:1px solid #e5e7eb;padding:6px 8px;text-align:left}} th{{background:#1e3a8a;color:#fff}}
.b{{color:#fff;padding:2px 8px;border-radius:10px;font-size:11px}}</style></head><body>
<h1>{title}</h1><p>Generated {datetime.now():%Y-%m-%d %H:%M} &mdash; log integrity: <b>{integrity}</b></p>
<div class=k><div class=c><b>{s['total']}</b>events</div><div class=c><b>{len(s['devices'])}</b>devices</div>
<div class=c><b style='color:#dc2626'>{blocked}</b>blocked</div><div class=c><b>{len(s['alerts'])}</b>alerts</div>
<div class=c><b>{s['types'].get('FILE_CREATED', 0)}</b>files to USB</div><div class=c><b>{s['megabytes']}</b>MB copied</div></div>
<h2>Device Inventory</h2><table><tr><th>Fingerprint</th><th>Port</th><th>Name</th><th>Decision</th><th>Flags</th></tr>{dev_rows}</table>
<h2>Alerts &amp; Violations</h2><table><tr><th>Time</th><th>Severity</th><th>Type</th><th>Details</th></tr>{rows(s['alerts'])}</table>
<h2>File Transfers</h2><table><tr><th>Time</th><th>Severity</th><th>Type</th><th>Details</th></tr>{rows(s['files'])}</table>
</body></html>"""
    open(os.path.join(out_dir, "usb_audit_report.html"), "w").write(page)
    return s

# ============================================================================
# MONITOR - the six-step workflow
# ============================================================================
import time
from typing import Dict



class Monitor:
    def __init__(self, cfg: dict, backend, log: EventLog, policy: PolicyEngine, enforcer: Enforcer, clock=None):
        self.cfg, self.backend, self.log, self.policy, self.enforcer = cfg, backend, log, policy, enforcer
        self.clock = clock
        self.known: Dict[str, USBDevice] = {}
        self.allowed: set = set()
        self.auditors: Dict[str, FileAuditor] = {}
        self.pending: Dict[str, int] = {}

    def _emit(self, etype, severity="info", **data):
        return self.log.log(etype, severity, clock=self.clock, **data)

    # STEP 1-2: monitor ports + identify device
    def step(self):
        current = {d.instance_id: d for d in self.backend.list_devices()}
        settle = self.cfg.get("settle_polls", 3)
        for iid, dev in current.items():
            if iid not in self.known:
                self.known[iid] = dev
                self.pending[iid] = 0
            elif iid in self.pending:
                self.known[iid] = dev                       # refresh class / drive-letter while settling
            elif dev.mount and not self.known[iid].mount:
                self.known[iid].mount = dev.mount           # drive letter appeared late
            if iid in self.pending:                         # OS may report storage class a moment late
                self.pending[iid] += 1
                if self.known[iid].is_storage or self.pending[iid] >= settle:
                    del self.pending[iid]
                    self._on_connect(self.known[iid], list(current.values()))
        for iid in [i for i in self.known if i not in current]:
            self._on_remove(self.known.pop(iid))
        # STEP 5: file auditing for allowed storage devices
        for iid in list(self.allowed):
            dev = self.known.get(iid)
            if dev and dev.mount:
                if iid not in self.auditors:
                    self.auditors[iid] = FileAuditor(dev.mount, dev.fingerprint, self._emit, self.cfg.get("audit", {}))
                    self._emit("AUDIT_STARTED", device=dev.fingerprint, message=f"Auditing {dev.mount}")
                self.auditors[iid].scan()

    def _on_connect(self, d: USBDevice, connected):
        self._emit("DEVICE_CONNECTED", "info", fingerprint=d.fingerprint, name=d.name, classes=d.classes,
                   instance_id=d.instance_id, message=f"{d.name or 'USB device'} {d.fingerprint}")
        # STEP 3: authorization check
        dec = self.policy.evaluate(d, connected)
        for flag in dec.flags:
            self._emit("SPOOF_SUSPECTED" if "SERIAL" in flag or "HID" in flag else "ANOMALY", dec.severity,
                       fingerprint=d.fingerprint, flag=flag, message=f"{flag} on {d.fingerprint}")
        self._emit("DECISION", dec.severity, fingerprint=d.fingerprint, instance_id=d.instance_id, action=dec.action, reason=dec.reason,
                   flags=dec.flags, message=f"{dec.action.upper()}: {dec.reason}")
        # STEP 4: enforcement
        if dec.action == "block":
            result = self.enforcer.block(d)
            self._emit("ENFORCEMENT", "high", fingerprint=d.fingerprint, result=result, message=result)
            if self.cfg.get("enforcement", {}).get("lockdown_storage_on_critical") and dec.severity == "critical":
                self._emit("LOCKDOWN", "critical", result=self.enforcer.lockdown_storage(True))
        else:
            self.allowed.add(d.instance_id)

    def _on_remove(self, d: USBDevice):
        self.pending.pop(d.instance_id, None)
        a = self.auditors.pop(d.instance_id, None)
        self.allowed.discard(d.instance_id)
        if a:
            a.scan()
            self._emit("AUDIT_SUMMARY", "info", device=d.fingerprint, **a.summary(),
                       message=f"{a.summary()['created']} created, {a.summary()['modified']} modified, "
                               f"{a.summary()['deleted']} deleted, {a.summary()['megabytes']} MB")
        self._emit("DEVICE_REMOVED", "info", fingerprint=d.fingerprint, instance_id=d.instance_id, message=f"{d.fingerprint} removed")

    def run(self, interval=1.0):
        self._emit("MONITOR_STARTED", message=f"backend={type(self.backend).__name__}, "
                                              f"dry_run={self.enforcer.dry_run}")
        try:
            while True:
                self.step()
                time.sleep(interval)
        except KeyboardInterrupt:
            self._emit("MONITOR_STOPPED", message="Stopped by operator")

# ============================================================================
# GUIDED SIMULATION - step-by-step explanation driven by the real engine
# ============================================================================
import copy
import os
import random
import shutil
import sys
import tempfile
import time


STAGES = [("1", "Monitor", "watch USB ports"), ("2", "Identify", "read VID / PID / serial"), ("3", "Authorize", "policy + spoof checks"),
          ("4", "Enforce", "allow or block"), ("5", "Audit", "track file copies"), ("6", "Report", "tamper-evident log")]
SANDISK = dict(vid="0781", pid="5581", serial="4C530001230912105325", name="SanDisk Ultra USB 3.0", classes=["mass_storage"])
SCENARIOS = [
    dict(label="1  Approved device: allowed, then file copying + bulk copy", dev=SANDISK, setup=[], keep=False, audit=True,
         note="A company-issued SanDisk drive that IT registered on the allowlist."),
    dict(label="2  Unknown flash drive (default deny)", dev=dict(vid="058f", pid="6387", serial="1A2B3C4D5E6F", name="Alcor Flash Drive", classes=["mass_storage"]),
         setup=[], keep=False, audit=False, note="A flash drive someone brought from home. Nobody has approved it."),
    dict(label="3  Blocklisted vendor 0x1234", dev=dict(vid="1234", pid="abcd", serial="9F8E7D6C", name="Generic Mass Storage", classes=["mass_storage"]),
         setup=[], keep=False, audit=False, note="Vendor ID 0x1234 is on the blocklist of known rogue hardware."),
    dict(label="4  Clone of an approved device (duplicate serial)", dev=SANDISK, setup=[SANDISK], keep=True, audit=False,
         note="The approved SanDisk is ALREADY plugged into port 1. An attacker now plugs in a clone with the same serial number."),
    dict(label="5  Forged serial on different hardware", dev=dict(vid="abcd", pid="9999", serial=SANDISK["serial"], name="USB Flash", classes=["mass_storage"]),
         setup=[SANDISK], keep=False, audit=False, note="Earlier today the approved SanDisk was used. Now DIFFERENT hardware claims that same serial number."),
    dict(label="6  Approved model, wrong serial", dev=dict(vid="0781", pid="5581", serial="A1B2C3D4E5F6A7B8C9D0", name="SanDisk Ultra USB 3.0", classes=["mass_storage"]),
         setup=[], keep=False, audit=False, note="Looks like the approved SanDisk model, but the serial number is not the registered one."),
    dict(label="7  BadUSB: flash drive that is also a keyboard", dev=dict(vid="2e8a", pid="000a", serial="0000000000", name="Flash Drive", classes=["hid", "mass_storage"]),
         setup=[], keep=False, audit=False, note="A 'flash drive' hiding a keyboard chip that can type attack commands in seconds."),
    dict(label="8  Plain USB keyboard (logged only)", dev=dict(vid="046d", pid="c31c", serial="", name="USB Keyboard", classes=["hid"]),
         setup=[], keep=False, audit=False, note="An ordinary keyboard. Blocking it could lock the user out, so peripherals are logged but not blocked."),
]
CHECKS = [("SERIAL_REUSE", "Serial number already bound to DIFFERENT hardware?"), ("DUPLICATE_SERIAL", "Same fingerprint already connected on another port?"),
          ("ALLOWLIST_SERIAL_MISMATCH", "Approved VID:PID but an unexpected serial?"), ("GENERIC_SERIAL", "Placeholder / fake-looking serial number?"),
          ("NO_SERIAL", "Storage device with no serial number?"), (("HID_STORAGE_COMBO", "HID_DISGUISED"), "Keyboard (HID) + storage in ONE device? (BadUSB)")]


def _dev(iid, **kw):
    return USBDevice(kw["vid"], kw["pid"], kw["serial"], kw["name"], "", list(kw["classes"]), iid)


class SimEngine:
    """Runs one scenario as a generator. Yields ms to wait (animation) or None at the end of each workflow step."""
    def __init__(self, cfg, ui, scenario):
        self.cfg, self.ui, self.sc = copy.deepcopy(cfg), ui, scenario
        self.tmp = tempfile.mkdtemp(prefix="usbguard_sim_")
        self.logp = os.path.join(self.tmp, "events.jsonl")
        self.events = []
        self.log = EventLog(self.logp, echo=False, callback=ui.log_line)
        self.pol = PolicyEngine(self.cfg, os.path.join(self.tmp, "state.json"))
        self.src, self.usb = os.path.join(self.tmp, "Documents"), os.path.join(self.tmp, "USB_DRIVE")
        os.makedirs(self.src); os.makedirs(self.usb)
        rnd = random.Random(3)
        for n in ("Salary_Q3.xlsx", "Customer_DB.csv", "vpn_private.key"):
            with open(os.path.join(self.src, n), "wb") as fh:
                fh.write(bytes(rnd.getrandbits(8) for _ in range(20 * 1024)))

    def close(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def L(self, etype, sev="info", **data):
        rec = self.log.log(etype, sev, **data)
        self.events.append(rec)
        return rec

    def story(self):
        ui, sc, pol = self.ui, self.sc, self.pol
        ui.reset(sc)
        connected = []
        for i, s in enumerate(sc["setup"]):                    # earlier history the checks depend on
            sd = _dev(f"sim-{i}", **s)
            pol.evaluate(sd, [sd])
            if sc["keep"]:
                connected.append(sd)
        dev = _dev("sim-new", **sc["dev"])
        connected.append(dev)
        fp = dev.fingerprint
        # ---------------------------------------------------------------- STEP 1
        ui.stage(0, "active")
        ui.say("STEP 1 of 6 - MONITOR", sc["note"] + "\n\nUSB Guard asks the operating system for the list of USB devices every second. "
               "A device that was not there a moment ago has just appeared.")
        ui.packet_show(dev.name, "#2563eb")
        yield ui.packet_move(0)
        yield None
        # ---------------------------------------------------------------- STEP 2
        ui.stage(0, "done"); ui.stage(1, "active")
        yield ui.packet_move(1)
        ui.fingerprint(dev)
        ui.say("STEP 2 of 6 - IDENTIFY", f"The device is described by its Vendor ID ({dev.vid}), Product ID ({dev.pid}) and serial number "
               f"({dev.serial or 'none'}). Together they form its FINGERPRINT:\n\n   {fp}\n\nInterfaces it offers: {', '.join(dev.classes)}.")
        self.L("DEVICE_CONNECTED", "info", fingerprint=fp, instance_id=dev.instance_id, name=dev.name, classes=dev.classes, message=f"{dev.name} {fp}")
        yield None
        # ---------------------------------------------------------------- STEP 3
        ui.stage(1, "done"); ui.stage(2, "active")
        yield ui.packet_move(2)
        ui.chk_clear()
        ui.say("STEP 3 of 6 - AUTHORIZE", "The policy engine asks a series of questions about the device. A red cross means a warning sign; "
               "the most serious ones block the device.")
        flags = pol.detect_spoofing(dev, connected)
        names = {f[0]: f for f in flags}
        bl = [e for e in self.cfg.get("blocklist", []) if pol._match(e, dev)]
        yield ui.wait(500)
        ui.chk_add("Is the device on the BLOCKLIST?", "fail" if bl else "pass", bl[0].get("reason", "") if bl else "no match")
        yield ui.wait(600)
        for key, label in CHECKS:
            hit = next((names[k] for k in ((key,) if isinstance(key, str) else key) if k in names), None)
            ui.chk_add(label, "fail" if hit else "pass", f"{hit[0]} ({hit[1]}): {hit[2]}" if hit else "no")
            if hit:
                self.L("SPOOF_SUSPECTED" if "SERIAL" in hit[0] or "HID" in hit[0] else "ANOMALY", hit[1], fingerprint=fp, flag=hit[0], message=f"{hit[0]}: {hit[2]}")
            yield ui.wait(600)
        al = [e for e in self.cfg.get("allowlist", []) if pol._match(e, dev)]
        ui.chk_add("Is it a storage device?", "info", "yes - must be on the allowlist" if dev.is_storage else "no - peripherals are logged, not blocked")
        yield ui.wait(500)
        ui.chk_add("Is it on the ALLOWLIST?", "pass" if al else "info", al[0].get("owner", "approved") if al else "no")
        yield ui.wait(600)
        dec = pol.evaluate(dev, connected)
        yield None
        # ---------------------------------------------------------------- decision (part of step 3/4)
        good = dec.action != "block"
        ui.packet_color("#16a34a" if good else "#dc2626")
        ui.banner(("ALLOWED" if good else "BLOCKED") + f"  -  {dec.reason[:95]}", "#16a34a" if good else "#dc2626")
        order = "blocklist > critical/high spoof flag > non-storage peripherals logged only > allowlist > default deny"
        ui.say("DECISION", f"{dec.action.upper()}  ({dec.severity} severity)\n\nReason: {dec.reason}\n\nDecision order used by the engine:\n{order}")
        self.L("DECISION", dec.severity, fingerprint=fp, instance_id=dev.instance_id, action=dec.action, reason=dec.reason, flags=list(dec.flags),
               message=f"{dec.action.upper()}: {dec.reason}")
        ui.stage(2, "done" if good else "bad")
        yield None
        # ---------------------------------------------------------------- STEP 4
        ui.stage(3, "active")
        yield ui.packet_move(3)
        if good:
            ui.say("STEP 4 of 6 - ENFORCE", "Nothing to enforce: the device is allowed and stays enabled.")
        else:
            res = Enforcer(dry_run=True).block(dev)
            ui.say("STEP 4 of 6 - ENFORCE", "The device is disabled at operating-system level (Windows: Disable-PnpDevice, Linux: sysfs authorized=0).\n\n"
                   f"In this simulation (dry-run): {res}\n\nThe attempt is logged either way.")
            self.L("ENFORCEMENT", "high", fingerprint=fp, result=res, message=res)
        ui.stage(3, "done" if good else "bad")
        yield None
        # ---------------------------------------------------------------- STEP 5
        if good and dev.is_storage and sc.get("audit"):
            ui.stage(4, "active")
            yield ui.packet_move(4)
            ui.audit_viz(True)
            acfg = dict(self.cfg.get("audit", {}))
            acfg["source_dirs"] = [self.src]
            aud = FileAuditor(self.usb, fp, lambda t, s, **d: self.L(t, s, **d), acfg)
            ui.say("STEP 5 of 6 - AUDIT", "The approved drive is now watched. USB Guard keeps a snapshot of its files and compares it every second. "
                   "Watch a confidential file being copied from the PC to the USB drive...")
            yield ui.wait(700)
            yield ui.chip_move("Salary_Q3.xlsx")
            shutil.copy(os.path.join(self.src, "Salary_Q3.xlsx"), os.path.join(self.usb, "Salary_Q3.xlsx"))
            aud.scan()
            r = next(e for e in reversed(self.events) if e["type"] == "FILE_CREATED")
            ui.say("STEP 5 of 6 - AUDIT: file copied", f"New file detected: {r['data']['file']}  ({r['data']['size']} bytes)\n\nSHA-256: {(r['data']['sha256'] or '')[:32]}...\n"
                   f"Traced back to the PC file: {os.path.basename(r['data'].get('copied_from') or '?')}\nSensitive type: {'YES - raised to medium severity' if r['data'].get('sensitive') else 'no'}\n\n"
                   "Every file gets a SHA-256 fingerprint, so the exact data that left the machine can be proven.")
            yield None
            n = self.cfg.get("audit", {}).get("bulk_files", 20) + 5
            ui.say("STEP 5 of 6 - AUDIT: bulk copy", f"Now someone copies {n} files in a few seconds - typical of data theft...")
            yield ui.chip_move(f"x{n} files")
            for i in range(n):
                with open(os.path.join(self.usb, f"export_{i:02d}.dat"), "wb") as fh:
                    fh.write(os.urandom(4096))
            aud.scan()
            b = next((e for e in reversed(self.events) if e["type"] == "BULK_TRANSFER"), None)
            if b:
                ui.banner("ALERT: " + b["data"]["message"], "#dc2626")
            ui.say("STEP 5 of 6 - AUDIT: bulk alert", (b["data"]["message"] if b else "no bulk alert") + f"\n\nThe rule: {self.cfg['audit'].get('bulk_files', 20)} files or "
                   f"{self.cfg['audit'].get('bulk_mb', 50)} MB within {self.cfg['audit'].get('bulk_window_sec', 60)} seconds raises a HIGH alert.")
            ui.audit_viz(False)
            ui.stage(4, "done")
        elif good:
            ui.stage(4, "skipped")
            ui.say("STEP 5 of 6 - AUDIT", "Nothing to audit: this device has no storage, so no files can be copied to it." if not dev.is_storage
                   else "Auditing is skipped in this scenario (see scenario 1 for file auditing).")
        else:
            ui.stage(4, "skipped")
            ui.say("STEP 5 of 6 - AUDIT", "SKIPPED. A blocked device never gets access to the system, so there are no file transfers to audit.")
        yield None
        # ---------------------------------------------------------------- STEP 6
        ui.stage(5, "active")
        yield ui.packet_move(5)
        n_alert = sum(1 for e in self.events if e["severity"] in ("medium", "high", "critical"))
        ui.say("STEP 6 of 6 - REPORT", f"Every event was written to the log: {len(self.events)} records, {n_alert} alerts.\n\n"
               "Each record stores the SHA-256 hash of the PREVIOUS record (see the log panel: 'sha' and the arrow to 'prev'). "
               "That chain makes the log tamper-evident. Reports (HTML / Markdown / CSV) are built from it.")
        yield None
        ok, bad = verify(self.logp)
        ui.say("INTEGRITY CHECK", ("The chain is intact: every record's hash matches, so nothing was edited or deleted." if ok else "Chain broken!") +
               "\n\nNow an attacker edits record #2 to hide the device...")
        yield None
        lines = open(self.logp).read().split("\n")
        lines[1] = lines[1].replace('"type": "', '"type": "EDITED_', 1)
        tp = os.path.join(self.tmp, "tampered.jsonl")
        open(tp, "w").write("\n".join(lines))
        ok2, bad2 = verify(tp)
        ui.banner(("TAMPERING DETECTED at record #%s" % bad2) if not ok2 else "not detected?!", "#7f1d1d")
        ui.stage(5, "done")
        ui.say("INTEGRITY CHECK", f"verify-log result: TAMPERING DETECTED at record #{bad2}.\n\nChanging one record changes its hash, so every later 'prev' no longer matches. "
               "That is how USB Guard proves its evidence has not been altered.\n\nEnd of scenario - choose another one from the list.")
        ui.finished()


# =====================================================================================================
class ConsoleUI:
    """Prints the same story as narrated text (no screen needed)."""
    def __init__(self):
        self.color = sys.stdout.isatty() or "ipykernel" in sys.modules
        self.sym = {"pass": "[ OK ]", "fail": "[FAIL]", "info": "[ .. ]"}

    def c(self, text, code):
        return f"\033[{code}m{text}\033[0m" if self.color else text

    def reset(self, sc):
        print("\n" + self.c("=" * 78, "1;34") + "\n" + self.c("SCENARIO " + sc["label"], "1;34") + "\n" + self.c("=" * 78, "1;34"))
    def stage(self, i, state):
        if state == "active":
            print("\n" + self.c(f"  >>> Pipeline stage {STAGES[i][0]}/6: {STAGES[i][1].upper()}  ({STAGES[i][2]})", "1;36"))
    def say(self, title, text):
        print("\n" + self.c(title, "1;33") + "\n  " + text.replace("\n", "\n  "))
    def packet_show(self, label, color): print(f"  [device appears] {label}")
    def packet_move(self, i): return 0
    def packet_color(self, c): pass
    def fingerprint(self, d): print(f"  [fingerprint] VID={d.vid}  PID={d.pid}  serial={d.serial or '-'}  classes={d.classes}")
    def chk_clear(self): pass
    def chk_add(self, label, status, detail):
        col = {"pass": "32", "fail": "1;31", "info": "36"}[status]
        print("   " + self.c(self.sym[status], col) + f" {label}  -> {detail}")
    def banner(self, text, color): print("\n  " + self.c("*** " + text + " ***", "1;31" if color != "#16a34a" else "1;32"))
    def audit_viz(self, on): pass
    def chip_move(self, label):
        print(f"  [file moving PC -> USB] {label}")
        return 0
    def log_line(self, r): print(self.c(f"      log #{r['seq']:02d} {r['type']:<16} sha {r['hash'][:8]}  <- prev {r['prev'][:8]}", "2"))
    def wait(self, ms): return 0
    def finished(self): pass


def run_console(cfg, which=None, delay=1.2, step=False):
    """Narrated text walk-through. which = scenario numbers (1-8) or None for all."""
    picks = [SCENARIOS[i - 1] for i in which] if which else SCENARIOS
    for sc in picks:
        eng = SimEngine(cfg, ConsoleUI(), sc)
        try:
            for w in eng.story():
                if w is None:
                    if step:
                        try:
                            input("\n  [press Enter for the next step] ")
                        except EOFError:
                            step = False
                    else:
                        time.sleep(delay)
        finally:
            eng.close()


# =====================================================================================================
class GuidedSim(_TopBase):
    """Animated window. Packet = the USB device travelling through the six workflow stages."""
    X0, STEP, BW = 175, 145, 125

    def __init__(self, master, cfg, standalone=False):
        super().__init__(master)
        self.title("USB Guard - Guided Simulation")
        self.geometry("1130x830")
        self.cfg, self.standalone = cfg, standalone
        self.eng = self.gen = self.job = None
        self.playing = self.waiting = False
        self.alive = True
        self.pk_x = 60
        top = ttk.Frame(self, padding=6)
        top.pack(fill="x")
        ttk.Label(top, text="Scenario:").pack(side="left")
        self.combo = ttk.Combobox(top, values=[s["label"] for s in SCENARIOS], state="readonly", width=58)
        self.combo.current(0)
        self.combo.pack(side="left", padx=6)
        self.combo.bind("<<ComboboxSelected>>", lambda e: self.restart())
        ttk.Button(top, text="⏮ Restart", command=self.restart).pack(side="left", padx=2)
        self.b_next = ttk.Button(top, text="Next step ▶", command=self.next_step)
        self.b_next.pack(side="left", padx=2)
        self.b_play = ttk.Button(top, text="▶ Auto-play", command=self.toggle_play)
        self.b_play.pack(side="left", padx=2)
        ttk.Label(top, text="Speed").pack(side="left", padx=(14, 2))
        self.speed = tk.DoubleVar(value=1.0)
        ttk.Scale(top, from_=0.5, to=3.0, variable=self.speed, length=110).pack(side="left")
        self.cv = tk.Canvas(self, width=1090, height=300, bg="white", highlightthickness=1, highlightbackground="#d1d5db")
        self.cv.pack(padx=8, pady=4)
        self._draw()
        bot = ttk.Frame(self, padding=4)
        bot.pack(fill="both", expand=True)
        nf = ttk.LabelFrame(bot, text=" What is happening ", padding=8)
        nf.pack(side="left", fill="both")
        self.t_title = tk.Label(nf, text="", font=("Segoe UI", 13, "bold"), fg="#1e3a8a", anchor="w", justify="left")
        self.t_title.pack(fill="x")
        self.t_text = tk.Label(nf, text="", font=("Segoe UI", 11), anchor="nw", justify="left", wraplength=290)
        self.t_text.pack(fill="both", expand=True)
        cf = ttk.LabelFrame(bot, text=" Authorization checklist ", padding=6)
        cf.pack(side="left", fill="both", padx=6)
        self.chk = tk.Text(cf, width=42, font=("Segoe UI", 10), wrap="word", state="disabled", bg="#f9fafb")
        self.chk.pack(fill="both", expand=True)
        for tg, col in (("pass", "#15803d"), ("fail", "#dc2626"), ("info", "#1d4ed8")):
            self.chk.tag_configure(tg, foreground=col, font=("Segoe UI", 10, "bold"))
        self.chk.tag_configure("small", foreground="#6b7280", font=("Segoe UI", 9))
        lf = ttk.LabelFrame(bot, text=" Hash-chained event log ", padding=6)
        lf.pack(side="left", fill="both", expand=True)
        self.log = tk.Text(lf, width=40, font=("Consolas", 9), wrap="none", state="disabled", bg="#0b1220", fg="#e5e7eb")
        self.log.pack(fill="both", expand=True)
        for s, col in (("info", "#9ca3af"), ("low", "#93c5fd"), ("medium", "#fcd34d"), ("high", "#fb923c"), ("critical", "#f87171")):
            self.log.tag_configure(s, foreground=col)
        self.protocol("WM_DELETE_WINDOW", self.close)
        self.restart()

    # ---------------------------------------------------------------- drawing
    def _draw(self):
        cv = self.cv
        cv.create_rectangle(8, 105, 78, 175, fill="#374151", outline="")
        cv.create_text(43, 140, text="USB\nport", fill="white", font=("Segoe UI", 10, "bold"))
        self.boxes = []
        for i, (n, t, s) in enumerate(STAGES):
            x = self.X0 + i * self.STEP
            r = cv.create_rectangle(x, 100, x + self.BW, 185, fill="#f3f4f6", outline="#9ca3af", width=2)
            cv.create_text(x + self.BW / 2, 126, text=f"{n}  {t}", font=("Segoe UI", 12, "bold"), fill="#111827")
            sub = cv.create_text(x + self.BW / 2, 158, text=s, font=("Segoe UI", 8), fill="#6b7280", width=self.BW - 10)
            self.boxes.append((r, sub, s))
            if i < 5:
                cv.create_line(x + self.BW + 2, 142, x + self.STEP - 2, 142, arrow="last", fill="#9ca3af", width=2)
        self.pk_r = cv.create_rectangle(0, 0, 0, 0, fill="#2563eb", outline="", tags="pk", state="hidden")
        self.pk_t = cv.create_text(0, 0, text="", fill="white", font=("Segoe UI", 9, "bold"), tags="pk", state="hidden", width=104)
        self.ban = cv.create_text(545, 22, text="", font=("Segoe UI", 14, "bold"), fill="#111827")
        cv.create_rectangle(330, 215, 490, 280, fill="#eff6ff", outline="#2563eb", width=2, tags="aud", state="hidden")
        cv.create_text(410, 247, text="PC folder\nC:\\Documents", font=("Segoe UI", 10, "bold"), tags="aud", state="hidden")
        cv.create_rectangle(690, 215, 850, 280, fill="#ecfdf5", outline="#16a34a", width=2, tags="aud", state="hidden")
        cv.create_text(770, 247, text="USB drive\n(approved)", font=("Segoe UI", 10, "bold"), tags="aud", state="hidden")

    # ---------------------------------------------------------------- UI interface used by SimEngine
    def reset(self, sc):
        for i in range(6):
            self.stage(i, "idle")
        self.cv.itemconfigure("pk", state="hidden")
        self.cv.itemconfigure("aud", state="hidden")
        self.cv.itemconfigure(self.ban, text="")
        self.chk_clear()
        self.log.configure(state="normal"); self.log.delete("1.0", "end"); self.log.configure(state="disabled")
        self.pk_x = 60

    def stage(self, i, state):
        r, sub, s = self.boxes[i]
        fill, out, w, dash = {"idle": ("#f3f4f6", "#9ca3af", 2, ()), "active": ("#dbeafe", "#1e3a8a", 5, ()), "done": ("#dcfce7", "#16a34a", 2, ()),
                              "bad": ("#fee2e2", "#dc2626", 3, ()), "skipped": ("#e5e7eb", "#9ca3af", 2, (4, 3))}[state]
        self.cv.itemconfigure(r, fill=fill, outline=out, width=w, dash=dash)
        self.cv.itemconfigure(sub, text="SKIPPED" if state == "skipped" else ("BLOCKED" if state == "bad" else s))

    def say(self, title, text):
        self.t_title.configure(text=title)
        self.t_text.configure(text=text)

    def wait(self, ms):
        return max(1, int(ms / self.speed.get()))

    def packet_show(self, label, color):
        self.cv.itemconfigure(self.pk_r, fill=color, state="normal")
        self.cv.itemconfigure(self.pk_t, text=label, state="normal")
        self.pk_x = 60
        self.cv.coords(self.pk_r, 10, 43, 110, 77)
        self.cv.coords(self.pk_t, 60, 60)

    def packet_color(self, c):
        self.cv.itemconfigure(self.pk_r, fill=c)

    def _glide(self, tag, dx, dy, ms):
        n = max(1, int(ms / 16))
        def tick(k=0):
            if k < n and self.alive:
                self.cv.move(tag, dx / n, dy / n)
                self.after(16, lambda: tick(k + 1))
        tick()

    def packet_move(self, i):
        tx = self.X0 + i * self.STEP + self.BW / 2
        ms = self.wait(800)
        self._glide("pk", tx - self.pk_x, 0, ms)
        self.pk_x = tx
        return ms + 60

    def fingerprint(self, d):
        self.chk_clear()
        self._chk_write(f"VID  {d.vid}     PID  {d.pid}\nSerial  {d.serial or '(none)'}\nInterfaces  {', '.join(d.classes)}\n\n", "small")

    def chk_clear(self):
        self.chk.configure(state="normal"); self.chk.delete("1.0", "end"); self.chk.configure(state="disabled")

    def _chk_write(self, s, tag=None):
        self.chk.configure(state="normal"); self.chk.insert("end", s, tag); self.chk.see("end"); self.chk.configure(state="disabled")

    def chk_add(self, label, status, detail):
        self._chk_write({"pass": "✓  ", "fail": "✗  ", "info": "•  "}[status], status)
        self._chk_write(label + "\n")
        self._chk_write("     " + detail + "\n", "small")

    def banner(self, text, color):
        self.cv.itemconfigure(self.ban, text=text, fill=color)

    def audit_viz(self, on):
        self.cv.itemconfigure("aud", state="normal" if on else "hidden")

    def chip_move(self, label):
        ms = self.wait(1100)
        chip = self.cv.create_text(495, 247, text="📄 " + label, anchor="w", font=("Segoe UI", 10, "bold"), fill="#b45309", tags="chip")
        self._glide(chip, 185, 0, ms)
        self.after(ms + 250, lambda: self.cv.delete(chip))
        return ms + 300

    def log_line(self, r):
        self.log.configure(state="normal")
        self.log.insert("end", f"#{r['seq']:02d} {r['type'][:15]:<15} {r['hash'][:6]}←{r['prev'][:6]}\n", r["severity"])
        self.log.see("end"); self.log.configure(state="disabled")

    def finished(self):
        pass

    # ---------------------------------------------------------------- run control
    def restart(self):
        self._cancel()
        if self.eng:
            self.eng.close()
        self.playing = self.waiting = False
        self.b_play.configure(text="▶ Auto-play")
        self.b_next.state(["!disabled"])
        self.eng = SimEngine(self.cfg, self, SCENARIOS[self.combo.current()])
        self.gen = self.eng.story()
        self._advance()

    def _cancel(self):
        if self.job:
            self.after_cancel(self.job)
            self.job = None

    def _advance(self):
        self.job = None
        if not self.alive:
            return
        try:
            w = next(self.gen)
        except StopIteration:
            self.playing = False
            self.b_play.configure(text="▶ Auto-play")
            self.b_next.state(["disabled"])
            return
        if w is None:
            self.waiting = True
            if self.playing:
                self.job = self.after(int(3200 / self.speed.get()), self._resume)
        else:
            self.job = self.after(max(1, int(w)), self._advance)

    def _resume(self):
        self.job = None
        self.waiting = False
        self._advance()

    def next_step(self):
        if self.waiting:
            self._cancel()
            self._resume()

    def toggle_play(self):
        self.playing = not self.playing
        self.b_play.configure(text="⏸ Pause" if self.playing else "▶ Auto-play")
        if self.playing and self.waiting:
            self._cancel()
            self.job = self.after(600, self._resume)
        elif not self.playing and self.waiting:
            self._cancel()

    def close(self):
        self.alive = False
        self._cancel()
        if self.eng:
            self.eng.close()
        if self.standalone:
            self.master.destroy()
        else:
            self.destroy()


# ======================================================================================
# DESKTOP APPLICATION (Tkinter)
# ======================================================================================
import copy
import ctypes
import itertools
import json
import os
import queue
import random
import shutil
import tempfile
import threading
import time
import webbrowser


NAVY, TEAL, RED, GRN, AMB = "#1e3a8a", "#0f766e", "#dc2626", "#16a34a", "#d97706"

# (button label, device description)   - the scenarios from the project report
PRESETS = [
    ("1  Approved SanDisk (allowlisted)", dict(vid="0781", pid="5581", serial="4C530001230912105325", name="SanDisk Ultra USB 3.0", manufacturer="SanDisk", classes=["mass_storage"], mount=True)),
    ("2  Clone of approved SanDisk (2nd port)", dict(vid="0781", pid="5581", serial="4C530001230912105325", name="SanDisk Ultra USB 3.0", manufacturer="SanDisk", classes=["mass_storage"])),
    ("3  Blocklisted vendor 0x1234", dict(vid="1234", pid="abcd", serial="9F8E7D6C", name="Generic Mass Storage", classes=["mass_storage"])),
    ("4  Unknown flash drive (default deny)", dict(vid="058f", pid="6387", serial="1A2B3C4D5E6F", name="Alcor Flash Drive", manufacturer="Alcor", classes=["mass_storage"])),
    ("5  Forged serial on other hardware", dict(vid="abcd", pid="9999", serial="4C530001230912105325", name="USB Flash", classes=["mass_storage"])),
    ("6  BadUSB: keyboard + storage", dict(vid="2e8a", pid="000a", serial="0000000000", name="Flash Drive", classes=["hid", "mass_storage"])),
    ("7  Approved VID:PID, wrong serial", dict(vid="0781", pid="5581", serial="A1B2C3D4E5F6A7B8C9D0", name="SanDisk Ultra USB 3.0", classes=["mass_storage"])),
    ("8  Plain USB keyboard (logged only)", dict(vid="046d", pid="c31c", serial="", name="USB Keyboard", classes=["hid"])),
]
SEV_COLORS = {"critical": ("#7f1d1d", "white"), "high": ("#dc2626", "white"), "medium": ("#fde68a", "black"),
              "low": ("#dbeafe", "black"), "info": ("white", "black")}


def is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin()) if os.name == "nt" else os.geteuid() == 0
    except Exception:
        return False


class App(_TkBase):
    def __init__(self):
        super().__init__()
        self.title("USB Guard - USB Device Control & Monitoring Framework")
        self.geometry("1280x880")
        self.minsize(1100, 760)
        self.q, self.lock = queue.Queue(), threading.Lock()
        self.running, self.thread, self.mon = False, None, None
        self.ctr = itertools.count(1)
        self.devs, self.cnt = {}, {}
        self.tmp = self.usb = self.src = self.log_path = self.report_dir = None
        self.load_cfg()
        self._style()
        self._build()
        self.pump()
        self.protocol("WM_DELETE_WINDOW", self.on_close)

    # ------------------------------------------------------------------ config
    def load_cfg(self):
        self.cfg = load_config()
        self.orig_sources = list(self.cfg.get("audit", {}).get("source_dirs", []))

    # ------------------------------------------------------------------ UI
    def _style(self):
        st = ttk.Style(self)
        st.theme_use("clam")
        st.configure("Treeview", rowheight=24, font=("Segoe UI", 10))
        st.configure("Treeview.Heading", font=("Segoe UI", 10, "bold"), background=NAVY, foreground="white")
        st.configure("TNotebook.Tab", font=("Segoe UI", 10, "bold"), padding=(14, 6))
        st.configure("Go.TButton", background=GRN, foreground="white", font=("Segoe UI", 10, "bold"))
        st.configure("Stop.TButton", background=RED, foreground="white", font=("Segoe UI", 10, "bold"))

    def _build(self):
        head = tk.Frame(self, bg=NAVY)
        head.pack(fill="x")
        tk.Label(head, text="USB GUARD", bg=NAVY, fg="white", font=("Segoe UI", 20, "bold")).pack(side="left", padx=16, pady=8)
        tk.Label(head, text="Detect · Block · Audit · Report", bg=NAVY, fg="#93c5fd", font=("Segoe UI", 11)).pack(side="left")
        self.status = tk.StringVar(value="Stopped")
        tk.Label(head, textvariable=self.status, bg=NAVY, fg="white", font=("Segoe UI", 11, "bold")).pack(side="right", padx=16)

        ctl = ttk.Frame(self, padding=8)
        ctl.pack(fill="x")
        self.mode = tk.StringVar(value="demo")
        ttk.Radiobutton(ctl, text="Demo mode (simulated devices)", variable=self.mode, value="demo", command=self.mode_changed).pack(side="left")
        ttk.Radiobutton(ctl, text="Live mode (real USB ports)", variable=self.mode, value="live", command=self.mode_changed).pack(side="left", padx=10)
        self.enforce = tk.BooleanVar(value=False)
        self.enf_chk = ttk.Checkbutton(ctl, text="Enforce (really block)", variable=self.enforce, command=self.enforce_toggled)
        self.enf_chk.pack(side="left", padx=10)
        ttk.Button(ctl, text="🎓 Guided simulation (explain it)", command=self.open_sim).pack(side="right", padx=10)
        self.btn = ttk.Button(ctl, text="▶ Start monitoring", style="Go.TButton", command=self.toggle)
        self.btn.pack(side="right")
        tk.Label(ctl, text=("Administrator: yes" if is_admin() else "Administrator: no"), fg=GRN if is_admin() else AMB).pack(side="right", padx=14)

        self.banner = tk.Label(self, text="No alerts", bg="#e5e7eb", fg="#374151", font=("Segoe UI", 12, "bold"), anchor="w", padx=12, pady=6)
        self.banner.pack(fill="x", padx=8)

        nb = ttk.Notebook(self)
        nb.pack(fill="both", expand=True, padx=8, pady=8)
        self.tab_dash, self.tab_ev, self.tab_pol, self.tab_rep = (ttk.Frame(nb, padding=8) for _ in range(4))
        for t, n in ((self.tab_dash, "Dashboard"), (self.tab_ev, "Event Log"), (self.tab_pol, "Policy"), (self.tab_rep, "Reports")):
            nb.add(t, text=n)
        self._dash()
        self._events()
        self._policy()
        self._reports()
        self.mode_changed()

    def _dash(self):
        cards = ttk.Frame(self.tab_dash)
        cards.pack(fill="x")
        self.stat = {}
        for k, label, col in (("events", "Events", NAVY), ("devices", "Devices seen", NAVY), ("allowed", "Allowed", GRN), ("blocked", "Blocked", RED),
                              ("alerts", "Alerts", AMB), ("files", "Files to USB", TEAL), ("mb", "MB copied", TEAL)):
            f = tk.Frame(cards, bg="white", highlightbackground="#e5e7eb", highlightthickness=1)
            f.pack(side="left", expand=True, fill="x", padx=4)
            v = tk.StringVar(value="0")
            self.stat[k] = v
            tk.Label(f, textvariable=v, bg="white", fg=col, font=("Segoe UI", 24, "bold")).pack(pady=(6, 0))
            tk.Label(f, text=label, bg="white", fg="#6b7280").pack(pady=(0, 6))

        self.last_files = ttk.LabelFrame(self.tab_dash, text=" Latest file activity on USB drives ", padding=6)
        self.last_files.pack(fill="x", side="bottom")
        self.ftree = ttk.Treeview(self.last_files, columns=("t", "ev", "file", "size", "sha", "from"), show="headings", height=5)
        for c, t, w in (("t", "Time", 140), ("ev", "Event", 110), ("file", "File", 220), ("size", "Bytes", 80), ("sha", "SHA-256", 190), ("from", "Copied from (system)", 360)):
            self.ftree.heading(c, text=t)
            self.ftree.column(c, width=w)
        self.ftree.pack(fill="x")

        mid = ttk.Frame(self.tab_dash)
        mid.pack(fill="both", expand=True, pady=8)
        left = ttk.LabelFrame(mid, text=" Connected / seen USB devices (double-click for details) ", padding=6)
        left.pack(side="left", fill="both", expand=True)
        cols = ("port", "fp", "name", "decision", "flags", "status")
        self.dtree = ttk.Treeview(left, columns=cols, show="headings", height=8)
        for c, t, w in (("port", "Port", 70), ("fp", "Fingerprint (VID:PID:Serial)", 270), ("name", "Name", 150), ("decision", "Decision", 80), ("flags", "Flags", 220), ("status", "Status", 80)):
            self.dtree.heading(c, text=t)
            self.dtree.column(c, width=w)
        self.dtree.tag_configure("allow", background="#dcfce7")
        self.dtree.tag_configure("block", background="#fecaca")
        self.dtree.tag_configure("gone", foreground="#9ca3af")
        self.dtree.pack(fill="both", expand=True)
        self.dtree.bind("<Double-1>", self.device_details)

        self.demo_box = ttk.LabelFrame(mid, text=" Demo controls: plug in a device ", padding=8)
        self.demo_box.pack(side="right", fill="y", padx=(8, 0))
        ttk.Label(self.demo_box, text="PLUG IN A DEVICE:", font=("Segoe UI", 9, "bold")).pack(anchor="w")
        for i, (label, _) in enumerate(PRESETS):
            ttk.Button(self.demo_box, text=label, width=40, command=lambda i=i: self.plug(i)).pack(fill="x", pady=0)
        self.demo_btns = [w for w in self.demo_box.winfo_children() if isinstance(w, ttk.Button)]
        acts = ttk.Frame(left)
        acts.pack(side="bottom", fill="x", pady=(6, 0), before=self.dtree)
        for text, cmd in (("Unplug selected device", self.unplug), ("Copy a confidential file to USB", self.copy_one),
                          ("Bulk copy 40 files to USB", self.copy_bulk), ("Delete a file on USB", self.delete_one)):
            b = ttk.Button(acts, text=text, command=cmd)
            b.pack(side="left", expand=True, fill="x", padx=2)
            self.demo_btns.append(b)


    def _events(self):
        bar = ttk.Frame(self.tab_ev)
        bar.pack(fill="x", pady=(0, 6))
        self.only_alerts = tk.BooleanVar(value=False)
        ttk.Checkbutton(bar, text="Show alerts only (medium and above)", variable=self.only_alerts, command=self.refilter).pack(side="left")
        self.etree = ttk.Treeview(self.tab_ev, columns=("n", "t", "sev", "type", "msg"), show="headings")
        for c, t, w in (("n", "#", 50), ("t", "Timestamp", 160), ("sev", "Severity", 80), ("type", "Event", 160), ("msg", "Details", 700)):
            self.etree.heading(c, text=t)
            self.etree.column(c, width=w)
        for s, (bg, fg) in SEV_COLORS.items():
            self.etree.tag_configure(s, background=bg, foreground=fg)
        sb = ttk.Scrollbar(self.tab_ev, command=self.etree.yview)
        self.etree.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        self.etree.pack(fill="both", expand=True)
        self.all_events = []

    def _policy(self):
        ttk.Label(self.tab_pol, text="Policy drives every decision: blocklist > spoof flags > allowlist > default action. Changes apply to the next device that connects.",
                  wraplength=1000).pack(anchor="w", pady=(0, 8))
        row = ttk.Frame(self.tab_pol)
        row.pack(fill="both", expand=True)
        self.alist = self._plist(row, "Allowlist (approved devices)", ("vid", "pid", "serial", "owner"))
        self.blist = self._plist(row, "Blocklist (forbidden devices)", ("vid", "pid", "serial", "reason"))
        bar = ttk.Frame(self.tab_pol)
        bar.pack(fill="x", pady=8)
        ttk.Button(bar, text="Allowlist the device selected on Dashboard", command=lambda: self.enrol("allowlist")).pack(side="left", padx=3)
        ttk.Button(bar, text="Blocklist the device selected on Dashboard", command=lambda: self.enrol("blocklist")).pack(side="left", padx=3)
        ttk.Button(bar, text="Remove selected entry", command=self.remove_entry).pack(side="left", padx=3)
        ttk.Button(bar, text="Save policy.json", command=self.save_cfg).pack(side="right", padx=3)
        ttk.Label(bar, text="Default action for unknown storage:").pack(side="right", padx=(12, 3))
        self.defact = tk.StringVar(value=self.cfg.get("default_action", "block"))
        cb = ttk.Combobox(bar, textvariable=self.defact, values=("block", "monitor"), width=9, state="readonly")
        cb.pack(side="right")
        cb.bind("<<ComboboxSelected>>", lambda e: self.cfg.__setitem__("default_action", self.defact.get()))
        self.refresh_policy()

    def _plist(self, parent, title, cols):
        f = ttk.LabelFrame(parent, text=" " + title + " ", padding=6)
        f.pack(side="left", fill="both", expand=True, padx=4)
        t = ttk.Treeview(f, columns=cols, show="headings", height=12)
        for c in cols:
            t.heading(c, text=c.upper())
            t.column(c, width=120 if c != cols[-1] else 220)
        t.pack(fill="both", expand=True)
        return t

    def _reports(self):
        bar = ttk.Frame(self.tab_rep)
        bar.pack(fill="x")
        for text, cmd in (("Generate audit report", self.make_report), ("Open HTML report in browser", self.open_report),
                          ("Verify log integrity", self.verify_log), ("Open logs folder", self.open_logs)):
            ttk.Button(bar, text=text, command=cmd).pack(side="left", padx=3, pady=3)
        self.rep_text = tk.Text(self.tab_rep, font=("Consolas", 10), wrap="word", bg="#0b1220", fg="#e5e7eb", insertbackground="white")
        self.rep_text.pack(fill="both", expand=True, pady=6)
        self.rep_text.insert("end", "Start monitoring, generate some activity, then press 'Generate audit report'.\n")

    # ------------------------------------------------------------------ mode / start / stop
    def mode_changed(self):
        demo = self.mode.get() == "demo"
        for w in self.demo_btns:
            w.state(["!disabled"] if demo else ["disabled"])
        self.enf_chk.state(["disabled"] if demo or self.running else ["!disabled"])
        if demo:
            self.enforce.set(False)

    def enforce_toggled(self):
        if self.enforce.get() and not messagebox.askyesno("Enforce mode", "Unauthorized USB storage devices will be DISABLED on this computer.\n"
                                                          "Only use this on a test machine, from an Administrator / root session.\n\nContinue?"):
            self.enforce.set(False)

    def open_sim(self):
        GuidedSim(self, self.cfg)

    def toggle(self):
        self.stop() if self.running else self.start()

    def start(self):
        demo = self.mode.get() == "demo"
        os.makedirs(LOGDIR, exist_ok=True)
        self.load_cfg()
        self.defact.set(self.cfg.get("default_action", "block"))
        self.refresh_policy()
        tag = "demo" if demo else "live"
        self.log_path = os.path.join(LOGDIR, f"{tag}_events.jsonl")
        self.report_dir = os.path.join(LOGDIR, f"reports_{tag}")
        state = os.path.join(LOGDIR, f"{tag}_state.json")
        if demo:                                   # fresh evidence every demo run
            for f in (self.log_path, state):
                if os.path.exists(f):
                    os.remove(f)
            self.tmp = tempfile.mkdtemp(prefix="usbguard_demo_")
            self.src, self.usb = os.path.join(self.tmp, "Documents"), os.path.join(self.tmp, "USB_DRIVE_E")
            os.makedirs(self.src)
            os.makedirs(self.usb)
            for n in ("Salary_Q3.xlsx", "Customer_DB.csv", "Roadmap.pptx", "vpn_private.key", "Contracts.pdf"):
                with open(os.path.join(self.src, n), "wb") as fh:
                    fh.write(random.randbytes(40 * 1024))
            self.cfg.setdefault("audit", {})["source_dirs"] = [self.src]
            self.backend, dry = SimBackend(), True
        else:
            self.backend, dry = get_backend(), not self.enforce.get()
            if not dry and not is_admin():
                messagebox.showwarning("Not administrator", "Enforce needs Administrator / root; blocking will fail. Run the app as admin.")
        self.devs.clear(); self.cnt.clear(); self.all_events.clear()
        for tr in (self.dtree, self.etree, self.ftree):
            tr.delete(*tr.get_children())
        self.log = EventLog(self.log_path, echo=False, callback=self.q.put)
        self.mon = Monitor(self.cfg, self.backend, self.log, PolicyEngine(self.cfg, state), Enforcer(dry_run=dry))
        self.mon._emit("MONITOR_STARTED", message=f"mode={tag}, backend={type(self.backend).__name__}, dry_run={dry}")
        self.running = True
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()
        self.btn.configure(text="■ Stop monitoring", style="Stop.TButton")
        self.status.set(f"Monitoring ({tag}{'' if dry else ', ENFORCING'})")
        self.mode_changed()

    def _loop(self):
        while self.running:
            with self.lock:
                try:
                    self.mon.step()
                except Exception as exc:          # never let the monitor thread die silently
                    self.q.put(("err", f"Monitor error: {exc}"))
            time.sleep(1.0)

    def stop(self):
        self.running = False
        if self.thread:
            self.thread.join(timeout=3)
        if self.mon:
            self.mon._emit("MONITOR_STOPPED", message="Stopped by operator")
        self.btn.configure(text="▶ Start monitoring", style="Go.TButton")
        self.status.set("Stopped")
        self.mode_changed()

    def on_close(self):
        if self.running:
            self.stop()
        if self.tmp:
            shutil.rmtree(self.tmp, ignore_errors=True)
        self.destroy()

    # ------------------------------------------------------------------ events from the monitor thread
    def pump(self):
        try:
            while True:
                item = self.q.get_nowait()
                if isinstance(item, tuple):
                    self.status.set(item[1])
                else:
                    self.on_event(item)
        except queue.Empty:
            pass
        self.after(150, self.pump)

    def on_event(self, r):
        d, t, sev = r["data"], r["type"], r["severity"]
        msg = d.get("message") or d.get("file") or d.get("reason") or ""
        self.all_events.append(r)
        self.cnt[t] = self.cnt.get(t, 0) + 1
        if not self.only_alerts.get() or SEVERITY[sev] >= 2:
            self.etree.insert("", 0, values=(r["seq"], r["ts"].replace("T", " "), sev.upper(), t, msg), tags=(sev,))
        if t == "DEVICE_CONNECTED":
            self.devs[d["instance_id"]] = dict(fp=d["fingerprint"], name=d.get("name", ""), decision="checking…", flags="", status="connected")
            self.dtree.insert("", "end", iid=d["instance_id"], values=self._drow(d["instance_id"]))
        elif t == "DECISION" and d["instance_id"] in self.devs:
            self.devs[d["instance_id"]].update(decision=d["action"].upper(), flags=", ".join(d.get("flags", [])), reason=d["reason"])
            self.dtree.item(d["instance_id"], values=self._drow(d["instance_id"]), tags=("block" if d["action"] == "block" else "allow",))
        elif t == "DEVICE_REMOVED" and d.get("instance_id") in self.devs:
            self.devs[d["instance_id"]]["status"] = "removed"
            self.dtree.item(d["instance_id"], values=self._drow(d["instance_id"]), tags=(self.dtree.item(d["instance_id"], "tags")[0] if self.dtree.item(d["instance_id"], "tags") else "", "gone"))
        elif t in ("FILE_CREATED", "FILE_MODIFIED", "FILE_DELETED"):
            self.ftree.insert("", 0, values=(r["ts"].replace("T", " "), t.replace("FILE_", ""), d.get("file"), d.get("size", ""),
                                             (d.get("sha256") or "")[:24], d.get("copied_from") or ""))
        if SEVERITY[sev] >= 3 and t in ("DECISION", "BULK_TRANSFER"):      # visual + audible alert
            self.banner.configure(text=f"⚠ {sev.upper()}  {msg}", bg=SEV_COLORS[sev][0], fg="white")
            self.bell()
        self.update_stats()

    def _drow(self, iid):
        v = self.devs[iid]
        return (iid, v["fp"], v["name"], v["decision"], v["flags"], v["status"])

    def update_stats(self):
        dec = [v["decision"] for v in self.devs.values()]
        files = self.cnt.get("FILE_CREATED", 0)
        mb = sum(e["data"].get("size", 0) for e in self.all_events if e["type"] == "FILE_CREATED") / 1048576
        alerts = sum(1 for e in self.all_events if SEVERITY[e["severity"]] >= 2)
        for k, v in (("events", len(self.all_events)), ("devices", len(self.devs)), ("allowed", sum(x in ("ALLOW", "MONITOR") for x in dec)),
                     ("blocked", dec.count("BLOCK")), ("alerts", alerts), ("files", files), ("mb", round(mb, 2))):
            self.stat[k].set(str(v))

    def refilter(self):
        self.etree.delete(*self.etree.get_children())
        for r in self.all_events:
            if not self.only_alerts.get() or SEVERITY[r["severity"]] >= 2:
                d = r["data"]
                self.etree.insert("", 0, values=(r["seq"], r["ts"].replace("T", " "), r["severity"].upper(), r["type"],
                                                 d.get("message") or d.get("file") or ""), tags=(r["severity"],))

    def device_details(self, _):
        sel = self.dtree.selection()
        if sel:
            v = self.devs[sel[0]]
            messagebox.showinfo("Device details", f"Port: {sel[0]}\nFingerprint: {v['fp']}\nName: {v['name']}\n"
                                                  f"Decision: {v['decision']}\nFlags: {v['flags'] or '-'}\nReason: {v.get('reason', '')}")

    # ------------------------------------------------------------------ demo controls
    def _need_demo(self):
        if not (self.running and self.mode.get() == "demo"):
            messagebox.showinfo("Demo mode", "Select Demo mode and press Start monitoring first.")
            return False
        return True

    def plug(self, i):
        if not self._need_demo():
            return
        kw = dict(PRESETS[i][1])
        mount = kw.pop("mount", False)
        with self.lock:
            used = any(d.mount == self.usb for d in self.backend.present)
            self.backend.present.append(USBDevice(instance_id=f"usb-1-{next(self.ctr)}", mount=self.usb if mount and not used else None, **kw))

    def unplug(self):
        if not self._need_demo():
            return
        sel = self.dtree.selection()
        if not sel:
            messagebox.showinfo("Unplug", "Select a device in the table first.")
            return
        with self.lock:
            self.backend.present = [d for d in self.backend.present if d.instance_id != sel[0]]

    def copy_one(self):
        if self._need_demo():
            f = random.choice(os.listdir(self.src))
            shutil.copy(os.path.join(self.src, f), os.path.join(self.usb, f"{random.randint(10, 99)}_{f}"))

    def copy_bulk(self):
        if self._need_demo():
            for n in range(40):
                with open(os.path.join(self.usb, f"export_{int(time.time()) % 1000}_{n:02d}.dat"), "wb") as fh:
                    fh.write(random.randbytes(150 * 1024))

    def delete_one(self):
        if self._need_demo():
            files = os.listdir(self.usb)
            if files:
                os.remove(os.path.join(self.usb, random.choice(files)))

    # ------------------------------------------------------------------ policy editing
    def refresh_policy(self):
        for tree, key, last in ((self.alist, "allowlist", "owner"), (self.blist, "blocklist", "reason")):
            tree.delete(*tree.get_children())
            for e in self.cfg.get(key, []):
                tree.insert("", "end", values=(e.get("vid"), e.get("pid"), e.get("serial", "*"), e.get(last, "")))

    def enrol(self, key):
        sel = self.dtree.selection()
        if not sel:
            messagebox.showinfo("Policy", "Select a device on the Dashboard first.")
            return
        vid, pid, serial = self.devs[sel[0]]["fp"].split(":", 2)
        entry = {"vid": vid, "pid": pid, "serial": "*" if serial == "NOSERIAL" else serial}
        entry["owner" if key == "allowlist" else "reason"] = "Added from USB Guard app"
        self.cfg.setdefault(key, []).append(entry)
        self.refresh_policy()
        messagebox.showinfo("Policy updated", f"Added to {key}. Unplug and re-plug the device to re-evaluate it.\n(Spoof flags still override the allowlist.)")

    def remove_entry(self):
        for tree, key in ((self.alist, "allowlist"), (self.blist, "blocklist")):
            for iid in tree.selection():
                del self.cfg[key][tree.index(iid)]
        self.refresh_policy()

    def save_cfg(self):
        out = copy.deepcopy(self.cfg)
        out.setdefault("audit", {})["source_dirs"] = self.orig_sources     # never persist the temporary demo folder
        with open(CFG_PATH, "w") as fh:
            json.dump(out, fh, indent=2)
        messagebox.showinfo("Saved", f"Policy saved to {CFG_PATH}")

    # ------------------------------------------------------------------ reports
    def make_report(self):
        if not self.log_path or not os.path.exists(self.log_path):
            messagebox.showinfo("Report", "No log yet - start monitoring first.")
            return
        s = generate(self.log_path, self.report_dir)
        ok, bad = verify(self.log_path)
        self.rep_text.delete("1.0", "end")
        lines = [f"USB SECURITY AUDIT SUMMARY   (log integrity: {'VERIFIED' if ok else f'TAMPERED at #{bad}'})", "=" * 78,
                 f"Events: {s['total']}   Devices: {len(s['devices'])}   Alerts: {len(s['alerts'])}   Files to USB: {s['types'].get('FILE_CREATED', 0)} ({s['megabytes']} MB)", "",
                 "DEVICE INVENTORY"]
        lines += [f"  {d['decision']:6} {d['fingerprint']:42} {', '.join(d['flags']) or '-'}" for d in s["devices"]]
        lines += ["", "ALERTS"] + [f"  {e['ts']}  {e['severity'].upper():8} {e['type']:16} {(e['data'].get('message') or '')[:90]}" for e in s["alerts"]]
        lines += ["", f"Report files written to: {self.report_dir}"]
        self.rep_text.insert("end", "\n".join(lines))

    def open_report(self):
        p = os.path.join(self.report_dir or "", "usb_audit_report.html")
        if not os.path.exists(p):
            self.make_report()
        if os.path.exists(p):
            webbrowser.open("file://" + os.path.abspath(p))

    def verify_log(self):
        if not self.log_path or not os.path.exists(self.log_path):
            return messagebox.showinfo("Verify", "No log yet.")
        ok, bad = verify(self.log_path)
        (messagebox.showinfo if ok else messagebox.showerror)("Log integrity", "Hash chain intact - no tampering detected." if ok else f"TAMPERING DETECTED at record #{bad}")

    def open_logs(self):
        os.makedirs(LOGDIR, exist_ok=True)
        try:
            os.startfile(LOGDIR) if os.name == "nt" else webbrowser.open("file://" + LOGDIR)
        except Exception:
            pass

# ======================================================================================
# HEADLESS DEMO - the report scenarios without a GUI or hardware
# ======================================================================================
def run_headless_demo(echo=True, show_report=True):
    import random
    outdir = os.path.join(LOGDIR, "headless_demo")
    shutil.rmtree(outdir, ignore_errors=True)
    os.makedirs(outdir)
    tmp = tempfile.mkdtemp(prefix="usbguard_demo_")
    src, usb = os.path.join(tmp, "C_Documents"), os.path.join(tmp, "E_USB")
    os.makedirs(src); os.makedirs(usb)
    rnd = random.Random(7)

    def make(path, kb):
        with open(path, "wb") as fh:
            fh.write(bytes(rnd.getrandbits(8) for _ in range(kb * 1024)))

    for n in ("Salary_Q3.xlsx", "Customer_DB.csv", "Roadmap.pptx", "vpn_private.key"):
        make(os.path.join(src, n), 40)
    cfg = load_config()
    cfg["audit"]["source_dirs"] = [src]
    cfg["audit"]["bulk_files"] = 30
    clock_t = [datetime(2026, 12, 10, 9, 0, 0)]
    backend = SimBackend()
    logp = os.path.join(outdir, "usb_events.jsonl")
    mon = Monitor(cfg, backend, EventLog(logp, echo=echo), PolicyEngine(cfg, os.path.join(outdir, "state.json")),
                  Enforcer(dry_run=True), clock=lambda: clock_t[0])

    def tick(sec=5):
        clock_t[0] += timedelta(seconds=sec)
        mon.step()

    def dev(vid, pid, serial, name, classes, iid, mount=None):
        return USBDevice(vid, pid, serial, name, "", classes, iid, mount)

    SAN = dev("0781", "5581", "4C530001230912105325", "SanDisk Ultra USB 3.0", ["mass_storage"], "usb-1-1", usb)
    mon._emit("MONITOR_STARTED", message="backend=SimBackend, dry_run=True"); tick()
    backend.present.append(SAN); tick(); tick()                                   # 1 approved device
    shutil.copy(os.path.join(src, "Roadmap.pptx"), os.path.join(usb, "Roadmap.pptx")); make(os.path.join(usb, "notes.txt"), 2); tick(10)
    shutil.copy(os.path.join(src, "Salary_Q3.xlsx"), os.path.join(usb, "Salary_Q3.xlsx"))
    shutil.copy(os.path.join(src, "vpn_private.key"), os.path.join(usb, "backup.key")); tick(10)
    os.remove(os.path.join(usb, "notes.txt")); tick(10)
    backend.present.append(dev("0781", "5581", "4C530001230912105325", "SanDisk Ultra USB 3.0", ["mass_storage"], "usb-1-2")); tick(20)   # clone
    backend.present.append(dev("1234", "abcd", "9F8E7D6C", "Generic Mass Storage", ["mass_storage"], "usb-1-3")); tick(20)               # blocklist
    backend.present.append(dev("058f", "6387", "1A2B3C4D5E6F", "Alcor Flash Drive", ["mass_storage"], "usb-1-4")); tick(20)             # unknown
    backend.present.append(dev("abcd", "9999", "4C530001230912105325", "USB Flash", ["mass_storage"], "usb-1-5")); tick(20)             # forged serial
    backend.present.append(dev("2e8a", "000a", "0000000000", "Flash Drive", ["hid", "mass_storage"], "usb-1-6")); tick(20)             # BadUSB
    for i in range(40):
        make(os.path.join(usb, f"export_{i:02d}.dat"), 150)                                                                            # bulk copy
    tick(15)
    backend.present = [d for d in backend.present if d.instance_id == "usb-1-1"]; tick(20)
    backend.present = []; tick(20)
    mon._emit("MONITOR_STOPPED", message="Demo finished")
    ok, _ = verify(logp)
    s = generate(logp, os.path.join(outdir, "reports"))
    page = os.path.join(outdir, "reports", "usb_audit_report.html")
    print(f"\nLog integrity verified: {ok} | events: {s['total']} | alerts: {len(s['alerts'])}")
    print(f"Reports written to: {os.path.join(outdir, 'reports')}")
    shutil.rmtree(tmp, ignore_errors=True)
    if show_report and IN_NOTEBOOK:
        try:
            from IPython.display import HTML, display
            display(HTML(open(page).read()))
        except Exception:
            pass
    return s


# ======================================================================================
# COMMAND LINE
# ======================================================================================
def latest_log():
    """Newest event log we know about (monitor / app / demo), or None."""
    import glob
    cands = glob.glob(os.path.join(LOGDIR, "*.jsonl")) + glob.glob(os.path.join(LOGDIR, "*", "*.jsonl"))
    return max(cands, key=os.path.getmtime) if cands else None


def launch_sim():
    if not HAVE_TK:
        print("tkinter not available - showing the narrated text walk-through instead.\n")
        return run_console(load_config())
    try:
        root = tk.Tk()
    except Exception:
        print("No graphical display - showing the narrated text walk-through instead.\n")
        return run_console(load_config())
    root.withdraw()
    GuidedSim(root, load_config(), standalone=True)
    root.mainloop()


def launch_gui():
    if not HAVE_TK:
        print("tkinter is not installed here - running the text demo instead.\n(Linux: sudo apt install python3-tk)\n")
        return run_headless_demo()
    try:
        app = App()
    except Exception as exc:           # no display (cloud notebook / SSH session)
        print(f"No graphical display available ({exc.__class__.__name__}) - running the text demo instead.\n")
        return run_headless_demo()
    app.mainloop()


def main(argv=None):
    if argv is None:
        argv = [] if IN_NOTEBOOK else sys.argv[1:]
    ap = argparse.ArgumentParser(prog="usb_guard.py", description="USB Device Control & Monitoring Framework")
    sub = ap.add_subparsers(dest="cmd")
    for n, h in (("gui", "desktop app (default)"), ("simulate", "animated guided simulation"), ("demo", "text demo + report"), ("list", "list connected USB devices"),
                 ("enroll", "allowlist entries for connected devices"), ("report", "build report from latest log"),
                 ("verify-log", "check log integrity")):
        sub.add_parser(n, help=h)
    ex = sub.add_parser("explain", help="narrated text walk-through of the scenarios")
    ex.add_argument("which", nargs="*", type=int, help="scenario numbers 1-8 (default: all)")
    ex.add_argument("--step", action="store_true", help="wait for Enter between steps")
    ex.add_argument("--delay", type=float, default=1.2)
    m = sub.add_parser("monitor", help="real-time monitoring")
    m.add_argument("--enforce", action="store_true", help="really block devices (Administrator/root, test machines only)")
    m.add_argument("--interval", type=float, default=1.0)
    a, _ = ap.parse_known_args(argv)
    os.makedirs(LOGDIR, exist_ok=True)
    logp = os.path.join(LOGDIR, "usb_events.jsonl")
    if a.cmd in (None, "gui"):
        launch_gui()
    elif a.cmd == "simulate":
        launch_sim()
    elif a.cmd == "explain":
        run_console(load_config(), a.which or None, delay=a.delay, step=a.step)
    elif a.cmd == "demo":
        run_headless_demo()
    elif a.cmd in ("list", "enroll"):
        devs = get_backend().list_devices()
        if not devs:
            print("No USB devices found (or the OS did not expose them).")
        for d in devs:
            print(f"{d.fingerprint:42} {','.join(d.classes):22} {d.name}  {d.mount or ''}" if a.cmd == "list"
                  else json.dumps({"vid": d.vid, "pid": d.pid, "serial": d.serial, "owner": "CHANGE_ME"}))
    elif a.cmd == "monitor":
        cfg = load_config()
        enf = Enforcer(dry_run=not a.enforce and cfg.get("enforcement", {}).get("dry_run", True))
        Monitor(cfg, get_backend(), EventLog(logp), PolicyEngine(cfg, os.path.join(LOGDIR, "state.json")), enf).run(a.interval)
    elif a.cmd in ("report", "verify-log"):
        lp = latest_log()
        if not lp:
            print("No event log found yet. Run  python usb_guard.py demo  (or monitor) first.")
            return
        print("Using log:", lp)
        if a.cmd == "report":
            out = os.path.join(os.path.dirname(lp), "reports")
            s = generate(lp, out)
            print(f"Report written to {out} ({s['total']} events)")
        else:
            ok, bad = verify(lp)
            print("LOG INTEGRITY OK" if ok else f"TAMPERING DETECTED at record #{bad}")


if __name__ == "__main__":
    main()
