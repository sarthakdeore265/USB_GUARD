"""Regenerates usb_guard.py (single-file edition) from the usbguard/ package.

    python tools/build_single_file.py
"""
import re, json, os
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
T = ROOT + '/'
def mod(name):
    s=open(T+'usbguard/'+name).read()
    s=re.sub(r'^\s*(#[^\n]*\n)*\s*("""[\s\S]*?"""|\'\'\'[\s\S]*?\'\'\')\n','',s,count=1)   # drop module docstring
    s=re.sub(r'# <<TKIMPORT[\s\S]*?# TKIMPORT>>\n','',s)
    s='\n'.join(l for l in s.split('\n') if not l.startswith('from .'))
    return s.strip('\n')
parts=[]
for n,title in [('models.py','DATA MODELS'),('backends.py','OS BACKENDS - discover connected USB devices (Windows / Linux / simulated)'),
 ('policy.py','POLICY ENGINE - allowlist / blocklist / spoof detection'),('enforcer.py','ENFORCER - disable devices (dry-run by default)'),
 ('auditor.py','FILE AUDITOR - SHA-256 hashing, origin tracing, bulk-transfer detection'),
 ('reporter.py','TAMPER-EVIDENT LOG + REPORTS'),('monitor.py','MONITOR - the six-step workflow'),('guided.py','GUIDED SIMULATION - step-by-step explanation driven by the real engine')]:
    parts.append(f"\n# {'='*76}\n# {title}\n# {'='*76}\n"+mod(n)+"\n")
app=open(T+'usbguard_app.py').read()
a=app.index('import copy'); app=app[a:]
app=re.sub(r'^from usbguard[^\n]*\n','',app,flags=re.M)
app=re.sub(r'^(BASE|CFG_PATH|LOGDIR) = [^\n]*\n','',app,flags=re.M)
app=app.replace('''        with open(CFG_PATH) as fh:
            self.cfg = json.load(fh)
''','''        self.cfg = load_config()
''')
app=re.sub(r'import tkinter as tk\nimport webbrowser\nfrom tkinter import filedialog, messagebox, ttk\n','import webbrowser\n',app)
app=app.replace('class App(tk.Tk):','class App(_TkBase):')
app=app.replace('if __name__ == "__main__":\n    App().mainloop()\n','')
cfg=json.load(open(T+'config/policy.json')); cfg['audit'].pop('_note',None)
head='''#!/usr/bin/env python3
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

DEFAULT_CFG = json.loads(r\'\'\'@@CFG@@\'\'\')


def load_config() -> dict:
    """Load config/policy.json; create it with sane defaults on first run."""
    if not os.path.exists(CFG_PATH):
        os.makedirs(os.path.dirname(CFG_PATH), exist_ok=True)
        with open(CFG_PATH, "w") as fh:
            json.dump(DEFAULT_CFG, fh, indent=2)
    with open(CFG_PATH) as fh:
        return json.load(fh)
'''.replace('@@CFG@@', json.dumps(cfg,indent=2))
tail='''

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
    print(f"\\nLog integrity verified: {ok} | events: {s['total']} | alerts: {len(s['alerts'])}")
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
        print("tkinter not available - showing the narrated text walk-through instead.\\n")
        return run_console(load_config())
    try:
        root = tk.Tk()
    except Exception:
        print("No graphical display - showing the narrated text walk-through instead.\\n")
        return run_console(load_config())
    root.withdraw()
    GuidedSim(root, load_config(), standalone=True)
    root.mainloop()


def launch_gui():
    if not HAVE_TK:
        print("tkinter is not installed here - running the text demo instead.\\n(Linux: sudo apt install python3-tk)\\n")
        return run_headless_demo()
    try:
        app = App()
    except Exception as exc:           # no display (cloud notebook / SSH session)
        print(f"No graphical display available ({exc.__class__.__name__}) - running the text demo instead.\\n")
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
'''
out=head+''.join(parts)+"\n\n# "+"="*86+"\n# DESKTOP APPLICATION (Tkinter)\n# "+"="*86+"\n"+app.strip('\n')+tail
open(ROOT + '/usb_guard.py', 'w').write(out)
print('usb_guard.py rebuilt from the package:', len(out.split(chr(10))), 'lines')
