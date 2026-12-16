#!/usr/bin/env python3
"""
USB Guard - Desktop Application (Tkinter GUI)
=============================================
A real-time USB Device Control & Monitoring console built on the `usbguard` package.

  python usbguard_app.py

Two modes
  * Demo mode  - simulated USB devices + a fake USB drive folder. Works on any computer, no admin rights.
                 Ideal for presentations: click a scenario and watch detection, blocking, auditing, alerts.
  * Live mode  - watches the REAL USB ports of this computer (Windows: PowerShell/WMI, Linux: sysfs).
                 Blocking is dry-run unless 'Enforce' is ticked AND the app runs as Administrator / root.
"""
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
import tkinter as tk
import webbrowser
from tkinter import filedialog, messagebox, ttk

from usbguard.backends import SimBackend, get_backend
from usbguard.enforcer import Enforcer
from usbguard.guided import GuidedSim
from usbguard.models import SEVERITY, USBDevice
from usbguard.monitor import Monitor
from usbguard.policy import PolicyEngine
from usbguard.reporter import EventLog, build_summary, generate, load, verify

BASE = os.path.dirname(os.path.abspath(__file__))
CFG_PATH = os.path.join(BASE, "config", "policy.json")
LOGDIR = os.path.join(BASE, "logs")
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


class App(tk.Tk):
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
        with open(CFG_PATH) as fh:
            self.cfg = json.load(fh)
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


if __name__ == "__main__":
    App().mainloop()
