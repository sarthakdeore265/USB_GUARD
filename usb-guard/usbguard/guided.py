"""Guided simulation - explains USB Guard step by step using the REAL engine.

  * GuidedSim   : animated window (Tkinter) - a device travels through the six workflow stages
  * ConsoleUI   : the same story printed as narrated text (terminals, notebooks, no screen needed)
Both are driven by SimEngine, which calls the real PolicyEngine, Enforcer, FileAuditor and EventLog.
"""
import copy
import os
import random
import shutil
import sys
import tempfile
import time

from .auditor import FileAuditor
from .enforcer import Enforcer
from .models import USBDevice
from .policy import PolicyEngine
from .reporter import EventLog, verify
# <<TKIMPORT
try:
    import tkinter as tk
    from tkinter import ttk
    HAVE_TK = True
except Exception:
    tk = ttk = None
    HAVE_TK = False
_TopBase = tk.Toplevel if HAVE_TK else object
# TKIMPORT>>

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
