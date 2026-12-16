"""Self-contained demo: simulates a realistic day of USB activity (no hardware or admin rights needed).
Produces logs/usb_events.jsonl and logs/reports/*  - use it to generate evidence for your documentation."""
import json, os, random, shutil, tempfile
from datetime import datetime, timedelta

from usbguard.backends import SimBackend
from usbguard.enforcer import Enforcer
from usbguard.models import USBDevice
from usbguard.monitor import Monitor
from usbguard.policy import PolicyEngine
from usbguard.reporter import EventLog, generate, verify

BASE = os.path.dirname(os.path.abspath(__file__))
LOGDIR = os.path.join(BASE, "logs")
shutil.rmtree(LOGDIR, ignore_errors=True); os.makedirs(LOGDIR)
tmp = tempfile.mkdtemp(prefix="usbguard_demo_")
src, usb = os.path.join(tmp, "C_Documents"), os.path.join(tmp, "E_USB")
os.makedirs(src); os.makedirs(usb)
random.seed(7)

def make(path, kb):
    with open(path, "wb") as fh: fh.write(random.randbytes(kb * 1024))

for n in ("Salary_Q3.xlsx", "Customer_DB.csv", "Roadmap.pptx", "vpn_private.key"):
    make(os.path.join(src, n), 40)

cfg = json.load(open(os.path.join(BASE, "config", "policy.json")))
cfg["audit"]["source_dirs"] = [src]
cfg["audit"]["bulk_files"] = 30

clock_t = [datetime(2026, 12, 10, 9, 0, 0)]
clock = lambda: clock_t[0]
backend = SimBackend()
mon = Monitor(cfg, backend, EventLog(os.path.join(LOGDIR, "usb_events.jsonl")),
              PolicyEngine(cfg, os.path.join(LOGDIR, "state.json")), Enforcer(dry_run=True), clock=clock)

def tick(sec=5):
    clock_t[0] += timedelta(seconds=sec); mon.step()

SAN = USBDevice("0781", "5581", "4C530001230912105325", "SanDisk Ultra USB 3.0", "SanDisk", ["mass_storage"], "usb-1-1", usb)
mon._emit("MONITOR_STARTED", message="backend=SimBackend, dry_run=True"); tick()

# 1. Approved device + normal file activity
backend.present.append(SAN); tick(); tick()
shutil.copy(os.path.join(src, "Roadmap.pptx"), os.path.join(usb, "Roadmap.pptx"))
make(os.path.join(usb, "notes.txt"), 2); tick(10)
shutil.copy(os.path.join(src, "Salary_Q3.xlsx"), os.path.join(usb, "Salary_Q3.xlsx"))
shutil.copy(os.path.join(src, "vpn_private.key"), os.path.join(usb, "backup.key")); tick(10)
os.remove(os.path.join(usb, "notes.txt")); tick(10)

# 2. Cloned approved device plugged in while original is still connected
backend.present.append(USBDevice("0781", "5581", "4C530001230912105325", "SanDisk Ultra USB 3.0", "SanDisk", ["mass_storage"], "usb-1-2")); tick(20)
# 3. Blocklisted vendor
backend.present.append(USBDevice("1234", "abcd", "9F8E7D6C", "Generic Mass Storage", "", ["mass_storage"], "usb-1-3")); tick(20)
# 4. Unknown consumer flash drive (default deny)
backend.present.append(USBDevice("058f", "6387", "1A2B3C4D5E6F", "Alcor Flash Drive", "Alcor", ["mass_storage"], "usb-1-4")); tick(20)
# 5. Forged serial: copies the approved SanDisk serial onto different hardware
backend.present.append(USBDevice("abcd", "9999", "4C530001230912105325", "USB Flash", "", ["mass_storage"], "usb-1-5")); tick(20)
# 6. BadUSB: claims to be a flash drive, also enumerates as keyboard
backend.present.append(USBDevice("2e8a", "000a", "0000000000", "Flash Drive", "", ["hid", "mass_storage"], "usb-1-6")); tick(20)
# 7. Allowed device performs bulk data exfiltration
for i in range(40):
    make(os.path.join(usb, f"export_{i:02d}.zip"), 150)
tick(15)
# 8. Removals
backend.present = [d for d in backend.present if d.instance_id == "usb-1-1"]; tick(20)
backend.present = []; tick(20)
mon._emit("MONITOR_STOPPED", message="Demo finished")

ok, _ = verify(os.path.join(LOGDIR, "usb_events.jsonl"))
s = generate(os.path.join(LOGDIR, "usb_events.jsonl"), os.path.join(LOGDIR, "reports"))
print(f"\nLog integrity verified: {ok} | events: {s['total']} | alerts: {len(s['alerts'])}")
shutil.rmtree(tmp, ignore_errors=True)
