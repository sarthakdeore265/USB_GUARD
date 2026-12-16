import argparse
import json
import os
import sys

from .backends import get_backend
from .enforcer import Enforcer
from .monitor import Monitor
from .policy import PolicyEngine
from .reporter import EventLog, generate, verify

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def load_cfg(path):
    with open(path) as fh:
        return json.load(fh)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="usbguard", description="USB Device Control & Monitoring Framework")
    ap.add_argument("--config", default=os.path.join(BASE, "config", "policy.json"))
    ap.add_argument("--logdir", default=os.path.join(BASE, "logs"))
    sub = ap.add_subparsers(dest="cmd", required=True)
    m = sub.add_parser("monitor", help="start real-time monitoring")
    m.add_argument("--enforce", action="store_true", help="actually block devices (needs admin/root)")
    m.add_argument("--interval", type=float, default=1.0)
    sub.add_parser("list", help="list currently connected USB devices")
    sub.add_parser("enroll", help="print allowlist entries for connected devices")
    r = sub.add_parser("report", help="generate audit report from the event log")
    r.add_argument("--log", default=None)
    v = sub.add_parser("verify-log", help="check log hash chain for tampering")
    v.add_argument("--log", default=None)
    a = ap.parse_args(argv)

    os.makedirs(a.logdir, exist_ok=True)
    logpath = getattr(a, "log", None) or os.path.join(a.logdir, "usb_events.jsonl")

    if a.cmd == "list" or a.cmd == "enroll":
        for d in get_backend().list_devices():
            if a.cmd == "list":
                print(f"{d.fingerprint:40} {','.join(d.classes):22} {d.name}  {d.mount or ''}")
            else:
                print(json.dumps({"vid": d.vid, "pid": d.pid, "serial": d.serial, "owner": "CHANGE_ME"}))
    elif a.cmd == "monitor":
        cfg = load_cfg(a.config)
        enf = Enforcer(dry_run=not a.enforce and cfg.get("enforcement", {}).get("dry_run", True))
        Monitor(cfg, get_backend(), EventLog(logpath), PolicyEngine(cfg, os.path.join(a.logdir, "state.json")),
                enf).run(a.interval)
    elif a.cmd == "report":
        s = generate(logpath, os.path.join(a.logdir, "reports"))
        print(f"Report written to {os.path.join(a.logdir, 'reports')} ({s['total']} events)")
    elif a.cmd == "verify-log":
        ok, bad = verify(logpath)
        print("LOG INTEGRITY OK" if ok else f"TAMPERING DETECTED at record #{bad}")
        sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
