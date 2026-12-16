"""Tamper-evident JSONL event log + report generation (Markdown / HTML / CSV)."""
import csv
import hashlib
import html
import json
import os
from collections import Counter
from datetime import datetime

from .models import SEVERITY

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
