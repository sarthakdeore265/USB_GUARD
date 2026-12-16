"""Allowlist / blocklist policy and spoofing detection."""
import json
import os
import re
from typing import List

from .models import Decision, USBDevice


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
