"""Core loop: detect -> identify -> authorize -> enforce -> audit -> report."""
import time
from typing import Dict

from .auditor import FileAuditor
from .enforcer import Enforcer
from .models import USBDevice
from .policy import PolicyEngine
from .reporter import EventLog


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
