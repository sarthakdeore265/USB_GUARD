"""Shared data structures."""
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
