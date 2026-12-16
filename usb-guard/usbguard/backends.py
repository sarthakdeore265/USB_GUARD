"""OS backends: enumerate currently connected USB devices.

Windows : PowerShell Get-PnpDevice + Win32_DiskDrive (CIM/WMI)
Linux   : /sys/bus/usb/devices (same data pyudev exposes)
Sim     : scripted backend used for the demo and unit tests
"""
import json
import os
import platform
import re
import subprocess
from typing import List

from .models import USBDevice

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
