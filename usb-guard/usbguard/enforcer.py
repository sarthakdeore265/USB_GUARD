"""Enforcement: disable a USB device at OS level (needs Administrator / root).

dry_run=True (default) only logs what WOULD happen, so the tool is safe to test.
"""
import platform
import subprocess

from .models import USBDevice


class Enforcer:
    def __init__(self, dry_run: bool = True):
        self.dry_run = dry_run
        self.os = platform.system()

    def block(self, d: USBDevice) -> str:
        if self.dry_run:
            return f"DRY-RUN: would disable {d.fingerprint} ({d.instance_id})"
        try:
            if self.os == "Windows":
                cmd = ["powershell", "-NoProfile", "-Command",
                       f"Disable-PnpDevice -InstanceId '{d.instance_id}' -Confirm:$false"]
                r = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
                return "BLOCKED via Disable-PnpDevice" if r.returncode == 0 else f"FAILED: {r.stderr.strip()}"
            with open(d.instance_id + "/authorized", "w") as fh:   # Linux sysfs
                fh.write("0")
            return "BLOCKED via sysfs authorized=0"
        except Exception as exc:  # permissions, missing tools, ...
            return f"FAILED: {exc}"

    def lockdown_storage(self, enable: bool = True) -> str:
        """Temporarily disable ALL USB mass-storage (optional policy action)."""
        if self.dry_run:
            return f"DRY-RUN: would {'disable' if enable else 'enable'} all USB storage"
        try:
            if self.os == "Windows":
                import winreg
                key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                                     r"SYSTEM\CurrentControlSet\Services\USBSTOR", 0, winreg.KEY_SET_VALUE)
                winreg.SetValueEx(key, "Start", 0, winreg.REG_DWORD, 4 if enable else 3)
                return "USB storage " + ("DISABLED" if enable else "ENABLED") + " (USBSTOR Start value)"
            subprocess.run(["modprobe", "-r" if enable else "", "usb_storage"], check=True)
            return "USB storage module " + ("unloaded" if enable else "loaded")
        except Exception as exc:
            return f"FAILED: {exc}"
