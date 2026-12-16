# USB Guard - Demo Script & Code Explanation

## 1. What the application does (30-second pitch)
USB Guard watches the USB ports of a computer. Every time a device is plugged in it
1. **fingerprints** it (Vendor ID, Product ID, serial number, interface classes),
2. **decides** with a policy (blocklist, spoof checks, allowlist, default deny),
3. **enforces** the decision (disables the device - or logs what it would do in dry-run),
4. **audits** file copies/deletes on approved USB drives (SHA-256 hash of every file, bulk-copy alert),
5. **reports** everything in a tamper-evident, hash-chained log with HTML / Markdown / CSV reports.

## 2. How to run
Simplest (single self-contained file, nothing else needed):

    python usb_guard.py            # desktop app; with no screen it runs the text demo automatically
    python usb_guard.py demo       # text demo + report (also works in Colab / Jupyter)

`usb_guard.py` contains the whole framework. The folder version (`usbguard/` package + `usbguard_app.py`) is the same
code split into modules so each part is easy to read and explain. Use either one.

    python usbguard_app.py         # modular version of the desktop app
Windows: install Python 3.9+ from python.org (Tkinter is included). Linux: `sudo apt install python3-tk`.
No other packages are needed.

## 2b. THE GUIDED SIMULATION - use this to explain the project
    python usb_guard.py simulate          (or the "Guided simulation" button inside the app)
    python usb_guard.py explain 4 --step  (same story as narrated text; works in a terminal or notebook)

A device travels through the six pipeline stages (Monitor, Identify, Authorize, Enforce, Audit, Report). It uses the REAL
policy engine, enforcer, file auditor and log - nothing is faked. Pick a scenario, press **Next step** (or **Auto-play**):

| Panel | What it teaches |
|-------|-----------------|
| Pipeline (top) | Which of the six stages is active; the device turns green (allowed) or red (blocked) |
| What is happening (left) | Plain-English explanation of the current step |
| Authorization checklist (middle) | Every question the policy engine asks; red crosses are warning signs, with the reason |
| Hash-chained event log (right) | Each record shows its own hash and the previous record's hash - the chain grows live |

Suggested order for a presentation: **1** (normal approved use + file audit + bulk alert) -> **2** (default deny) ->
**4** (clone) -> **5** (forged serial) -> **7** (BadUSB) -> **8** (keyboard is never blocked). Scenario 1 ends by
tampering with the log and showing the integrity check fail.

## 3. Demo script (about 6 minutes)
Pick **Demo mode** and press **Start monitoring**. Say what you are about to show before each click.

| # | Click | What appears | What to say |
|---|-------|--------------|-------------|
| 1 | Plug in **1 Approved SanDisk** | Green ALLOW row, "Auditing" event | "Its VID/PID/serial are on the allowlist, so it is allowed and file auditing starts." |
| 2 | **Copy a confidential file to USB** (twice) | Rows in *Latest file activity* with SHA-256 and **Copied from (system)** | "Every copied file is hashed and traced back to the source file on the PC - this is the data-transfer audit." |
| 3 | **Delete a file on USB** | DELETED row | "Deletes are logged too." |
| 4 | Plug in **3 Blocklisted vendor 0x1234** | Red BLOCK row, red alert banner | "Known-bad vendor ID - blocked automatically." |
| 5 | Plug in **4 Unknown flash drive** | BLOCK (default deny) | "Not on the allowlist, so it is denied by default." |
| 6 | Plug in **2 Clone of approved SanDisk** | BLOCK, flag DUPLICATE_SERIAL | "Same serial on two ports at once - a cloned device." |
| 7 | Plug in **5 Forged serial** | BLOCK, flag SERIAL_REUSE (critical) | "This serial belongs to the SanDisk, but the hardware ID differs - spoofing." |
| 8 | Plug in **7 wrong serial** | BLOCK, ALLOWLIST_SERIAL_MISMATCH | "Right model, unknown serial - a clone attempt." |
| 9 | Plug in **6 BadUSB** | BLOCK, HID_STORAGE_COMBO (critical) | "A 'flash drive' that is also a keyboard - the classic BadUSB attack." |
| 10 | Plug in **8 Plain keyboard** | ALLOW (logged only) | "Keyboards and mice are logged but never auto-blocked, so enforcement cannot lock you out." |
| 11 | **Bulk copy 40 files to USB** | Banner: HIGH bulk transfer | "More than 20 files in 60 seconds raises a data-exfiltration alert." |
| 12 | **Policy** tab: select the unknown flash drive on the Dashboard -> *Allowlist the device selected* -> unplug and plug 4 again | Now ALLOW | "Administrators manage policy from the GUI; the next connection uses it." |
| 13 | **Event Log** tab, tick *alerts only* | Colour-coded timeline | "Every decision has a timestamp and severity." |
| 14 | **Reports** tab: *Generate audit report*, *Open HTML report*, *Verify log integrity* | Summary + HTML dashboard + "hash chain intact" | "The log is hash-chained, so deleting or editing a line is detectable." |

Optional tamper demo: stop the app, open `logs/demo_events.jsonl`, change one word, run
`python -m usbguard verify-log --log logs/demo_events.jsonl` -> "TAMPERING DETECTED at record #n".

## 4. Live mode (real USB ports)
1. Close the app. Open **PowerShell as Administrator** only if you want to enforce; otherwise a normal window is fine.
2. `python -m usbguard list` shows each real device's VID:PID:serial. `python -m usbguard enroll` prints allowlist entries.
3. Paste your own USB drive into the allowlist in `config/policy.json` (or use the Policy tab).
4. Start `python usbguard_app.py`, choose **Live mode**, **Start monitoring** (dry-run: it only logs what it would block).
5. Plug in your approved drive (ALLOW) then a different drive (BLOCK in dry-run). Copy files to the approved drive and watch the audit.
6. To really block: tick **Enforce**, run as Administrator, **test machine only**. If a device is wrongly disabled,
   re-enable it in PowerShell: `Get-PnpDevice -PresentOnly | Where Status -eq Error` then `Enable-PnpDevice -InstanceId '<id>'`.

## 5. How the code is organised
| File | Role | Key idea |
|------|------|----------|
| `usbguard_app.py` | Desktop GUI (Tkinter) | A background thread runs the monitor every second; events travel through a `queue` to the GUI thread, which updates tables, counters and the alert banner. |
| `usbguard/models.py` | `USBDevice`, `Decision` | A device **fingerprint** is `VID:PID:serial`. |
| `usbguard/backends.py` | Device discovery | Windows: PowerShell `Get-PnpDevice` + `Win32_DiskDrive` for drive letters. Linux: `/sys/bus/usb/devices`. `SimBackend` feeds the demo. |
| `usbguard/policy.py` | Decision engine | Order: blocklist -> critical/high spoof flag -> non-storage peripherals logged only -> allowlist -> default action. Seven spoof checks. |
| `usbguard/enforcer.py` | Blocking | Windows `Disable-PnpDevice`; Linux sysfs `authorized=0`; optional global storage lockdown; **dry-run by default**. |
| `usbguard/auditor.py` | File auditing | Snapshot of the USB folder each second; differences = created / modified / deleted. `hashlib.sha256` fingerprints files and matches them to files on the PC. Bulk rule = N files or M MB in a time window. |
| `usbguard/reporter.py` | Log + reports | Each log record stores the SHA-256 of the previous record (hash chain). Generates HTML / Markdown / CSV and verifies integrity. |
| `usbguard/monitor.py` | Orchestrator | The six-step workflow: monitor -> identify -> authorize -> enforce -> audit -> report. Waits a few polls for the OS to report a device's class before deciding. |
| `config/policy.json` | Policy | Allowlist, blocklist, thresholds, `non_storage_action`, `settle_polls`. |

### The seven spoofing checks (policy.py)
SERIAL_REUSE, DUPLICATE_SERIAL, ALLOWLIST_SERIAL_MISMATCH, GENERIC_SERIAL, NO_SERIAL, HID_STORAGE_COMBO, HID_DISGUISED.

### Why the hash-chained log is tamper-evident
`hash_n = SHA256(record_n including hash_(n-1))`. Changing or removing any earlier line changes its hash,
so every later `prev` no longer matches and `verify-log` reports the first broken record.

## 6. Questions you may be asked
* **Why not just use Windows Group Policy?** It is all-or-nothing per device class; USB Guard adds per-device
  fingerprint policy, spoof detection, file auditing and an evidence trail.
* **Can a serial number be forged?** Yes. That is why checks look for reuse, duplicates, mismatches, placeholder
  serials and impossible class combinations - not just the serial itself.
* **Why dry-run by default?** A wrong blocking rule can disable a user's keyboard or storage; testing first is safer.
  Non-storage peripherals are never auto-blocked unless blocklisted or critically flagged.
* **Does it see which program copied a file?** No. It records the logged-in user. Per-process attribution needs
  ETW (Windows) or auditd (Linux) - listed as future work.
* **Does it stop a device before the OS loads it?** No. It acts after enumeration. A kernel filter driver or udev rule
  would block earlier - also future work.

## 7. Honest limitations
Tested end to end in Demo mode and unit-tested decision logic. The Windows/Linux hardware backends use documented OS
interfaces (PowerShell cmdlets, sysfs) and should be validated on your own machine with `python -m usbguard list`
before relying on them. Drive-letter detection needs the drive to be mounted. Polling interval is 1 second.
