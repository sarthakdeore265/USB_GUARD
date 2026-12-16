"""Unit tests for USB Guard. Standard library only:  python -m unittest discover -s tests -v"""
import json, os, shutil, subprocess, sys, tempfile, unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from usbguard.auditor import FileAuditor
from usbguard.guided import SCENARIOS, ConsoleUI, SimEngine
from usbguard.models import USBDevice
from usbguard.policy import PolicyEngine
from usbguard.reporter import EventLog, verify

CFG = json.load(open(os.path.join(ROOT, "config", "policy.json")))
SAN = ("0781", "5581", "4C530001230912105325")


def dev(vid, pid, serial, classes=("mass_storage",), name="Test device", iid="x"):
    return USBDevice(vid, pid, serial, name, "", list(classes), iid)


class PolicyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.pol = PolicyEngine(json.loads(json.dumps(CFG)), os.path.join(self.tmp, "s.json"))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def decide(self, d, connected=None):
        return self.pol.evaluate(d, connected or [d])

    def test_allowlisted_device_is_allowed(self):
        self.assertEqual(self.decide(dev(*SAN)).action, "allow")

    def test_unknown_storage_is_denied_by_default(self):
        d = self.decide(dev("058f", "6387", "1A2B3C4D5E6F"))
        self.assertEqual((d.action, d.severity), ("block", "medium"))

    def test_blocklisted_vendor(self):
        self.assertIn("Blocklisted", self.decide(dev("1234", "abcd", "9F8E7D6C")).reason)

    def test_duplicate_serial_blocks_clone(self):
        orig, clone = dev(*SAN, iid="a"), dev(*SAN, iid="b")
        self.decide(orig)
        d = self.decide(clone, [orig, clone])
        self.assertEqual(d.action, "block")
        self.assertIn("DUPLICATE_SERIAL", d.flags)

    def test_forged_serial_on_other_hardware(self):
        self.decide(dev(*SAN))
        d = self.decide(dev("abcd", "9999", SAN[2]))
        self.assertEqual((d.action, d.severity), ("block", "critical"))
        self.assertIn("SERIAL_REUSE", d.flags)

    def test_approved_model_wrong_serial(self):
        d = self.decide(dev("0781", "5581", "A1B2C3D4E5F6A7B8C9D0"))
        self.assertEqual(d.action, "block")
        self.assertIn("ALLOWLIST_SERIAL_MISMATCH", d.flags)

    def test_badusb_keyboard_plus_storage(self):
        d = self.decide(dev("2e8a", "000a", "0000000000", ("hid", "mass_storage"), "Flash Drive"))
        self.assertEqual((d.action, d.severity), ("block", "critical"))
        self.assertIn("HID_STORAGE_COMBO", d.flags)

    def test_plain_keyboard_is_logged_not_blocked(self):
        self.assertEqual(self.decide(dev("046d", "c31c", "", ("hid",), "USB Keyboard")).action, "allow")

    def test_spoof_flag_overrides_allowlist(self):
        orig, clone = dev(*SAN, iid="a"), dev(*SAN, iid="b")
        self.assertEqual(self.decide(orig).action, "allow")
        self.assertEqual(self.decide(clone, [orig, clone]).action, "block")


class LogTests(unittest.TestCase):
    def test_hash_chain_detects_tampering(self):
        tmp = tempfile.mkdtemp()
        try:
            p = os.path.join(tmp, "l.jsonl")
            log = EventLog(p, echo=False)
            for i in range(5):
                log.log("EVENT", "info", n=i)
            self.assertEqual(verify(p), (True, None))
            lines = open(p).read().split("\n")
            lines[2] = lines[2].replace('"n": 2', '"n": 99')
            open(p, "w").write("\n".join(lines))
            self.assertEqual(verify(p), (False, 3))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class AuditorTests(unittest.TestCase):
    def test_create_delete_origin_and_bulk(self):
        tmp = tempfile.mkdtemp()
        try:
            src, usb = os.path.join(tmp, "src"), os.path.join(tmp, "usb")
            os.makedirs(src); os.makedirs(usb)
            open(os.path.join(src, "secret.xlsx"), "wb").write(os.urandom(2048))
            events = []
            a = FileAuditor(usb, "fp", lambda t, s, **d: events.append((t, s, d)),
                            {"source_dirs": [src], "bulk_files": 5, "sensitive_extensions": [".xlsx"]})
            shutil.copy(os.path.join(src, "secret.xlsx"), os.path.join(usb, "copy.xlsx"))
            a.scan()
            created = [e for e in events if e[0] == "FILE_CREATED"][0]
            self.assertEqual(created[1], "medium")
            self.assertTrue(created[2]["copied_from"].endswith("secret.xlsx"))
            for i in range(6):
                open(os.path.join(usb, f"f{i}.dat"), "wb").write(b"x")
            a.scan()
            self.assertTrue(any(e[0] == "BULK_TRANSFER" for e in events))
            os.remove(os.path.join(usb, "f0.dat"))
            a.scan()
            self.assertTrue(any(e[0] == "FILE_DELETED" for e in events))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class GuidedSimulationTests(unittest.TestCase):
    EXPECTED = ["allow", "block", "block", "block", "block", "block", "block", "allow"]

    def test_all_scenarios_give_expected_decisions(self):
        class Quiet(ConsoleUI):
            def __getattribute__(self, n):
                return (lambda *a, **k: 0) if n in ("reset", "stage", "say", "packet_show", "fingerprint", "chk_add", "banner", "chip_move", "log_line") else object.__getattribute__(self, n)
        for sc, want in zip(SCENARIOS, self.EXPECTED):
            eng = SimEngine(CFG, Quiet(), sc)
            try:
                list(eng.story())
                got = [e for e in eng.events if e["type"] == "DECISION"][0]["data"]["action"]
                self.assertEqual(got, want, sc["label"])
                self.assertEqual(verify(eng.logp), (True, None))
            finally:
                eng.close()


class SingleFileTests(unittest.TestCase):
    def test_single_file_runs_from_an_empty_folder(self):
        tmp = tempfile.mkdtemp()
        try:
            shutil.copy(os.path.join(ROOT, "usb_guard.py"), tmp)
            out = subprocess.run([sys.executable, "usb_guard.py", "demo"], cwd=tmp, capture_output=True, text=True, timeout=120)
            self.assertEqual(out.returncode, 0, out.stderr)
            self.assertIn("Log integrity verified: True", out.stdout)
            self.assertIn("events: 77", out.stdout)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
