"""File movement auditing for a USB mount point (hashlib SHA-256 fingerprints)."""
import getpass
import hashlib
import os
import time
from typing import Callable, Dict, Optional


def sha256_file(path: str, limit_mb: int = 100) -> Optional[str]:
    try:
        if os.path.getsize(path) > limit_mb * 1024 * 1024:
            return None
        h = hashlib.sha256()
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


class FileAuditor:
    def __init__(self, mount: str, device_fp: str, emit: Callable, cfg: dict):
        self.mount, self.fp, self.emit = mount, device_fp, emit
        self.cfg = cfg
        self.user = getpass.getuser()
        self.snapshot: Dict[str, tuple] = self._scan()   # baseline: existing files are not "transfers"
        self.window: list = []                            # (timestamp, size) of recent creations
        self.bulk_alerted = False
        self.totals = {"created": 0, "modified": 0, "deleted": 0, "bytes": 0}
        self.source_index = self._index_sources(cfg.get("source_dirs", []))

    # --- build an index of system-side files so USB copies can be traced to their origin ---
    def _index_sources(self, dirs):
        idx, n = {}, 0
        for base in dirs:
            for root, _, files in os.walk(base):
                for f in files:
                    if n >= self.cfg.get("max_index_files", 5000):
                        return idx
                    p = os.path.join(root, f)
                    h = sha256_file(p, self.cfg.get("hash_limit_mb", 100))
                    if h:
                        idx.setdefault(h, p)
                        n += 1
        return idx

    def _scan(self) -> Dict[str, tuple]:
        snap = {}
        for root, _, files in os.walk(self.mount):
            for f in files:
                p = os.path.join(root, f)
                try:
                    st = os.stat(p)
                    snap[p] = (st.st_size, st.st_mtime_ns)
                except OSError:
                    pass
        return snap

    def scan(self):
        """Diff against the last snapshot and emit events."""
        now, cur = time.time(), self._scan()
        old = self.snapshot
        lim = self.cfg.get("hash_limit_mb", 100)
        sens = tuple(x.lower() for x in self.cfg.get("sensitive_extensions", []))
        for p, (size, mt) in cur.items():
            rel = os.path.relpath(p, self.mount)
            if p not in old or old[p] != (size, mt):
                kind = "FILE_CREATED" if p not in old else "FILE_MODIFIED"
                h = sha256_file(p, lim)
                origin = self.source_index.get(h) if h else None
                self.totals["created" if kind == "FILE_CREATED" else "modified"] += 1
                if kind == "FILE_CREATED":
                    self.totals["bytes"] += size
                    self.window.append((now, size))
                sev = "medium" if p.lower().endswith(sens) else "info"
                self.emit(kind, sev, device=self.fp, file=rel, size=size, sha256=h, user=self.user,
                          copied_from=origin, sensitive=p.lower().endswith(sens))
        for p in old:
            if p not in cur:
                self.totals["deleted"] += 1
                self.emit("FILE_DELETED", "low", device=self.fp, file=os.path.relpath(p, self.mount), user=self.user)
        self.snapshot = cur
        self._check_bulk(now)

    def _check_bulk(self, now):
        w = self.cfg.get("bulk_window_sec", 60)
        self.window = [(t, s) for t, s in self.window if now - t <= w]
        files, mb = len(self.window), sum(s for _, s in self.window) / 1048576
        if not self.bulk_alerted and (files >= self.cfg.get("bulk_files", 20) or mb >= self.cfg.get("bulk_mb", 50)):
            self.bulk_alerted = True
            self.emit("BULK_TRANSFER", "high", device=self.fp, files=files, megabytes=round(mb, 2),
                      window_sec=w, user=self.user,
                      message=f"{files} files ({mb:.1f} MB) copied to USB within {w}s")
        elif files < self.cfg.get("bulk_files", 20) // 2:
            self.bulk_alerted = False

    def summary(self) -> dict:
        return dict(self.totals, megabytes=round(self.totals["bytes"] / 1048576, 2))
