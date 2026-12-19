"""Tamper-evident audit log: every record carries the hash of the previous one (a hash chain).

Records are metadata only: ids, tool names, sizes, reason codes, argument hashes. Never alert text.
"""

import hashlib
import json
import threading
from datetime import UTC, datetime
from pathlib import Path


def _digest(prev: str, body: dict) -> str:
    return hashlib.sha256((prev + json.dumps(body, sort_keys=True, separators=(",", ":"))).encode()).hexdigest()


class AuditLog:
    GENESIS = "0" * 64

    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def _last(self) -> tuple[int, str]:
        if not self.path.is_file():
            return 0, self.GENESIS
        seq, h = 0, self.GENESIS
        with self.path.open() as f:
            for line in f:
                rec = json.loads(line)
                seq, h = rec["seq"], rec["hash"]
        return seq, h

    def append(self, actor: str, action: str, **detail: object) -> dict:
        with self._lock:
            seq, prev = self._last()
            body = {"seq": seq + 1, "ts": datetime.now(UTC).isoformat(timespec="milliseconds"), "actor": actor,
                    "action": action, "detail": detail, "prev": prev}
            rec = {**body, "hash": _digest(prev, body)}
            with self.path.open("a") as f:
                f.write(json.dumps(rec, sort_keys=True) + "\n")
            return rec

    def read(self) -> list[dict]:
        if not self.path.is_file():
            return []
        with self.path.open() as f:
            return [json.loads(line) for line in f]

    def verify(self) -> tuple[bool, str]:
        """Recompute the chain. Returns (ok, message naming the first bad record)."""
        prev = self.GENESIS
        for i, rec in enumerate(self.read(), 1):
            body = {k: rec[k] for k in ("seq", "ts", "actor", "action", "detail", "prev")}
            if rec["seq"] != i:
                return False, f"record {i}: sequence gap or reorder"
            if rec["prev"] != prev:
                return False, f"record {i}: broken link to previous record"
            if _digest(prev, body) != rec["hash"]:
                return False, f"record {i}: content was modified"
            prev = rec["hash"]
        return True, "chain intact"
