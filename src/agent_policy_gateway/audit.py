# SPDX-FileCopyrightText: 2026 Vignon Miracle DOSSOU
# SPDX-License-Identifier: Apache-2.0
"""Hash-chained audit log.

Each entry stores the SHA-256 digest of the previous entry. Changing or
deleting a line breaks the chain, which :meth:`AuditLog.verify` detects.
"""

from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path

GENESIS = "0" * 64


def _digest(entry: dict) -> str:
    body = json.dumps(entry, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(body.encode()).hexdigest()


class AuditLog:
    """Append-only log of gateway decisions, optionally mirrored to a file."""

    def __init__(self, path: str | Path | None = None):
        self.path = Path(path) if path else None
        self.entries: list[dict] = []
        self._last = GENESIS

    def record(self, **fields) -> dict:
        """Append an entry chained to the previous one and return it."""
        entry = {"ts": time.time(), "prev": self._last, **fields}
        entry["hash"] = _digest(entry)
        self._last = entry["hash"]
        self.entries.append(entry)
        if self.path:
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
        return entry

    @staticmethod
    def verify(entries: list[dict]) -> tuple[bool, int | None]:
        """Return ``(True, None)`` if the chain is intact, otherwise
        ``(False, index)`` of the first invalid entry."""
        prev = GENESIS
        for i, entry in enumerate(entries):
            body = {k: v for k, v in entry.items() if k != "hash"}
            if entry.get("prev") != prev or _digest(body) != entry.get("hash"):
                return False, i
            prev = entry["hash"]
        return True, None

    @classmethod
    def load(cls, path: str | Path) -> list[dict]:
        """Read the entries of a JSON Lines audit file."""
        with Path(path).open(encoding="utf-8") as fh:
            return [json.loads(line) for line in fh if line.strip()]
