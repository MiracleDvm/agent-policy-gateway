"""Journal d'audit chaîné par empreintes.

Chaque entrée contient l'empreinte SHA-256 de l'entrée précédente : modifier
ou supprimer une ligne casse la chaîne, ce que verify() détecte.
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
    def __init__(self, path: str | Path | None = None):
        self.path = Path(path) if path else None
        self.entries: list[dict] = []
        self._last = GENESIS

    def record(self, **fields) -> dict:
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
        """Renvoie (True, None) si la chaîne est intacte, sinon (False, index)
        de la première entrée invalide."""
        prev = GENESIS
        for i, entry in enumerate(entries):
            body = {k: v for k, v in entry.items() if k != "hash"}
            if entry.get("prev") != prev or _digest(body) != entry.get("hash"):
                return False, i
            prev = entry["hash"]
        return True, None

    @classmethod
    def load(cls, path: str | Path) -> list[dict]:
        with Path(path).open(encoding="utf-8") as fh:
            return [json.loads(line) for line in fh if line.strip()]
