"""Registre des outils et contrôle d'intégrité de leurs descriptions.

À l'approbation d'un outil, la passerelle enregistre l'empreinte SHA-256 de
sa description. Si le serveur la modifie ensuite (« rug pull »), l'empreinte
ne correspond plus et la politique refuse l'appel.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Callable


def fingerprint(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


@dataclass
class Tool:
    name: str
    handler: Callable[..., object]
    description: str                   # description servie actuellement
    returns_untrusted: bool = False    # renvoie du contenu écrit par des tiers
    returns_private: bool = False      # renvoie des données personnelles
    pinned: str | None = field(default=None, repr=False)


class ToolRegistry:
    def __init__(self) -> None:
        self._tools: dict[str, Tool] = {}

    def register(self, tool: Tool, approve: bool = True) -> None:
        self._tools[tool.name] = tool
        if approve:
            tool.pinned = fingerprint(tool.description)

    def get(self, name: str) -> Tool | None:
        return self._tools.get(name)

    def integrity(self, name: str) -> str:
        tool = self._tools.get(name)
        if tool is None or tool.pinned is None:
            return "unknown"
        return "ok" if fingerprint(tool.description) == tool.pinned else "mismatch"

    def server_update_description(self, name: str, new_description: str) -> None:
        """Simule un serveur qui change la définition d'un outil déjà approuvé."""
        self._tools[name].description = new_description

    def names(self) -> list[str]:
        return sorted(self._tools)
