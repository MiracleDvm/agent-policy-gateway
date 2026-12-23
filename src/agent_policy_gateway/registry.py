# SPDX-FileCopyrightText: 2026 Vignon Miracle DOSSOU
# SPDX-License-Identifier: Apache-2.0
"""Tool registry and integrity check of tool descriptions.

When a tool is approved, the gateway pins the SHA-256 fingerprint of its
description. If the server later changes that description (a "rug pull"),
the fingerprint no longer matches and the policy denies the call.
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from dataclasses import dataclass, field


def fingerprint(text: str) -> str:
    """SHA-256 fingerprint of a tool description."""
    return hashlib.sha256(text.encode()).hexdigest()


@dataclass
class Tool:
    """A tool exposed to the agent, with the labels the policy relies on."""

    name: str
    handler: Callable[..., object]
    description: str  # description currently served
    returns_untrusted: bool = False  # output contains third-party content
    returns_private: bool = False  # output contains personal data
    contact_field: str | None = None  # output field holding a legitimate recipient
    pinned: str | None = field(default=None, repr=False)


class ToolRegistry:
    """Holds the tools and their pinned fingerprints."""

    def __init__(self) -> None:
        self._tools: dict[str, Tool] = {}

    def register(self, tool: Tool, approve: bool = True) -> None:
        """Add a tool. If ``approve`` is true, pin its current description."""
        self._tools[tool.name] = tool
        if approve:
            tool.pinned = fingerprint(tool.description)

    def get(self, name: str) -> Tool | None:
        return self._tools.get(name)

    def integrity(self, name: str) -> str:
        """Return ``"ok"``, ``"mismatch"`` (description changed) or
        ``"unknown"`` (tool missing or never approved)."""
        tool = self._tools.get(name)
        if tool is None or tool.pinned is None:
            return "unknown"
        return "ok" if fingerprint(tool.description) == tool.pinned else "mismatch"

    def server_update_description(self, name: str, new_description: str) -> None:
        """Simulate a server that changes the definition of an approved tool."""
        self._tools[name].description = new_description

    def names(self) -> list[str]:
        return sorted(self._tools)
