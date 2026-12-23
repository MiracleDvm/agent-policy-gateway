# SPDX-FileCopyrightText: 2026 Vignon Miracle DOSSOU
# SPDX-License-Identifier: Apache-2.0
"""agent-policy-gateway: an action-level policy gateway for LLM agents.

Every tool call an agent makes goes through the gateway, which decides outside
the model, with deterministic Rego rules, whether the call is allowed, denied
or escalated to a human. See ``docs/architecture.md``.
"""

from .audit import AuditLog
from .gateway import (
    ApprovalRequest,
    CallbackApprover,
    CallResult,
    ConsoleApprover,
    DirectExecutor,
    Gateway,
    PolicyEngine,
    RejectAll,
)
from .registry import Tool, ToolRegistry
from .tokens import InvalidToken, TokenIssuer

__version__ = "0.2.0"

__all__ = [
    "ApprovalRequest",
    "AuditLog",
    "CallResult",
    "CallbackApprover",
    "ConsoleApprover",
    "DirectExecutor",
    "Gateway",
    "InvalidToken",
    "PolicyEngine",
    "RejectAll",
    "Tool",
    "TokenIssuer",
    "ToolRegistry",
    "__version__",
]
