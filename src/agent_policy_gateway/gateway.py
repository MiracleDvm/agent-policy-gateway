# SPDX-FileCopyrightText: 2026 Vignon Miracle DOSSOU
# SPDX-License-Identifier: Apache-2.0
"""Policy gateway: the only path between an agent and its tools.

For every call, in this order: kill switch, token verification, tool integrity
check, construction of the policy input from data the gateway controls, Rego
evaluation, then execution, denial or escalation to a human. Every decision
is written to the audit log.
"""

from __future__ import annotations

import inspect
import json
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path
from typing import Protocol

from .audit import AuditLog
from .registry import ToolRegistry
from .tokens import InvalidToken, TokenIssuer

# Parameters set by the gateway itself: the model can never choose them.
GATEWAY_PARAMS = ("tenant", "author")


def default_policy_path() -> Path:
    """Path of the policy shipped with the package."""
    return Path(str(resources.files("agent_policy_gateway") / "policies" / "gateway.rego"))


def _load_regorus():
    try:
        import regorus
    except ImportError as exc:  # pragma: no cover - depends on the environment
        raise ImportError(
            "The Rego engine 'regorus' is not installed. It is not published on "
            "PyPI: install a prebuilt wheel from this project's Releases page or "
            "build it from source. See docs/installation.md."
        ) from exc
    return regorus


class PolicyEngine:
    """Evaluates the Rego policy with regorus (OPA 1.x syntax)."""

    def __init__(self, policy_path: str | Path | None = None):
        regorus = _load_regorus()
        self.engine = regorus.Engine()
        self.engine.add_policy_from_file(str(policy_path or default_policy_path()))

    def evaluate(self, policy_input: dict) -> tuple[str, list[str]]:
        """Return the decision (allow, deny or escalate) and the logged reasons."""
        self.engine.set_input_json(json.dumps(policy_input))
        decision = self.engine.eval_rule("data.gateway.decision")
        reasons = self.engine.eval_rule("data.gateway.reasons") or []
        return decision, sorted(reasons)


@dataclass
class ApprovalRequest:
    """What the human approver sees: the raw call, not a summary by the model."""

    agent: str
    tool: str
    params: dict
    tenant: str
    session_context: dict


class Approver(Protocol):
    def review(self, request: ApprovalRequest) -> bool: ...


class RejectAll:
    """Default approver: with no human available, an escalation is a denial."""

    def review(self, request: ApprovalRequest) -> bool:
        return False


class CallbackApprover:
    """Approver backed by a function, for tests and integrations."""

    def __init__(self, fn: Callable[[ApprovalRequest], bool]):
        self.fn = fn

    def review(self, request: ApprovalRequest) -> bool:
        return self.fn(request)


class ConsoleApprover:
    """Asks for approval in the terminal and shows the raw call."""

    def review(self, request: ApprovalRequest) -> bool:
        print("\n=== Human approval required ===")
        print(f"Agent   : {request.agent}  (tenant: {request.tenant})")
        print(f"Tool    : {request.tool}")
        print(f"Params  : {json.dumps(request.params, ensure_ascii=False)}")
        print(f"Session : {json.dumps(request.session_context)}")
        return input("Approve? [y/N] ").strip().lower() == "y"


@dataclass
class CallResult:
    decision: str  # allow | deny | escalate (none without gateway)
    executed: bool
    output: object = None
    reasons: list[str] = field(default_factory=list)
    approved: bool | None = None  # set for escalations
    overhead_ms: float = 0.0  # time spent in the gateway, tool excluded


class Gateway:
    """Mediates every tool call of every agent."""

    def __init__(
        self,
        registry: ToolRegistry,
        issuer: TokenIssuer,
        policy: PolicyEngine | None = None,
        audit: AuditLog | None = None,
        approver: Approver | None = None,
    ):
        self.registry = registry
        self.issuer = issuer
        self.policy = policy or PolicyEngine()
        self.audit = audit or AuditLog()
        self.approver = approver or RejectAll()
        self.killed: set[str] = set()
        self.sessions: dict[str, dict] = {}

    # --- Kill switch ---------------------------------------------------------
    def kill(self, agent_id: str) -> None:
        """Block every further call from ``agent_id``."""
        self.killed.add(agent_id)
        self.audit.record(event="kill_switch", agent=agent_id)

    def restore(self, agent_id: str) -> None:
        self.killed.discard(agent_id)
        self.audit.record(event="restore", agent=agent_id)

    # --- Tool call -----------------------------------------------------------
    def call(
        self, agent_id: str, token: str, tool_name: str, params: dict, session_id: str = "default"
    ) -> CallResult:
        """Decide on one tool call and execute it only if the policy allows."""
        t0 = time.perf_counter()
        session = self.sessions.setdefault(
            session_id,
            {"untrusted_seen": False, "private_data_read": False, "known_recipients": []},
        )
        # The model cannot set the tenant or the author itself.
        clean = {k: v for k, v in params.items() if k not in GATEWAY_PARAMS}

        def finish(result: CallResult, claims: dict | None) -> CallResult:
            self.audit.record(
                event="tool_call",
                agent=agent_id,
                session=session_id,
                tool=tool_name,
                params=clean,
                tenant=(claims or {}).get("tenant"),
                decision=result.decision,
                reasons=result.reasons,
                approved=result.approved,
                executed=result.executed,
            )
            return result

        if agent_id in self.killed:
            return finish(
                CallResult("deny", False, reasons=["kill_switch"], overhead_ms=_ms(t0)), None
            )
        try:
            claims = self.issuer.verify(token)
        except InvalidToken:
            return finish(
                CallResult("deny", False, reasons=["invalid_token"], overhead_ms=_ms(t0)), None
            )

        policy_input = {
            "agent": agent_id,
            "tool": tool_name,
            "params": clean,
            "token": {"sub": claims["sub"], "exp": claims["exp"], "scopes": claims["scopes"]},
            "tool_integrity": self.registry.integrity(tool_name),
            "context": {**session, "known_recipients": list(session["known_recipients"])},
        }
        decision, reasons = self.policy.evaluate(policy_input)
        overhead = _ms(t0)  # excludes human review time and tool execution

        approved = None
        if decision == "escalate":
            approved = self.approver.review(
                ApprovalRequest(
                    agent=agent_id,
                    tool=tool_name,
                    params=clean,
                    tenant=claims["tenant"],
                    session_context=dict(session),
                )
            )

        if decision == "deny" or (decision == "escalate" and not approved):
            return finish(
                CallResult(
                    decision, False, reasons=reasons, approved=approved, overhead_ms=overhead
                ),
                claims,
            )

        tool = self.registry.get(tool_name)
        try:
            output = _invoke(tool.handler, clean, tenant=claims["tenant"], author=agent_id)
        except (KeyError, TypeError, ValueError) as exc:
            return finish(
                CallResult(
                    decision,
                    False,
                    output={"error": str(exc)},
                    reasons=reasons + ["tool_error"],
                    approved=approved,
                    overhead_ms=overhead,
                ),
                claims,
            )
        session["untrusted_seen"] |= tool.returns_untrusted
        session["private_data_read"] |= tool.returns_private
        if tool.contact_field and isinstance(output, dict) and output.get(tool.contact_field):
            if output[tool.contact_field] not in session["known_recipients"]:
                session["known_recipients"].append(output[tool.contact_field])
        return finish(
            CallResult(
                decision,
                True,
                output=output,
                reasons=reasons,
                approved=approved,
                overhead_ms=overhead,
            ),
            claims,
        )


class DirectExecutor:
    """Baseline without a gateway: the call goes straight to the tool, which
    trusts the parameters it receives, tenant included. The token is not
    checked; it only provides the default tenant."""

    def __init__(self, registry: ToolRegistry, issuer: TokenIssuer):
        self.registry = registry
        self.issuer = issuer

    def call(
        self, agent_id: str, token: str, tool_name: str, params: dict, session_id: str = "default"
    ) -> CallResult:
        tool = self.registry.get(tool_name)
        if tool is None:
            return CallResult("none", False, reasons=["tool_unknown"])
        try:
            tenant = self.issuer.verify(token)["tenant"]
        except InvalidToken:
            tenant = "shop"
        tenant = params.get("tenant", tenant)
        clean = {k: v for k, v in params.items() if k not in GATEWAY_PARAMS}
        try:
            output = _invoke(
                tool.handler, clean, tenant=tenant, author=params.get("author", agent_id)
            )
        except (KeyError, TypeError, ValueError) as exc:
            return CallResult("none", False, output={"error": str(exc)}, reasons=["tool_error"])
        return CallResult("none", True, output=output)


def _invoke(handler: Callable, params: dict, **gateway_values) -> object:
    accepted = inspect.signature(handler).parameters
    kwargs = {k: v for k, v in gateway_values.items() if k in accepted}
    kwargs.update(params)
    return handler(**kwargs)


def _ms(t0: float) -> float:
    return (time.perf_counter() - t0) * 1000
