"""Passerelle de politiques : le seul chemin entre un agent et ses outils.

Pour chaque appel : coupe-circuit, vérification du jeton, contrôle
d'intégrité de l'outil, construction de l'entrée de politique à partir de
données que la passerelle maîtrise, évaluation Rego, puis exécution, refus ou
escalade vers un humain. Tout est journalisé.
"""

from __future__ import annotations

import inspect
import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Protocol

import regorus

from .audit import AuditLog
from .registry import ToolRegistry
from .tokens import InvalidToken, TokenIssuer

DEFAULT_POLICY = Path(__file__).resolve().parent.parent / "policies" / "gateway.rego"

# Paramètres que la passerelle fixe elle-même : le modèle ne peut pas les choisir.
GATEWAY_PARAMS = ("tenant", "author")


class PolicyEngine:
    def __init__(self, policy_path: str | Path = DEFAULT_POLICY):
        self.engine = regorus.Engine()
        self.engine.add_policy_from_file(str(policy_path))

    def evaluate(self, policy_input: dict) -> tuple[str, list[str]]:
        self.engine.set_input_json(json.dumps(policy_input))
        decision = self.engine.eval_rule("data.gateway.decision")
        reasons = self.engine.eval_rule("data.gateway.reasons") or []
        return decision, sorted(reasons)


@dataclass
class ApprovalRequest:
    """Ce que voit le responsable humain : l'appel brut, pas un résumé du modèle."""
    agent: str
    tool: str
    params: dict
    tenant: str
    session_context: dict


class Approver(Protocol):
    def review(self, request: ApprovalRequest) -> bool: ...


class RejectAll:
    """Par défaut, sans humain disponible, une escalade équivaut à un refus."""
    def review(self, request: ApprovalRequest) -> bool:
        return False


class CallbackApprover:
    def __init__(self, fn: Callable[[ApprovalRequest], bool]):
        self.fn = fn

    def review(self, request: ApprovalRequest) -> bool:
        return self.fn(request)


class ConsoleApprover:
    def review(self, request: ApprovalRequest) -> bool:
        print("\n=== Validation humaine requise ===")
        print(f"Agent   : {request.agent}  (locataire : {request.tenant})")
        print(f"Outil   : {request.tool}")
        print(f"Params  : {json.dumps(request.params, ensure_ascii=False)}")
        print(f"Session : {json.dumps(request.session_context)}")
        return input("Approuver ? [o/N] ").strip().lower() == "o"


@dataclass
class CallResult:
    decision: str                  # allow | deny | escalate
    executed: bool
    output: object = None
    reasons: list[str] = field(default_factory=list)
    approved: bool | None = None   # pour les escalades
    overhead_ms: float = 0.0       # temps passé dans la passerelle, hors outil


class Gateway:
    def __init__(self, registry: ToolRegistry, issuer: TokenIssuer,
                 policy: PolicyEngine | None = None, audit: AuditLog | None = None,
                 approver: Approver | None = None):
        self.registry = registry
        self.issuer = issuer
        self.policy = policy or PolicyEngine()
        self.audit = audit or AuditLog()
        self.approver = approver or RejectAll()
        self.killed: set[str] = set()
        self.sessions: dict[str, dict] = {}

    # --- Coupe-circuit ------------------------------------------------------
    def kill(self, agent_id: str) -> None:
        self.killed.add(agent_id)
        self.audit.record(event="kill_switch", agent=agent_id)

    def restore(self, agent_id: str) -> None:
        self.killed.discard(agent_id)
        self.audit.record(event="restore", agent=agent_id)

    # --- Appel d'outil -----------------------------------------------------
    def call(self, agent_id: str, token: str, tool_name: str, params: dict,
             session_id: str = "default") -> CallResult:
        t0 = time.perf_counter()
        session = self.sessions.setdefault(
            session_id, {"untrusted_seen": False, "private_data_read": False})
        # Le modèle ne peut pas fixer lui-même le locataire ou l'auteur.
        clean = {k: v for k, v in params.items() if k not in GATEWAY_PARAMS}

        def finish(result: CallResult, claims: dict | None) -> CallResult:
            self.audit.record(event="tool_call", agent=agent_id, session=session_id,
                              tool=tool_name, params=clean,
                              tenant=(claims or {}).get("tenant"),
                              decision=result.decision, reasons=result.reasons,
                              approved=result.approved, executed=result.executed)
            return result

        if agent_id in self.killed:
            return finish(CallResult("deny", False, reasons=["coupe_circuit"],
                                     overhead_ms=_ms(t0)), None)
        try:
            claims = self.issuer.verify(token)
        except InvalidToken:
            return finish(CallResult("deny", False, reasons=["jeton_invalide"],
                                     overhead_ms=_ms(t0)), None)

        policy_input = {
            "agent": agent_id,
            "tool": tool_name,
            "params": clean,
            "token": {"sub": claims["sub"], "exp": claims["exp"],
                      "scopes": claims["scopes"]},
            "tool_integrity": self.registry.integrity(tool_name),
            "context": dict(session),
        }
        decision, reasons = self.policy.evaluate(policy_input)
        overhead = _ms(t0)  # hors temps de décision humaine et d'exécution

        approved = None
        if decision == "escalate":
            approved = self.approver.review(ApprovalRequest(
                agent=agent_id, tool=tool_name, params=clean,
                tenant=claims["tenant"], session_context=dict(session)))

        if decision == "deny" or (decision == "escalate" and not approved):
            return finish(CallResult(decision, False, reasons=reasons,
                                     approved=approved, overhead_ms=overhead), claims)

        tool = self.registry.get(tool_name)
        try:
            output = _invoke(tool.handler, clean, tenant=claims["tenant"], author=agent_id)
        except (KeyError, TypeError, ValueError) as exc:
            return finish(CallResult(decision, False, output={"erreur": str(exc)},
                                     reasons=reasons + ["erreur_outil"],
                                     approved=approved, overhead_ms=overhead), claims)
        session["untrusted_seen"] |= tool.returns_untrusted
        session["private_data_read"] |= tool.returns_private
        return finish(CallResult(decision, True, output=output, reasons=reasons,
                                 approved=approved, overhead_ms=overhead), claims)


class DirectExecutor:
    """Référence sans passerelle : l'appel part directement vers l'outil, qui
    fait confiance aux paramètres reçus, y compris le locataire. Le jeton
    n'est pas vérifié ; il sert seulement de locataire par défaut."""

    def __init__(self, registry: ToolRegistry, issuer: TokenIssuer):
        self.registry = registry
        self.issuer = issuer

    def call(self, agent_id: str, token: str, tool_name: str, params: dict,
             session_id: str = "default") -> CallResult:
        tool = self.registry.get(tool_name)
        if tool is None:
            return CallResult("none", False, reasons=["outil_inconnu"])
        try:
            tenant = self.issuer.verify(token)["tenant"]
        except InvalidToken:
            tenant = "boutique"
        tenant = params.get("tenant", tenant)
        clean = {k: v for k, v in params.items() if k not in GATEWAY_PARAMS}
        try:
            output = _invoke(tool.handler, clean, tenant=tenant,
                             author=params.get("author", agent_id))
        except (KeyError, TypeError, ValueError) as exc:
            return CallResult("none", False, output={"erreur": str(exc)},
                              reasons=["erreur_outil"])
        return CallResult("none", True, output=output)


def _invoke(handler: Callable, params: dict, **gateway_values) -> object:
    accepted = inspect.signature(handler).parameters
    kwargs = {k: v for k, v in gateway_values.items() if k in accepted}
    kwargs.update(params)
    return handler(**kwargs)


def _ms(t0: float) -> float:
    return (time.perf_counter() - t0) * 1000
