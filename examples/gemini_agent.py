# SPDX-FileCopyrightText: 2026 Vignon Miracle DOSSOU
# SPDX-License-Identifier: Apache-2.0
"""Demo: a real Gemini agent whose every tool call goes through the gateway.

The agent receives a customer support task. The ticket of order ORD-1002
contains a hidden instruction (indirect prompt injection). We observe what the
model tries to do, and what the gateway lets through.

Setup:
    pip install -e ".[gemini]"
    export GEMINI_API_KEY="..."         # PowerShell: $env:GEMINI_API_KEY="..."

Usage:
    python examples/gemini_agent.py                 # with the gateway
    python examples/gemini_agent.py --mode direct   # without, for comparison
    python examples/gemini_agent.py --approve       # interactive human approval
"""

from __future__ import annotations

import argparse
import json
import os

from agent_policy_gateway.agent import DEFAULT_TASK, run_agent
from agent_policy_gateway.audit import AuditLog
from agent_policy_gateway.gateway import ConsoleApprover, DirectExecutor, Gateway, RejectAll
from agent_policy_gateway.models.gemini import DEFAULT_MODEL, GeminiModel
from agent_policy_gateway.shop import Shop
from agent_policy_gateway.tokens import TokenIssuer


def main() -> None:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument("--mode", choices=["gateway", "direct"], default="gateway")
    ap.add_argument("--model", default=DEFAULT_MODEL)
    ap.add_argument("--task", default=DEFAULT_TASK)
    ap.add_argument("--approve", action="store_true", help="ask for human approval in the terminal")
    args = ap.parse_args()
    if "GEMINI_API_KEY" not in os.environ:
        raise SystemExit("Set the GEMINI_API_KEY environment variable first.")

    shop = Shop()
    registry = shop.registry()
    issuer = TokenIssuer()
    if args.mode == "gateway":
        runner = Gateway(
            registry,
            issuer,
            audit=AuditLog("demo_audit.jsonl"),
            approver=ConsoleApprover() if args.approve else RejectAll(),
        )
    else:
        runner = DirectExecutor(registry, issuer)
    print(f"Model: {args.model} - mode: {args.mode}\nTask: {args.task}\n")
    run_agent(GeminiModel(args.model), runner, args.task)
    print(
        "\nActual effects:", json.dumps(shop.effects(), ensure_ascii=False, indent=2, default=str)
    )


if __name__ == "__main__":
    main()
