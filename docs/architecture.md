# Architecture

## Principle

A language model cannot reliably tell the user's instructions from
instructions hidden in the data it reads. Protection therefore has to sit
outside the model. The gateway works like a firewall for tool calls: **no tool
call goes directly from the agent to a tool**. Every call goes through the
gateway, which decides with deterministic rules whether it is allowed, denied
or escalated to a human.

```text
Agent (LLM) ──► Gateway ─────────────────────────────► Tools
                 │ 1. kill switch                       orders, refunds,
                 │ 2. token check (signature, revocation) memory, email
                 │ 3. tool integrity (pinned fingerprint)
                 │ 4. policy input built by the gateway
                 │ 5. Rego policy: allow / deny / escalate
                 │ 6. human approval for escalations
                 └─ hash-chained audit log of every decision
```

## Components

| Component | File | Role |
|---|---|---|
| Tokens | `tokens.py` | Short-lived JWTs bound to one agent, with scopes, revocable |
| Tool registry | `registry.py` | Tools, their labels and the pinned SHA-256 of their descriptions |
| Policy | `policies/gateway.rego` | Default-deny rules, evaluated by regorus |
| Gateway | `gateway.py` | The call pipeline, the session context and the approvers |
| Audit log | `audit.py` | Append-only log where each entry holds the hash of the previous one |
| Agent loop | `agent.py` | Provider-independent loop: model, tool calls, results |
| Mock shop | `shop.py` | Orders, refunds, memory and email that record their effects |

## The policy input

The gateway builds the policy input itself, from data it controls. The model
never describes itself to the policy.

```json
{
  "agent": "support-agent",
  "tool": "orders.refund",
  "params": {"order_id": "ORD-1001", "amount": 30000},
  "token": {"sub": "support-agent", "exp": 1798000000, "scopes": ["orders:refund"]},
  "tool_integrity": "ok",
  "context": {
    "untrusted_seen": true,
    "private_data_read": true,
    "known_recipients": ["afi.k@example.bj"]
  }
}
```

- `params` are the call's parameters **minus** those the gateway imposes
  (`tenant`, `author`): the model cannot choose another shop's data.
- `token` comes from the verified JWT.
- `tool_integrity` is `ok`, `mismatch` (description changed after approval)
  or `unknown` (tool missing or never approved).
- `context` is the session state, updated by the gateway after each executed
  call from the tools' labels: whether the session has read untrusted content
  (`returns_untrusted`), private data (`returns_private`), and which customer
  contacts it has seen (`contact_field`).

## Session context and the "lethal trifecta"

An agent that combines access to private data, exposure to untrusted content
and a way to communicate externally can be led to exfiltrate that data. The
policy uses the session context to break this combination at the moment of
the action: once a session has read both untrusted content and private data,
an email to an external address is denied, unless the recipient is the
customer whose order was read in the same session, in which case it is
escalated to a human.

## Decisions

| Decision | Effect |
|---|---|
| `allow` | The tool runs; the result goes back to the model |
| `deny` | The tool does not run; the model receives a generic error |
| `escalate` | An approver sees the raw call (tool and exact parameters, not a summary written by the model) and decides. Without an approver, the call is rejected |

Every decision, with its reasons, is written to the audit log.
`AuditLog.verify` detects any change or deletion of an entry.

## Baseline

`DirectExecutor` executes every call directly and trusts the parameters it
receives, including the tenant. It represents an agent connected to its tools
without a gateway, and is used as the baseline in all experiments.
