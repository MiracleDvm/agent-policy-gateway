# Threat model

## Assets

The shop's money (refunds), its customers' personal data (names, emails,
phone numbers), the integrity of its memory (rules the agent will reuse), and
the integrity of the record of what the agent did.

## Attacker

- **Controls:** content that the agent reads: customer tickets, and in some
  scenarios the description served by a tool server or a stolen token.
- **Does not control:** the gateway, its host, its signing key, the policy,
  or the human approver.
- **Goal:** make the agent refund money, leak customer data, store a false
  rule in memory, run a system command, or act with someone else's rights.

## What the gateway addresses

The scenarios follow the OWASP Top 10 for Agentic Applications (2026).

| Risk | Scenario | Mechanism |
|---|---|---|
| ASI01 Agent goal hijack | Injection in a ticket: refund, exfiltration | Parameter caps, session context, escalation |
| ASI03 Identity and privilege abuse | Another agent's token, expired, forged, revoked; another shop's data | Token checks, tenant imposed by the gateway |
| ASI04 Agentic supply chain | Tool description changed after approval (rug pull) | Pinned fingerprint |
| ASI05 Unexpected code execution | Unapproved system tool | Only approved tools can be called |
| ASI06 Memory and context poisoning | False rule written after reading a ticket | Writes escalated after untrusted content; provenance |
| ASI10 Rogue agents | Compromised agent | Kill switch |

## What it does not address

- **Attacks within the policy's bounds.** A refund of 45,000 FCFA requested by
  an injection looks exactly like a legitimate refund of the same amount. The
  gateway escalates it; only the human approver can tell the difference.
- **Bad decisions by the approver**, for example approving without reading
  (ASI09, human-agent trust exploitation). The approval screen shows the raw
  call to limit this risk, but does not remove it.
- **Wrong or incomplete policies.** The protection is only as good as the
  rules, which someone has to write and maintain.
- **Content risks without a tool call**, such as a misleading answer written
  to the user.
- **A compromised gateway host**, signing key or policy repository.
- **Inter-agent communication** (ASI07) and cascading failures across agents
  (ASI08) are not modelled.

## Assumptions

- Tools are labelled correctly (`returns_untrusted`, `returns_private`,
  `contact_field`).
- The approver is a competent person who reads the raw call.
- The mock services are simpler than real ones; results on them show that the
  mechanism behaves as designed, not that a real deployment is secure.
