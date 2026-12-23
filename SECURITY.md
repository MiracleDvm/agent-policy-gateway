# Security policy

agent-policy-gateway is a **research prototype**. It is meant to study how an
action-level policy gateway protects LLM agents, not to protect production
systems as it is. Read [docs/threat-model.md](docs/threat-model.md) to see what
it does and does not defend against.

## Supported versions

| Version | Supported |
|---------|-----------|
| 0.2.x   | Yes       |
| < 0.2   | No        |

## Reporting a vulnerability

Please **do not open a public issue** for a security problem.

Report it privately through GitHub:
**Security > Report a vulnerability** on this repository (private vulnerability
reporting). Include:

- what the problem is and which file or rule is concerned;
- the steps, input or scenario that reproduce it;
- the impact you expect (for example: a malicious call that the policy
  allows, or a way to bypass the audit log).

You will receive an acknowledgement within 7 days. Once the problem is
confirmed, a fix and a public advisory will be prepared together with you, and
you will be credited unless you prefer otherwise.

## In scope

- A tool call that should be denied or escalated by `policies/gateway.rego`
  but is allowed.
- A way for the model to choose parameters that the gateway is supposed to
  impose (tenant, author).
- Tampering with the audit log that `AuditLog.verify` does not detect.
- Token handling flaws (forgery, replay, revocation bypass).

## Out of scope

- Attacks that the threat model explicitly excludes, such as a compromised
  gateway host or a malicious policy author.
- The mock services in `shop.py`, which are deliberately simple.
