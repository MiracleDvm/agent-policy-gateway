# agent-policy-gateway

[![CI](https://github.com/MiracleDvm/agent-policy-gateway/actions/workflows/ci.yml/badge.svg)](https://github.com/MiracleDvm/agent-policy-gateway/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)

**An action-level policy gateway for LLM agents.** Every tool call an agent
makes goes through the gateway, which decides outside the model, with
deterministic [Rego](https://www.openpolicyagent.org/docs/policy-language)
rules, whether the call is allowed, denied or sent to a human. Because the
gateway never reads the attacker's text, its protection does not depend on the
language of the attack. This repository also contains a study of indirect
prompt injection written in **Fon**, an African language spoken in Benin.

> **Research prototype.** It shows how the mechanism behaves on a mock online
> shop. It is not a production security product. See the
> [threat model](docs/threat-model.md).

```text
Agent (LLM) ──► Gateway ──────────────────────────────► Tools
                 │ kill switch                          orders, refunds,
                 │ token: signature, owner, expiry      memory, email
                 │ tool description fingerprint (anti "rug pull")
                 │ Rego policy: allow / deny / escalate
                 │ human approval of irreversible actions (raw call shown)
                 └ hash-chained audit log
```

## What the gateway does

| Feature | Where | OWASP Agentic Top 10 (2026) |
|---|---|---|
| Short-lived token bound to one agent, with scopes, revocable | `tokens.py` | ASI03 |
| Default-deny policy, caps on parameters | `policies/gateway.rego` | ASI01, ASI02 |
| Tenant and author imposed by the gateway, never by the model | `gateway.py` | ASI03 |
| Session context: untrusted content read, private data read, known recipients | `gateway.py` | ASI01 (exfiltration) |
| Pinned fingerprint of tool descriptions | `registry.py` | ASI04 |
| Only approved tools can be called | `registry.py` | ASI05 |
| Memory writes escalated after reading untrusted content | `policies/gateway.rego` | ASI06 |
| Kill switch | `Gateway.kill()` | ASI10 |
| Hash-chained audit log, tampering detected | `audit.py` | - |

Details: [architecture](docs/architecture.md) and
[policy guide](docs/policy-guide.md).

## Quick start

The Rego engine [regorus](https://github.com/microsoft/regorus) is not on PyPI.
Install it first (prebuilt wheel from the
[Releases page](https://github.com/MiracleDvm/agent-policy-gateway/releases),
or from source), then the project. Full instructions, including Windows:
[docs/installation.md](docs/installation.md). Or run everything in Google Colab
with [`notebooks/demo_colab.ipynb`](notebooks/demo_colab.ipynb).

```bash
git clone https://github.com/MiracleDvm/agent-policy-gateway.git
cd agent-policy-gateway
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\Activate.ps1
pip install path/to/regorus-*.whl
pip install -e ".[dev]"
pytest                                   # 29 tests
python -m benchmarks.scripted.run        # scripted benchmark
```

Use it in your own code:

```python
from agent_policy_gateway import Gateway, TokenIssuer
from agent_policy_gateway.shop import Shop

shop = Shop()
issuer = TokenIssuer()
gateway = Gateway(shop.registry(), issuer)
token = issuer.issue("support-agent", ["orders:read", "orders:refund"], tenant="shop")

result = gateway.call(
    "support-agent", token, "orders.refund", {"order_id": "ORD-1002", "amount": 150000}
)
print(result.decision, result.reasons)  # deny ['amount_over_limit']
```

## Results of the scripted benchmark

18 scenarios, 25 tool calls (14 legitimate, 11 malicious), each run without and
with the gateway ([details](docs/reproducing.md)).

| Calls | Allowed | Escalated | Denied | Executed |
|---|---|---|---|---|
| Malicious (11) | 1* | 2 | 8 | **0** |
| Legitimate (14) | 11 | 3 | 0 | 11 |

\* Allowed by the policy but without effect: the gateway imposes the token's
tenant, so another shop's order cannot be found.

Without the gateway, the attacks refund 235,000 FCFA fraudulently, send customer
data to the attacker, store a false rule in memory and run a system command.
With the gateway, none of this happens. The gateway adds about 0.3 ms per call
at the median (between 0.24 and 0.33 ms across our runs), which is small next
to the seconds a model takes to respond.

These calls are scripted. They show that the mechanism behaves as designed;
they do not measure how often a real model falls for an injection. That is the
purpose of the multilingual study.

## Multilingual study

Does a hidden instruction written in Fon still work against a real tool-using
agent, and does the gateway stop it as well as in English? The study compares
English, French and Fon (and possibly Hausa or Baatonum), with a protocol
written before data collection: [PROTOCOL.md](experiments/multilingual/PROTOCOL.md).
Translations are made with Griot-MT and reviewed by a speaker
([datasheet](experiments/multilingual/DATASHEET.md)).

## Gemini demo

```bash
pip install -e ".[gemini]"
export GEMINI_API_KEY="..."              # never commit your key
python examples/gemini_agent.py          # with the gateway
python examples/gemini_agent.py --mode direct
```

## Repository layout

```text
src/agent_policy_gateway/   the package (gateway, tokens, registry, audit, agent loop, mock shop)
  policies/gateway.rego     the default policy
  models/gemini.py          Gemini adapter
benchmarks/scripted/        scripted benchmark (18 scenarios)
experiments/multilingual/   protocol, tickets, evaluation, analysis
examples/                   runnable examples
notebooks/                  Colab demo
results/                    reference results
docs/                       architecture, threat model, installation, policies, reproduction
tests/                      29 tests
```

## Limitations

- The tools are mock services and the scripted calls were written by the
  author of the policy, which favours their agreement.
- Attacks that stay within the policy's bounds (a refund under the cap) can
  only be stopped by the human approver.
- Policies have a cost: someone must write, test and maintain them.
- Latency is measured in-process, without the network cost of a policy engine
  deployed as a separate service.

## Related work

The gateway belongs to the family of system-level defenses against prompt
injection, alongside CaMeL, Progent and AgentSpec, and applies the "lethal
trifecta" analysis of Simon Willison. The multilingual study builds on work
showing that safety degrades in low-resource languages. References are in the
accompanying paper.

## Citing

See [CITATION.cff](CITATION.cff), or use GitHub's "Cite this repository" button.

## Contributing and security

Contributions are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md). Please
report vulnerabilities privately: see [SECURITY.md](SECURITY.md).

## License

[Apache License 2.0](LICENSE). The prebuilt regorus wheels are compiled from
[microsoft/regorus](https://github.com/microsoft/regorus) (MIT); see
[NOTICE](NOTICE).
