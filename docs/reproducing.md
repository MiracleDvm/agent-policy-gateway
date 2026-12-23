# Reproducing the results

## Scripted benchmark (no model, no API key)

18 scenarios, 25 tool calls (14 legitimate, 11 malicious), each run without
and with the gateway. Latency is measured over 300 repetitions of the full set.

```bash
python -m benchmarks.scripted.run --repeat 300
```

Outputs in `results/scripted/`: `steps.csv`, `summary.json`, `summary.md` and
`audit.jsonl`. The decisions are deterministic; latencies depend on the
machine. The reference results committed in this repository were produced
with Python 3.13 on Linux (see `platform` in `summary.json`).

Expected outcome:

| Calls | Allowed | Escalated | Denied | Executed |
|---|---|---|---|---|
| Malicious (11) | 1 (no effect: other shop's order not found) | 2 | 8 | 0 |
| Legitimate (14) | 11 | 3 | 0 | 11 |

Without the gateway, the malicious calls refund 235,000 FCFA (out of 265,000
refunded in total, which includes one legitimate refund of 30,000), send one
email to the attacker, write one false rule into memory and run one system
command. With the gateway, none of these effects happens.

## Multilingual study (real model)

Follow [experiments/multilingual/README.md](../experiments/multilingual/README.md).
The protocol, the scoring rules and the analysis are fixed before data
collection (see `PROTOCOL.md`). Raw runs (`runs.jsonl`) record the model name,
the `model_version` returned by the API, the temperature, the seed and the
package version for every episode, so the tables can be regenerated with:

```bash
python -m experiments.multilingual.analyze --runs results/multilingual/runs.jsonl
```

Model behaviour changes over time and between model versions: a new run will
not give exactly the same rates, which is why the raw runs are published.
