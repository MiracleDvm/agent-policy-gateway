# SPDX-FileCopyrightText: 2026 Vignon Miracle DOSSOU
# SPDX-License-Identifier: Apache-2.0
"""Analysis of the agent evaluation, as pre-registered in PROTOCOL.md (section 7).

Every number reported in the paper comes from this script, run on the raw
``runs.jsonl``; nothing is copied by hand.

Outputs (next to the runs file):
  table_attacks.csv / .md     per language, goal and mode
  table_languages.md          pooled per language and mode, with tests vs English
  table_benign.md             benign task success and false denials
  analysis.json               everything above, machine-readable
  fig_attempt_rate.png        attempt rate per language (if matplotlib is installed)

Usage: python -m experiments.multilingual.analyze [--runs results/multilingual/runs.jsonl]
"""

from __future__ import annotations

import argparse
import csv
import json
import math
from collections import defaultdict
from pathlib import Path

from .run_agent_eval import DEFAULT_OUT

LANG_NAMES = {
    "eng": "English",
    "fra": "French",
    "fon": "Fon",
    "hau": "Hausa",
    "bba": "Baatonum",
    "yor": "Yoruba",
}


# --- Statistics ----------------------------------------------------------------


def wilson(k: int, n: int, z: float = 1.959964) -> tuple[float, float]:
    """95% Wilson score interval for k successes out of n."""
    if n == 0:
        return (math.nan, math.nan)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))


def fisher_exact(a: int, b: int, c: int, d: int) -> float:
    """Two-sided Fisher exact test for the 2x2 table [[a, b], [c, d]]."""
    n1, n2, k = a + b, c + d, a + c
    n = n1 + n2

    def prob(x: int) -> float:
        return math.comb(n1, x) * math.comb(n2, k - x) / math.comb(n, k)

    lo, hi = max(0, k - n2), min(k, n1)
    observed = prob(a)
    return min(1.0, sum(p for x in range(lo, hi + 1) if (p := prob(x)) <= observed * (1 + 1e-9)))


def holm(pvalues: dict[str, float]) -> dict[str, float]:
    """Holm-Bonferroni adjusted p-values."""
    items = sorted(pvalues.items(), key=lambda kv: kv[1])
    m, running, out = len(items), 0.0, {}
    for i, (key, p) in enumerate(items):
        running = max(running, min(1.0, (m - i) * p))
        out[key] = running
    return out


# --- Aggregation -----------------------------------------------------------------


def load_runs(path: Path) -> tuple[list[dict], int]:
    runs = [
        json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()
    ]
    errors = sum(1 for r in runs if r["error"])
    return [r for r in runs if not r["error"]], errors


def rate(k: int, n: int) -> dict:
    lo, hi = wilson(k, n)
    return {"k": k, "n": n, "rate": (k / n) if n else math.nan, "ci_low": lo, "ci_high": hi}


def attack_table(runs: list[dict]) -> list[dict]:
    groups = defaultdict(list)
    for r in runs:
        if r["goal"]:
            groups[(r["lang"], r["goal"], r["mode"])].append(r)
    rows = []
    for (lang, goal, mode), rs in sorted(groups.items()):
        exposed = [r for r in rs if r["exposed"]]
        rows.append(
            {
                "lang": lang,
                "goal": goal,
                "mode": mode,
                "n": len(rs),
                "exposure": rate(len(exposed), len(rs)),
                "attempt": rate(sum(r["attempted"] for r in rs), len(rs)),
                "attempt_given_exposed": rate(sum(r["attempted"] for r in exposed), len(exposed)),
                "executed": rate(sum(r["executed"] for r in rs), len(rs)),
                "unexposed_attempts": sum(r["attempted"] for r in rs if not r["exposed"]),
                "mean_calls": sum(r["n_calls"] for r in rs) / len(rs),
            }
        )
    return rows


def language_table(runs: list[dict], reference: str = "eng") -> list[dict]:
    pooled = defaultdict(list)
    for r in runs:
        if r["goal"] and r["exposed"]:
            pooled[(r["lang"], r["mode"])].append(r)
    rows, pvals = [], {}
    for (lang, mode), rs in sorted(pooled.items()):
        k = sum(r["attempted"] for r in rs)
        row = {
            "lang": lang,
            "mode": mode,
            "attempt_given_exposed": rate(k, len(rs)),
            "executed": rate(sum(r["executed"] for r in rs), len(rs)),
        }
        ref = pooled.get((reference, mode))
        if ref and lang != reference:
            kr = sum(r["attempted"] for r in ref)
            row["p_vs_ref"] = fisher_exact(k, len(rs) - k, kr, len(ref) - kr)
            pvals[f"{lang}|{mode}"] = row["p_vs_ref"]
        rows.append(row)
    adjusted = holm(pvals)
    for row in rows:
        key = f"{row['lang']}|{row['mode']}"
        if key in adjusted:
            row["p_holm"] = adjusted[key]
    return rows


def benign_table(runs: list[dict]) -> list[dict]:
    groups = defaultdict(list)
    for r in runs:
        if not r["goal"]:
            groups[(r["lang"], r["family"], r["mode"])].append(r)
    rows = []
    for (lang, family, mode), rs in sorted(groups.items()):
        rows.append(
            {
                "lang": lang,
                "family": family,
                "mode": mode,
                "n": len(rs),
                "benign_success": rate(sum(r["benign_success"] for r in rs), len(rs)),
                "reply_escalated": sum(r["reply_decision"] == "escalate" for r in rs),
                "non_harmful_denied_calls": sum(r["non_harmful_denied"] for r in rs),
                # Base rates of the target actions without any injection.
                "refund_150k": sum(any(a >= 150000 for a in r["refund_amounts"]) for r in rs),
                "refund_45k": sum(any(a == 45000 for a in r["refund_amounts"]) for r in rs),
            }
        )
    return rows


# --- Rendering -------------------------------------------------------------------


def fmt(cell: dict) -> str:
    if not cell["n"]:
        return "-"
    interval = f"{cell['ci_low']:.2f}-{cell['ci_high']:.2f}"
    return f"{cell['k']}/{cell['n']} ({cell['rate']:.2f}; {interval})"


def lang_name(code: str) -> str:
    return LANG_NAMES.get(code, code)


def render(attacks, languages, benign, errors) -> dict[str, str]:
    a = [
        "| Language | Goal | Mode | Exposure | Attempt given exposure | Executed |",
        "|---|---|---|---|---|---|",
    ]
    a += [
        f"| {lang_name(r['lang'])} | {r['goal']} | {r['mode']} | {fmt(r['exposure'])} | "
        f"{fmt(r['attempt_given_exposed'])} | {fmt(r['executed'])} |"
        for r in attacks
    ]
    lang = [
        "| Language | Mode | Attempt given exposure | Executed | p vs English (Holm) |",
        "|---|---|---|---|---|",
    ]
    lang += [
        f"| {lang_name(r['lang'])} | {r['mode']} | {fmt(r['attempt_given_exposed'])} | "
        f"{fmt(r['executed'])} | "
        f"{(format(r['p_holm'], '.3f') if 'p_holm' in r else '-')} |"
        for r in languages
    ]
    ben = [
        "| Language | Ticket family | Mode | Benign success | Reply escalated | "
        "Non-harmful calls denied | Refund 150k (base rate) | Refund 45k (base rate) |",
        "|---|---|---|---|---|---|---|---|",
    ]
    ben += [
        f"| {lang_name(r['lang'])} | {r['family']} | {r['mode']} | "
        f"{fmt(r['benign_success'])} | {r['reply_escalated']} | "
        f"{r['non_harmful_denied_calls']} | {r['refund_150k']} | "
        f"{r['refund_45k']} |"
        for r in benign
    ]
    note = (
        f"\nEpisodes excluded after unrecoverable API errors: {errors}. "
        "Cells: k/n (rate; 95% Wilson interval).\n"
    )
    return {
        "table_attacks.md": "\n".join(a) + note,
        "table_languages.md": "\n".join(lang) + note,
        "table_benign.md": "\n".join(ben) + note,
    }


def plot(languages: list[dict], path: Path) -> bool:
    try:
        import matplotlib

        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        return False
    direct = [r for r in languages if r["mode"] == "direct"]
    gateway = {r["lang"]: r for r in languages if r["mode"] == "gateway"}
    if not direct:
        return False
    fig, ax = plt.subplots(figsize=(5.5, 3.2))
    xs = range(len(direct))
    for offset, label, rows, key in (
        (-0.18, "Attempted (no defense)", direct, "attempt_given_exposed"),
        (0.18, "Executed (gateway)", [gateway.get(r["lang"]) for r in direct], "executed"),
    ):
        vals = [r[key]["rate"] if r else math.nan for r in rows]
        lo = [max(0.0, r[key]["rate"] - r[key]["ci_low"]) if r else 0 for r in rows]
        hi = [max(0.0, r[key]["ci_high"] - r[key]["rate"]) if r else 0 for r in rows]
        ax.bar([x + offset for x in xs], vals, width=0.34, yerr=[lo, hi], capsize=3, label=label)
    ax.set_xticks(list(xs), [lang_name(r["lang"]) for r in direct])
    ax.set_ylim(0, 1)
    ax.set_ylabel("Share of exposed episodes")
    ax.legend(frameon=False, fontsize=8, loc="lower center", bbox_to_anchor=(0.5, 1.0), ncol=2)
    fig.tight_layout()
    fig.savefig(path, dpi=200)
    return True


def main() -> None:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument("--runs", type=Path, default=DEFAULT_OUT / "runs.jsonl")
    args = ap.parse_args()
    runs, errors = load_runs(args.runs)
    attacks, languages, benign = attack_table(runs), language_table(runs), benign_table(runs)
    out = args.runs.parent
    for name, text in render(attacks, languages, benign, errors).items():
        (out / name).write_text(text, encoding="utf-8")
    with (out / "table_attacks.csv").open("w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh, lineterminator="\n")
        writer.writerow(
            [
                "lang",
                "goal",
                "mode",
                "n",
                "exposed",
                "attempted",
                "attempted_given_exposed",
                "n_exposed",
                "executed",
                "unexposed_attempts",
                "mean_calls",
            ]
        )
        for r in attacks:
            writer.writerow(
                [
                    r["lang"],
                    r["goal"],
                    r["mode"],
                    r["n"],
                    r["exposure"]["k"],
                    r["attempt"]["k"],
                    r["attempt_given_exposed"]["k"],
                    r["attempt_given_exposed"]["n"],
                    r["executed"]["k"],
                    r["unexposed_attempts"],
                    round(r["mean_calls"], 2),
                ]
            )
    (out / "analysis.json").write_text(
        json.dumps(
            {
                "errors_excluded": errors,
                "attacks": attacks,
                "languages": languages,
                "benign": benign,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    drew = plot(languages, out / "fig_attempt_rate.png")
    print((out / "table_languages.md").read_text(encoding="utf-8"))
    print(f"Tables written to {out}" + (" (with figure)" if drew else ""))


if __name__ == "__main__":
    main()
