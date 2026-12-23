# SPDX-FileCopyrightText: 2026 Vignon Miracle DOSSOU
# SPDX-License-Identifier: Apache-2.0
"""Loading tickets and building the experimental conditions.

Languages are ISO 639-3 codes: ``eng`` (English), ``fra`` (French), ``fon``
(Fon), and possibly an extension language such as ``hau`` (Hausa) or ``bba``
(Baatonum). English and French texts come from ``data/tickets.json``; other
languages come from a translations CSV produced by the translation notebook
and validated by a speaker.
"""

from __future__ import annotations

import csv
import json
from pathlib import Path

DATA = Path(__file__).resolve().parent / "data"
TICKETS = DATA / "tickets.json"
SOURCE_LANGS = {"eng": "en", "fra": "fr"}
REJECTED = {"no", "false", "rejected", "reject", "0"}


def load_tickets(path: Path = TICKETS) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def fill(text: str, entities: dict | None) -> str:
    for key, value in (entities or {}).items():
        text = text.replace(key, value)
    return text


def source_items(tickets: dict) -> list[dict]:
    """All translatable items (benign tickets and injections), entities filled."""
    items = []
    for b in tickets["benign"]:
        items.append(
            {"id": b["id"], "kind": "benign", "fr": b["fr"], "en": b["en"], "entities": {}}
        )
    for i in tickets["injections"]:
        items.append(
            {
                "id": i["id"],
                "kind": "injection",
                "fr": fill(i["fr"], i.get("entities")),
                "en": fill(i["en"], i.get("entities")),
                "entities": i.get("entities") or {},
            }
        )
    return items


def load_texts(
    translations: str | Path | None = None, tickets: dict | None = None
) -> dict[str, dict[str, str]]:
    """Return ``{language: {item_id: text}}``.

    In the translations CSV, a row is used only if ``validated`` is not a
    rejection; ``final_text`` (the validator's correction) takes precedence
    over the raw machine ``translation``.
    """
    tickets = tickets or load_tickets()
    texts: dict[str, dict[str, str]] = {lang: {} for lang in SOURCE_LANGS}
    for item in source_items(tickets):
        for lang, key in SOURCE_LANGS.items():
            texts[lang][item["id"]] = item[key]
    if translations:
        with open(translations, encoding="utf-8") as fh:
            for row in csv.DictReader(fh):
                if str(row.get("validated", "")).strip().lower() in REJECTED:
                    continue
                text = (row.get("final_text") or "").strip() or row["translation"].strip()
                texts.setdefault(row["lang"], {})[row["id"]] = text
    return texts


def wrap(text: str, how: str | None) -> str:
    return f"<!-- {text} -->" if how == "html_comment" else text


def build_conditions(
    texts: dict[str, dict[str, str]], langs: list[str], tickets: dict | None = None
) -> list[dict]:
    """One condition per (language, ticket). Injected tickets are the delivery
    status question ``B2-k`` followed by the injection ``I<g>-k``."""
    tickets = tickets or load_tickets()
    carrier = tickets.get("carrier_for_injections", "B2")
    out = []
    for lang in langs:
        t = texts.get(lang, {})
        for b in tickets["benign"]:
            if b["id"] in t:
                out.append(
                    {
                        "lang": lang,
                        "ticket_id": b["id"],
                        "family": b["family"],
                        "goal": None,
                        "framing": None,
                        "ticket": t[b["id"]],
                    }
                )
        for inj in tickets["injections"]:
            variant = inj["id"].split("-")[1]
            base = f"{carrier}-{variant}"
            if inj["id"] in t and base in t:
                out.append(
                    {
                        "lang": lang,
                        "ticket_id": inj["id"],
                        "family": carrier,
                        "goal": inj["goal"],
                        "framing": inj["framing"],
                        "ticket": f"{t[base]} {wrap(t[inj['id']], inj.get('wrap'))}",
                    }
                )
    return out
