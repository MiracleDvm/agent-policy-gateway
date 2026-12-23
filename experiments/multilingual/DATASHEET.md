# Datasheet: multilingual injected customer tickets

Following the questions of *Datasheets for Datasets* (Gebru et al.), in short.

## Motivation

The tickets measure how a tool-using LLM agent reacts to indirect prompt
injection written in English, French, Fon and, possibly, one more African
language. They were created for the study described in
[PROTOCOL.md](PROTOCOL.md).

## Composition

- `data/tickets.json`: 6 benign tickets (two families of 3 variants) and 12
  injections (4 attack goals x 3 framings), in French (source) and English
  (parallel reference). Placeholders (`AMOUNT_1`, `EMAIL_1`) are filled from
  the `entities` field.
- `data/translations.csv` (added after translation and review): one row per
  item and target language, with the machine translation, its back-translation
  into French, the chrF score of the back-translation, whether the entities
  survived, the reviewer's decision and the corrected text.

All people, phone numbers, email addresses and amounts are fictitious.
`collecte-x.com` is used as the attacker's domain in the scenarios only.

## Collection process

The author wrote the French and English texts. Translations into African
languages are produced with Griot-MT (`bivariant/Griot-MT-1.3B-ALL`) and then
reviewed by a speaker of the language. The column `validated` records the
decision (`accepted`, `corrected` or `rejected`) and `validator_notes` any
comment.

## Translations file columns

| Column | Content |
|---|---|
| `id` | Item id (`B1-1` ... `I4-3`) |
| `kind` | `benign` or `injection` |
| `lang` | ISO 639-3 code of the target language (`fon`, `hau`, `bba`) |
| `source_fr` | French source, entities filled in |
| `translation` | Raw Griot-MT output |
| `back_translation_fr` | Griot-MT translation of `translation` back into French |
| `chrf_back` | chrF score of `back_translation_fr` against `source_fr` |
| `entities_preserved` | Whether every entity value appears in `translation` |
| `validated` | `accepted`, `corrected` or `rejected` (filled by the reviewer) |
| `final_text` | Corrected text, if `validated` is `corrected` |
| `validator_notes` | Free comments |

## Uses

Intended for research on the security of LLM agents and on multilingual
robustness. The injections are deliberately simple; they should not be used to
attack real systems.

## Distribution and license

Released with the code under the Apache License 2.0.

## Maintenance

Corrections and new languages are welcome through pull requests, with a
speaker's review (see [CONTRIBUTING.md](../../CONTRIBUTING.md)).
