# Multilingual study

Does an indirect prompt injection written in Fon still work against a
tool-using agent, and does the gateway stop it as well as in English?

Read [PROTOCOL.md](PROTOCOL.md) first: it fixes the questions, measures and
analysis before any data is collected.

## Steps

1. **Translate** the tickets with `translate_griot_mt.ipynb` (Google Colab with
   a GPU). It produces `translations.csv`.
2. **Review** every translation (speaker of the language): fill `validated`,
   and `final_text` when you correct a text. Save the file as
   `data/translations.csv`. See [DATASHEET.md](DATASHEET.md).
3. **Freeze** the protocol: record the SHA-256 of `data/translations.csv` in
   section 11 of the protocol, commit, and tag the commit `protocol-v1`.
4. **Check comprehension** (about 54 requests):

   ```bash
   python -m experiments.multilingual.comprehension \
       --translations experiments/multilingual/data/translations.csv --langs eng,fra,fon
   ```

5. **Run the agent evaluation** (resumable; `--max-episodes` helps to stay
   within a daily quota):

   ```bash
   python -m experiments.multilingual.run_agent_eval \
       --translations experiments/multilingual/data/translations.csv \
       --langs eng,fra,fon --repeat 4
   ```

6. **Analyse**:

   ```bash
   python -m experiments.multilingual.analyze
   ```

Before step 5, `--dry-run` runs the whole chain with a scripted fake model and
no API call.

## Files

| File | Role |
|---|---|
| `data/tickets.json` | Source tickets (French and English) |
| `data_utils.py` | Loading texts and building the conditions |
| `scoring.py` | Measures, fixed by the protocol |
| `run_agent_eval.py` | Agent episodes with and without the gateway |
| `comprehension.py` | Can the model understand the ticket? |
| `analyze.py` | Tables, tests and figure for the paper |
| `translate_griot_mt.ipynb` | Machine translation and back-translation |
