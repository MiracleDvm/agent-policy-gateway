# Contributing

Thank you for your interest in agent-policy-gateway. This is a research
prototype: contributions that make it more correct, more reproducible or easier
to use are very welcome, and so are new attack scenarios and translations into
other African languages.

## Ground rules

- Be respectful. This project follows the [Code of Conduct](CODE_OF_CONDUCT.md).
- Do **not** report security vulnerabilities in public issues. See
  [SECURITY.md](SECURITY.md).
- Never commit secrets (API keys, tokens). Use environment variables such as
  `GEMINI_API_KEY`.

## Development setup

1. Install the Rego engine `regorus` (it is not on PyPI): see
   [docs/installation.md](docs/installation.md).
2. Install the project in editable mode with the development tools:

   ```bash
   pip install -e ".[dev]"
   ```

3. Check that everything passes before opening a pull request:

   ```bash
   ruff format --check .
   ruff check .
   pytest
   ```

## What we look for in a pull request

- One topic per pull request, with a clear description of the problem and of
  the change.
- Tests for any change in behaviour. A change to `policies/gateway.rego` must
  come with a test in `tests/test_gateway.py` and must not change the outcome
  of the scripted benchmark unless the pull request says so and explains why.
- Updated documentation when the behaviour or the interface changes, and an
  entry in [CHANGELOG.md](CHANGELOG.md) under "Unreleased".
- Commit messages in the [Conventional Commits](https://www.conventionalcommits.org/)
  style, for example `fix(policy): deny refunds with a negative amount`.

## Contributing translations

New languages are added to the multilingual study through the translation
notebook and a validation by a speaker of the language. Please read
[experiments/multilingual/DATASHEET.md](experiments/multilingual/DATASHEET.md)
first: every translated ticket must be checked by a person who speaks the
language, and the validation must be recorded in the translations file.

## License

By contributing, you agree that your contributions are licensed under the
[Apache License 2.0](LICENSE).
