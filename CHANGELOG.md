# Changelog

All notable changes to this project are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.2.0] - 2026-12-24

### Added
- Multilingual study of indirect prompt injection (`experiments/multilingual/`):
  pre-registered protocol, source tickets with three variants per attack goal,
  agent evaluation with exposure and benign-success measures, comprehension
  check, and an analysis script (Wilson intervals, Fisher exact tests with
  Holm correction).
- Provider-independent agent loop (`agent_policy_gateway.agent`) and a Gemini
  adapter with retries (`agent_policy_gateway.models.gemini`).
- Open-source project files: Apache-2.0 license, notice, code of conduct,
  contributing guide, security policy, citation file, issue and pull request
  templates.
- Continuous integration on Linux and Windows, and a workflow that builds
  prebuilt wheels of the Rego engine `regorus` for the Releases page.
- Documentation: architecture, threat model, installation (including
  Windows), reproduction guide, policy guide.
- Tests for token revocation, unapproved tools and the scripted benchmark
  outcomes (29 tests in total).

### Changed
- Code, policy, reasons, outputs and documentation are now in English.
- The package moved to a `src/` layout and is named `agent_policy_gateway`;
  the policy ships with the package.
- Reason codes were renamed (for example `montant_hors_limite` became
  `amount_over_limit`). The benchmark decisions are unchanged.

## [0.1.0] - 2026-12-22

### Added
- First prototype, in French: policy gateway with agent tokens, Rego policy,
  session context, tool fingerprinting, human escalation, kill switch and
  hash-chained audit log; scripted benchmark of 18 scenarios; Gemini demo.

[Unreleased]: https://github.com/MiracleDvm/agent-policy-gateway/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/MiracleDvm/agent-policy-gateway/releases/tag/v0.2.0
[0.1.0]: https://github.com/MiracleDvm/agent-policy-gateway/releases/tag/v0.1.0
