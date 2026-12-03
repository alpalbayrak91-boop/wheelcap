# Contributing to WheelCap

Thanks for your interest in improving WheelCap. This project is a zero-dependency, fail-closed static analyzer, so
contributions are reviewed for correctness and for not weakening security bounds.

## Ground Rules

- Read and follow the [Code of Conduct](CODE_OF_CONDUCT.md) and the [Governance Policy](GOVERNANCE.md).
- **Security issues are not filed as public issues.** Use a private GitHub Security Advisory as described in
  [SECURITY.md](SECURITY.md).
- Keep the runtime **dependency-free** (Python standard library only, Python 3.10+).
- Do not weaken resource bounds (archive size, member count, de-obfuscation depth, binary section/symbol limits)
  without a documented security rationale in the pull request.
- WheelCap never imports, loads, or executes analyzed code; contributions must preserve that invariant.

## Development Setup

```bash
git clone https://github.com/alpalbayrak91-boop/wheelcap.git
cd wheelcap
python -m pip install -e .
```

## Running the Test Suite

Run the full deterministic suite exactly as CI does before opening a pull request:

```bash
python -W error::DeprecationWarning -m unittest discover -s tests -v
```

All tests must pass on Python 3.10, 3.11, and 3.12. New detection rules or parser changes need a test with a minimal
**synthetic** fixture (never real malware or live credentials).

## Pull Request Process

1. Fork the repository and create a topic branch from `main`.
2. Keep each pull request focused on one change; describe the motivation and any behavior or bound changes.
3. Update `README.md`, `SECURITY.md`, or docs when user-facing behavior changes.
4. Make sure CI is green. The maintainer reviews and merges via pull request only.

## Funding

Sponsorship information is published in [`funding.json`](funding.json) (amounts in USD) and linked from the GitHub
Sponsor button via `.github/FUNDING.yml`.

## License

By contributing, you agree that your contributions are licensed under the project's [MIT License](LICENSE).
