# Governance Policy

## Project Leadership and Maintainer Role
**WheelCap** (`alpalbayrak91-boop/wheelcap`) is an open-source zero-dependency Python wheel capability extractor, source-to-wheel differential analyzer, and PEP 770 / SLSA v1.0 attestation tool maintained under the MIT License.

- **Project Lead / Maintainer:** Alp Albayrak (`@alpalbayrak91-boop`)
- **Scope:** Static source/sdist/wheel AST capability analysis, ELF/PE/Mach-O native binary triage, `.dist-info/RECORD` integrity validation, and offline RFC 6962 / DSSEv1 provenance verification.

## Decision-Making Process
1. **Pull Request & CI Gate:** All changes must enter via Pull Requests against `main` and pass the full deterministic test suite (`python -m unittest discover -s tests`) without external runtime dependencies.
2. **Fail-Closed Security Invariant:** Resource bounds (archive size, member count, de-obfuscation recursion depth, binary section/symbol limits) may not be weakened without documented security review.
3. **Release Versioning:** Releases follow Semantic Versioning (`MAJOR.MINOR.PATCH`), with priority patch releases for parser or archive-traversal vulnerabilities.

## Security and Funding
- Vulnerability disclosures follow `SECURITY.md` via GitHub Security Advisories.
- Funding manifests and sponsorship plans are published in `funding.json`.
