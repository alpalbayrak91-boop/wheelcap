# Changelog

All notable changes to WheelCap are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Repository governance and community health documentation: `GOVERNANCE.md`, `CODE_OF_CONDUCT.md` (Contributor Covenant 2.1), `CONTRIBUTING.md`, `SECURITY.md` Supported Versions policy, `.github/FUNDING.yml`, and `CHANGELOG.md`.
- FLOSS/fund `funding.json` v1.0.0 manifest (all amounts in USD) with zero-dependency schema and provenance parity validator (PR #1).
- RFC 9110 strong-ETag `304 Not Modified` cache, byte-quota guard, and Lean 4 formal soundness theorems 21-25 (PR #2).
- PEP 658 detached metadata preflight, PEP 740 attestation provenance verifier, and Lean 4 formal soundness proofs `t26-t32` (PR #4).

### Changed
- Aligned `CITATION.cff` and `.zenodo.json` author affiliation and ORCID metadata (PR #5).
- Disabled automatic Vercel git deployments via `vercel.json` for this Python library and GitHub Action repository (PR #3).

## [2.0.0] - 2026-11-27

### Added
- Bounded static constant-folding reflection and obfuscation resolver (`wheelcap.deobfuscate`, zero `eval`, `MAX_FOLD_STEPS = 2048`) covering string concatenation, `join`, `map(chr, ...)`, XOR comprehensions, `fromhex`, base64/32/85 decoding, `rot_13`, slice reversal, and 1-level stage-2 AST unwrapping.
- Cross-platform pure-stdlib native binary symbol scanner (`wheelcap.native_scanner`) parsing ELF32/64 (`.so`), PE32/PE32+ (`.pyd`/`.dll`, including Delay-Load `DataDirectory[13]`), and Mach-O 32/64 + Universal Fat (`.dylib`) with PEP 3149 ABI stem matching.
- Install-hook (`setup.py` `cmdclass`, `pyproject.toml` `backend-path`), executable `.pth`, duplicate/non-canonical archive member shadowing, and PEP 427 `.dist-info/RECORD` fail-closed digest gates.
- PEP 770 / OWASP CycloneDX v1.6 SBOM, OASIS SARIF v2.1.0, SLSA v1.0 DSSEv1 provenance envelopes, and RFC 8785 JCS + RFC 6962 SHA-256 Merkle audit receipts.
- Machine-checked Lean 4 formal proof suite (`formal/WheelCapFormal.lean`, 29 constructive theorems under `lean --trust=0 -DwarningAsError=true`) and `WheelBench-60` benchmark (60 packages: 30 benign + 30 adversarial across 6 attack families).

## [0.2.0] - 2026-11-26

### Added
- SSRF-hardened, SHA-256-verified PyPI capability auditor (`wheelcap audit-pypi --top50`).
- Reproducible CC-BY-4.0 Top-50 PyPI capability metadata dataset (`datasets/pypi_top50_capabilities.json`, 50/50 packages, 2,971 files, offline RFC 6962 Merkle root), interactive GitHub Pages dataset explorer, and `GET /api/dataset` endpoint.

## [0.1.1] - 2026-11-26

### Security
- Stream-hashed archive members larger than 2 MiB with fail-closed `opaque_or_unscanned` findings.
- Switched Python AST parsing to raw bytes (`ast.parse(bytes)`) honoring PEP 263/BOM and failing closed on unparseable files.
- Added scanning for `.pyc`/`.pyo`, sdist symlinks/hardlinks, `.data/scripts` shebang scripts, and nested archives.
- Hardened streaming tar (`r|`) with bounded gzip decompression and 4096-byte path/PAX limits to prevent PAX decompression bombs.
- Added iterative dotted-name resolution, `RecursionError`-safe fail-closed exit code 2, duplicate-call diff counting, `S_ISREG` FIFO skipping, and `artifact_sha256` receipt binding.

## [0.1.0] - 2026-11-26

### Added
- Initial MIT release of WheelCap: zero-dependency Python 3.10+ static AST capability extractor (8 categories), version-to-version and source-to-wheel diff engine, PEP 770 CycloneDX 1.6 serializer, SARIF 2.1.0 reporter, offline RFC 6962 Merkle receipt verifier, and hardened WSGI server.

[Unreleased]: https://github.com/alpalbayrak91-boop/wheelcap/compare/v2.0.0...HEAD
[2.0.0]: https://github.com/alpalbayrak91-boop/wheelcap/compare/v0.2.0...v2.0.0
[0.2.0]: https://github.com/alpalbayrak91-boop/wheelcap/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/alpalbayrak91-boop/wheelcap/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/alpalbayrak91-boop/wheelcap/releases/tag/v0.1.0
