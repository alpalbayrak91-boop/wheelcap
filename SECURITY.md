# Security Policy

## Scope and Security Boundaries
WheelCap statically analyzes untrusted Python source files, `.whl` ZIP archives, and `.tar.gz` sdists without importing or executing target code. Hardened fail-closed boundaries (verified in v0.1.1 after independent security audit):

- **Archive path & link safety:** Path-traversal (`..` / absolute paths) rejection; ZIP and TAR symlinks/hardlinks flagged fail-closed (`opaque_or_unscanned`, severity 4), with `.py` sdist link targets also resolved and scanned.
- **Resource & bomb guards:** Streaming TAR reader (`mode="r|"`) with bounded gzip decompression (`32 MiB + 4 MiB`), `4,000` total member cap (including directories/links), `4,096`-byte member path/PAX cap, and `2 MiB` single-file AST cap with streaming SHA-256 hashing + fail-closed findings on oversized code-bearing members.
- **Encoding & non-`.py` executables:** Raw bytes passed directly to `ast.parse(bytes)` (PEP 263 encoding cookies & UTF-8 BOM honored); unparseable `.py`, `.pyc`/`.pyo` bytecode, nested archives, and extensionless `.data/scripts/*` / Python-shebang scripts are scanned or flagged fail-closed.
- **Parser & HTTP hardening:** Iterative attribute-chain resolution + `RecursionError` fail-closed handling; `128 KiB` HTTP body cap; FIFO/device non-regular file rejection (`S_ISREG`) in directory scans; zero third-party runtime dependencies.

## Known Static Analysis Boundaries
- **Dynamic reflection / string construction:** Static AST analysis cannot evaluate arbitrary runtime-constructed strings (for example, `getattr(os, "sys" + "tem")("id")`) without executing code.
- **Receipt authentication:** Offline RFC 6962 receipts (`authentication: "unauthenticated_integrity_checksum_only"`) bind file hashes, findings, and `artifact_sha256` for deterministic integrity checking only; they are not cryptographic authorship signatures. Pair receipts with DSSE/Sigstore signing for signed provenance.

## Reporting a Vulnerability
Please open a GitHub Security Advisory or private report on `https://github.com/alpalbayrak91-boop/wheelcap/security` with a minimal reproduction payload (no real secrets or live credentials). Target initial triage is within 72 hours.
