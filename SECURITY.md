# Security Policy

## Supported Versions

Security fixes are released for the latest major line only. Please upgrade to the newest release before reporting.

| Version | Supported          | Notes                                              |
| ------- | ------------------ | -------------------------------------------------- |
| 2.0.x   | :white_check_mark: | Current release line (v2.0.0, 2026-11-27)          |
| 0.2.x   | :x:                | Superseded by 2.0.x; upgrade recommended           |
| 0.1.x   | :x:                | Superseded; no further fixes                       |

## Scope and Fail-Closed Security Boundaries (WheelCap v2.0.0)

WheelCap statically analyzes untrusted Python source trees, `.whl` ZIP distributions, `.tar.gz` sdists, and compiled native extensions without ever importing, loading, or executing target code. All archive, binary, and AST parsers enforce strict resource caps and fail-closed rejection:

- **Archive traversal, link, and decompression safety:** Rejects `..` and absolute archive paths; flags ZIP and TAR symlinks/hardlinks fail-closed (`opaque_or_unscanned`, severity 4) while also scanning `.py` sdist link targets; enforces streaming TAR decompression (`mode="r|"`, `32 MiB` cap), `4,000` member cap, `4,096`-byte path/PAX header cap, and `2 MiB` single-file AST cap with streaming SHA-256 hashing.
- **Bounded static de-obfuscation (zero `eval`):** Resolves up to `12` nested layers of string concatenation, `"".join(...)`, `chr(...)` bit-ops, `bytes.fromhex(...)`, `base64` family decodes, `[::-1]` slice reversals, `codecs.decode(..., "rot_13")`, and single-assignment string bindings inside `getattr`, `__import__`, `importlib.import_module`, `globals()`, and `builtins` lookups (`4,096`-char string output cap, `256`-element join cap).
- **Bounds-checked native binary triage:** Pure-stdlib `struct` parsers inspect ELF32/64 (`.so`), PE32/PE32+ (`.pyd`/`.dll`), and Mach-O 32/64/Fat (`.dylib`) symbol and string tables with explicit bounds checks (`<= 1,024` sections, `<= 16,384` symbols), never invoking external disassemblers and safely handling truncated or malformed binaries.
- **PEP 427 `.dist-info/RECORD` & hook enforcement:** Detects `setup.py` `cmdclass` hooks, `pyproject.toml` `[build-system] backend-path` hijacks, executable `.pth` startup lines, phantom `.py`/`.pyc`/`.so`/`.pth` wheel files, unlisted wheel archive members, and SHA-256/byte-size mismatches against `.dist-info/RECORD`.
- **Parser & HTTP API hardening:** Raw bytes passed to `ast.parse(bytes)` (PEP 263 encodings honored), `RecursionError` fail-closed handling, `128 KiB` HTTP request limit, and `S_ISREG` FIFO/device skip in directory scans.

## Known Static Analysis Boundaries

- **Arbitrary runtime computation / encryption:** While WheelCap v2.0.0 resolves bounded constant-folding obfuscation up to depth `12`, payloads encrypted with external runtime keys (e.g., environment-derived AES keys or network-fetched stage-2 code) cannot be decrypted statically; however, the underlying decryption/network/exec primitives (`exec`, `compile`, `socket`, `ctypes`) remain visible and flagged.
- **Receipt & provenance authentication:** Offline RFC 6962 receipts (`authentication: "unauthenticated_integrity_checksum_only"`) provide deterministic Merkle integrity proofs, while `wrap_dsse_envelope` supports HMAC-SHA256 DSSEv1 authentication for local/CI pipelines. For public registry non-repudiation, sign emitted SLSA v1.0 / PEP 770 artifacts with Sigstore (`cosign` / `sigstore-python`).

## Reporting a Vulnerability

Please open a private GitHub Security Advisory at `https://github.com/alpalbayrak91-boop/wheelcap/security` with a minimal synthetic reproduction fixture (never include live credentials or active malware). Target initial triage is within 72 hours.
