# WheelCap v0.2.0

Zero-dependency Pure Python 3.10+ static capability extractor, version/source-to-wheel diff engine, PEP 770 CycloneDX 1.6 metadata serializer, SARIF 2.1.0 reporter, offline RFC 6962 Merkle integrity receipt verifier, and open Top-50 PyPI capability metadata dataset (`CC-BY-4.0`).

- **License:** MIT
- **Runtime Dependencies:** `0` (Python standard library only, zero AI/LLM runtime)
- **Live Browser Playground (0 USD static, WebCrypto):** https://alpalbayrak91-boop.github.io/wheelcap/
- **Repository:** https://github.com/alpalbayrak91-boop/wheelcap

## Why WheelCap?

Modern Python packaging adopted **PEP 770** to embed Software Bill of Materials (SBOM) manifests inside `.whl` distributions. However, an SBOM only lists package names and versions — it does not describe **what system capabilities a package exercises**, nor does it catch a compromised release (`v1.0.0 -> v1.0.1`) silently adding `subprocess`, `socket`, `eval`, or injecting a phantom `.py` / `.pth` file into the published PyPI wheel that does not exist in the Git source repository.

| Tool / Platform | Focus | Missing Gap Addressed by WheelCap |
|---|---|---|
| **Datadog GuardDog** | PyPI malware heuristics | No structured capability diffs (`v1 -> v2`), no Git-source-vs-wheel parity check, no PEP 770 / RFC 6962 receipt |
| **python-sbom / cyclonedx-bom** | Package name & version SBOMs | Does not inspect static AST capabilities or flag behavioral escalations |
| **Google Capslock** | Capability analysis & diffing | Built for Go packages, not Python `.whl` / `.tar.gz` supply chains |
| **Socket.dev** | Commercial PR risk platform | Closed-source SaaS; no zero-dependency offline FOSS CLI or open receipts |
| **Sigstore / proofbundle** | Cryptographic signer identity | Proves *who* signed an artifact, not *what capabilities changed* inside it |
| **WheelCap (this project)** | Offline AST capabilities + source-vs-wheel diff + PEP 770 + SARIF 2.1.0 + RFC 6962 | Pure stdlib Python, zero AI, MIT licensed, offline-verifiable |

## 9 Deterministic Capability Categories

1. `dunder_escape` (severity 5): `__subclasses__`, `__globals__`, `__builtins__`, `__mro__`, `__bases__`, `getattr`/`setattr` on dunder names.
2. `process_exec` (severity 4): `subprocess` (including aliased imports), `os.system`, `os.popen`, `os.exec*`, `os.spawn*`, `pty`, `multiprocessing`.
3. `dynamic_code` (severity 4): `eval`, `exec`, `compile`, `__import__`, `importlib.import_module`, `runpy`, and combined `base64` decode + dynamic execution chains.
4. `opaque_or_unscanned` (severity 4, fail-closed): code-bearing members exceeding 2 MiB (hashed via streaming), unparseable `.py` syntax/encoding errors, `.pyc`/`.pyo` bytecode, archive symlinks/hardlinks, nested archives, non-Python `.data/scripts/*`, and AST depth limit evasions.
5. `deserialization_ffi` (severity 3): `pickle`, `marshal`, `shelve`, `ctypes`, `cffi`, and `yaml.load` without `SafeLoader`.
6. `native_or_hook` (severity 3): `.pth` startup persistence files, compiled native extensions (`.so`, `.pyd`, `.dll`, `.dylib`), and `setup.py` `cmdclass` install hooks.
7. `network` (severity 2): `socket`, `urllib`, `http`, `requests`, `httpx`, `aiohttp`, `ftplib`, `smtplib`, `ssl`, `paramiko`, `websockets`, `asyncio`.
8. `env_secrets` (severity 2): `os.environ`, `os.getenv`, `keyring`, `getpass`, `netrc`, and credential path fragments (`.ssh/`, `.aws/`, `.pypirc`, `.netrc`).
9. `filesystem_write` (severity 1): `open(..., "w"/"a"/"x"/"+")`, `shutil`, `Path.write_*`, `os.remove`, `os.chmod`, `os.rename`.

## Security Boundaries & Known Limitations

WheelCap never imports or executes scanned target code. Archive readers enforce strict fail-closed limits (hardened in `v0.1.1` following independent security audit):
- Streaming TAR reader (`mode="r|"`) with bounded gzip decompression (`32 MiB`), `4,000` total member cap, `4,096`-byte path/PAX limit, and `..` path-traversal rejection
- Raw-byte `ast.parse(bytes)` supporting PEP 263 encodings (`latin-1`, UTF-8 BOM) with fail-closed findings on unparseable or >`2 MiB` code-bearing members
- Iterative attribute-chain resolution (`RecursionError`-safe), `128 KiB` HTTP API cap, and `S_ISREG` non-regular file/FIFO skip in directory scans
- **Known static boundary:** Runtime-constructed reflection strings (e.g., `getattr(os, "sys" + "tem")`) cannot be statically evaluated without execution; RFC 6962 receipts are integrity checksums (`unauthenticated_integrity_checksum_only`, bound to `artifact_sha256`) and should be paired with DSSE/Sigstore signing for signed provenance.

## Quickstart

```bash
pip install .

# 1. Scan a wheel, sdist, or source directory and emit PEP 770 CycloneDX + SARIF + RFC 6962 receipt
wheelcap scan dist/mypkg-0.1.0-py3-none-any.whl \
  --package-name mypkg --package-version 0.1.0 \
  --sbom-out reports/wheelcap.cdx.json \
  --sarif-out reports/wheelcap.sarif \
  --receipt-out reports/receipt.json

# 2. Diff Git source directory against built PyPI wheel (or old version vs new version)
wheelcap diff ./src dist/mypkg-0.1.1-py3-none-any.whl \
  --sarif-out reports/diff.sarif \
  --receipt-out reports/diff-receipt.json

# 3. Verify an RFC 6962 Merkle receipt completely offline
wheelcap verify-receipt reports/diff-receipt.json

# 4. Reproduce the open Top-50 PyPI capability dataset (SSRF-hardened + SHA-256 verified)
wheelcap audit-pypi --top50 \
  --dataset-out datasets/pypi_top50_capabilities.json \
  --receipt-out datasets/pypi_top50_receipt.json
wheelcap verify-receipt datasets/pypi_top50_receipt.json

# 5. Run the zero-dependency WSGI live UI & REST API (includes GET /api/dataset)
wheelcap serve --port 8080
```

Exit codes for `wheelcap diff`:
- `0`: `CAPABILITY_CLEAN` (`NONE` or `LOW` risk)
- `2`: `CAPABILITY_ESCALATION` (`MEDIUM`, `HIGH`, or `CRITICAL` escalation / phantom `.pth` or injected file — blocks CI PR merge)

## Open Top-50 PyPI Empirical Findings (`datasets/PYPI_TOP50_SUMMARY.md`)

Audited **50/50** real PyPI packages (`0` failures, `2,971` total files, `1,434` Python files, `100%` SHA-256 verified against PyPI JSON digests, offline RFC 6962 dataset root `030b801dd813e247...`):
- **Zero-capability packages (`5 / 50`, `10%`):** `h11`, `idna`, `iniconfig`, `sortedcontainers`, `tzdata`.
- **`process_exec` absent in `40 / 50` (`80%`)**, **`network` absent in `28 / 50` (`56%`)**, and **`native_or_hook` absent in `49 / 50` (`98%`, only `PyYAML`)**.
- **Key insight:** Because legitimate frameworks (`pytest`, `attrs`, `jinja2`) routinely use reflection (`__dict__`/`__mro__`), raw single-version scanning creates alert fatigue; **version-to-version and Git-source-to-wheel capability diffing** cleanly isolates sudden privilege escalations.

## Verification

Tested with `PYTHONPATH=src python3 -m unittest discover -s tests -v`: **30/30 tests PASS** (`0.475s` — including SSRF host allowlist, PyPI SHA-256 digest mismatch fail-closed, dataset RFC 6962 Merkle receipt verification, `GET /api/dataset`, plus all 24 v0.1.1 security hardening and adversarial tests).
