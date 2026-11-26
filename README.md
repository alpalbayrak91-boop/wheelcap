# WheelCap v0.1.0

Zero-dependency Pure Python 3.10+ static capability extractor, version/source-to-wheel diff engine, PEP 770 CycloneDX 1.6 metadata serializer, SARIF 2.1.0 reporter, and offline RFC 6962 Merkle receipt verifier.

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

## 8 Deterministic Capability Categories

1. `dunder_escape` (severity 5): `__subclasses__`, `__globals__`, `__builtins__`, `__mro__`, `__bases__`, `getattr`/`setattr` on dunder names.
2. `process_exec` (severity 4): `subprocess` (including aliased imports), `os.system`, `os.popen`, `os.exec*`, `os.spawn*`, `pty`, `multiprocessing`.
3. `dynamic_code` (severity 4): `eval`, `exec`, `compile`, `__import__`, `importlib.import_module`, `runpy`, and combined `base64` decode + dynamic execution chains.
4. `deserialization_ffi` (severity 3): `pickle`, `marshal`, `shelve`, `ctypes`, `cffi`, and `yaml.load` without `SafeLoader`.
5. `native_or_hook` (severity 3): `.pth` startup persistence files, compiled native extensions (`.so`, `.pyd`, `.dll`, `.dylib`), and `setup.py` `cmdclass` install hooks.
6. `network` (severity 2): `socket`, `urllib`, `http`, `requests`, `httpx`, `aiohttp`, `ftplib`, `smtplib`, `ssl`, `paramiko`, `websockets`, `asyncio`.
7. `env_secrets` (severity 2): `os.environ`, `os.getenv`, `keyring`, `getpass`, `netrc`, and credential path fragments (`.ssh/`, `.aws/`, `.pypirc`, `.netrc`).
8. `filesystem_write` (severity 1): `open(..., "w"/"a"/"x"/"+")`, `shutil`, `Path.write_*`, `os.remove`, `os.chmod`, `os.rename`.

## Security Boundaries

WheelCap never imports or executes scanned target code. Archive readers enforce strict fail-closed limits:
- Path-traversal (`..` / absolute paths) rejection on `.whl` ZIP and `.tar.gz` sdist archives
- Maximum `4,000` files per archive, `32 MiB` cumulative uncompressed size, and `2 MiB` single-file cap
- AST parser recursion guard and `128 KiB` HTTP API body limit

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

# 4. Run the zero-dependency WSGI live UI & REST API
wheelcap serve --port 8080
```

Exit codes for `wheelcap diff`:
- `0`: `CAPABILITY_CLEAN` (`NONE` or `LOW` risk)
- `2`: `CAPABILITY_ESCALATION` (`MEDIUM`, `HIGH`, or `CRITICAL` escalation / phantom `.pth` or injected file — blocks CI PR merge)

## Verification

Tested with `PYTHONPATH=src python3 -m unittest discover -s tests -v`: **15/15 tests PASS** (pure-math wheels, aliased imports, `base64+exec`, dunder escapes, `yaml.load` SafeLoader vs unsafe, zip-slip, zip-bomb, tar traversal, `.pth`/`.so`/`setup.py` `cmdclass`, Git-vs-wheel phantom file injection, PEP 770 CycloneDX 1.6, SARIF 2.1.0, RFC 6962 tamper detection, WSGI API, and CLI exit codes). Self-scan latency on 6 source files: ~39 ms.
