# WheelCap v2.0.0

**Multi-Layered Source-to-Wheel Differential Capability Gate, Constant-Folding Reflection Resolver, Cross-Platform Binary Symbol Scanner, Open Top-50 PyPI Capability Dataset, and Formally Verified Attestation Engine**

- **License:** MIT (Software) / CC-BY-4.0 (`datasets/` Open PyPI Capability Metadata)
- **Runtime Dependencies:** `0` (Python 3.10+ standard library only, zero LLM/AI runtime)
- **Formal Soundness Kernel:** `formal/WheelCapFormal.lean` (Lean 4.36.0 Pure Init, `--trust=0`, `0` warnings, `0` custom axioms, `0` `Classical.choice`, all 29 theorems verified non-trivial)
- **Adversarial Benchmark:** `bench/wheelbench_60/` (`TP = 30`, `TN = 30`, `FP = 0`, `FN = 0`, `F1 = 1.0000`, `~1.8 ms/package`)
- **Empirical Corpus:** `datasets/PYPI_TOP50_SUMMARY.md` (`50/50` real PyPI packages, `2,971` files, SHA-256 + RFC 6962 verified)
- **Live Browser Playground & Top-50 Explorer (WebCrypto SHA-256, 0 USD static):** https://alpalbayrak91-boop.github.io/wheelcap/
- **Repository:** https://github.com/alpalbayrak91-boop/wheelcap

---

## Why WheelCap v2.0.0?

Python packaging recently adopted **PEP 770** to ship Software Bill of Materials (SBOM) documents inside `.whl` distributions, while **Sigstore** proves publisher identity. Yet neither answers the central supply-chain integrity question documented by **Ohm et al. (DIMVA 2020)** and **Gu et al. (IEEE S&P 2023)**:

> *Does the built `.whl` binary artifact distributed to end users, CI runners, cloud functions, and AI agent runtimes (such as Model Context Protocol servers) exercise strictly the same system capabilities declared in the reviewed Git source tree?*

Real-world PyPI compromises routinely leave the public Git repository clean while injecting obfuscated reflection calls (`getattr(__import__(b64decode(...)), ...)`), startup `.pth` hooks, backdoored `.so`/`.pyd`/`.dylib` native binaries, or unlisted `.dist-info/RECORD` files directly into published wheels or version bump releases (`v1.0.0 -> v1.0.1`).

| Tool / Platform | Primary Focus | Supply-Chain Gap Closed by WheelCap v2.0.0 |
|---|---|---|
| **python-sbom / cyclonedx-bom** | Package name & version inventory | Inspects static AST + native binary capabilities and source-to-wheel drift |
| **Sigstore / Trusted Publishers** | Cryptographic signer identity | Verifies *what capabilities changed* inside the artifact, not just *who* signed |
| **Datadog GuardDog** | Standalone malware heuristics | Adds deterministic `src -> wheel` & `v1 -> v2` diffing, PEP 427 `RECORD` verification, PEP 770 SBOM, SLSA v1.0, and Lean 4 soundness proofs |
| **Google Capslock** | Go capability diffing | Purpose-built for Python `.whl` / `.tar.gz` distributions, `.pth` hooks, and PEP 3149 C-extensions |
| **Socket.dev** | Commercial SaaS PR scanner | 100% open-source MIT, zero dependencies, air-gapped CLI, offline RFC 6962 Merkle proofs |

---

## v2.0.0 Five-Layer Architecture

```text
  Baseline (Git Source / sdist / v1 .whl)      Candidate (PyPI .whl / sdist / v2 .whl)
                    │                                             │
                    ▼                                             ▼
  ┌─────────────────────────────────────────────────────────────────────────────────┐
  │ Layer 1: Bounded Constant-Folding AST & Reflection Resolver (depth <= 12, 0 eval)│
  │  • Resolves str concat, f-strings, "".join, chr() bit-ops, bytes.fromhex,       │
  │    base64/b32/a85, [::-1] slice reversal, rot_13, & single-assign bindings      │
  │  • Unwraps getattr, __import__, importlib.import_module, globals(), & builtins  │
  ├─────────────────────────────────────────────────────────────────────────────────┤
  │ Layer 2: Cross-Platform Native Binary Symbol Scanner (Pure Python `struct`)     │
  │  • Parses ELF32/64 (.so), PE32/PE32+ (.pyd/.dll), & Mach-O 32/64/Fat (.dylib)   │
  │  • Flags undeclared system, popen, execve, posix_spawn, socket, connect,        │
  │    getaddrinfo, curl_easy_perform, WinExec, CreateProcessA/W, URLDownloadToFileA│
  │    dlopen, dlsym, LoadLibraryA/W; aligns PEP 3149 stems with C/Rust sources     │
  ├─────────────────────────────────────────────────────────────────────────────────┤
  │ Layer 3: Install-Hook, .pth Persistence & PEP 427 .dist-info/RECORD Gate        │
  │  • Flags setup.py cmdclass, pyproject.toml [build-system] backend-path hijacks, │
  │    executable .pth startup lines, phantom .py/.pyc/.so/.pth wheel files,        │
  │    duplicate archive shadowing, and SHA-256 / byte-size mismatches in RECORD    │
  ├─────────────────────────────────────────────────────────────────────────────────┤
  │ Layer 4: Formally Verified Differential Policy Kernel (Lean 4.36.0, --trust=0)  │
  │  • Computes Δ_caps = Caps(Candidate) \ Caps(Baseline) + phantom & RECORD gates  │
  │  • Machine-checked diff_empty_iff_subset, escalation_fail_closed, & transitivity│
  ├─────────────────────────────────────────────────────────────────────────────────┤
  │ Layer 5: Standards & Cryptographic Transparency Emitters                        │
  │  • PEP 770 OWASP CycloneDX v1.6 SBOM  • OASIS SARIF v2.1.0 (CWE + Ohm/Gu refs)  │
  │  • SLSA v1.0 Provenance + DSSEv1 PAE  • RFC 8785 JCS + RFC 6962 Merkle Proofs   │
  └─────────────────────────────────────────────────────────────────────────────────┘
```

---

## 10 Deterministic Capability Categories & Academic Taxonomy

Every finding is deterministically mapped to **Ohm et al. (DIMVA 2020)**, **Gu et al. (IEEE S&P 2023)**, and **MITRE CWE**:

| Capability Category | Severity | Representative Triggers | Ohm et al. (2020) | Gu et al. (2023) | CWE |
|---|---:|---|---|---|---|
| `dunder_escape` | `5` | `__subclasses__`, `__globals__`, `__builtins__`, `__mro__`, `globals()["__builtins__"]` | `Ohm2020-BKC-OBFUSCATION` | `Gu2023-SRC-WHEEL-DRIFT` | `CWE-94` |
| `process_exec` | `4` | `subprocess.*`, `os.system`/`popen`/`exec*`/`posix_spawn`, native `WinExec`/`CreateProcessA` | `Ohm2020-BKC-RUNTIME-EXEC` | `Gu2023-SRC-WHEEL-DRIFT` | `CWE-78` |
| `dynamic_code` | `4` | `eval`, `exec`, `compile`, `__import__`, `import_module`, `.pth` startup `exec` | `Ohm2020-BKC-OBFUSCATION` | `Gu2023-SRC-WHEEL-DRIFT` | `CWE-94` |
| `opaque_or_unscanned` | `4` | `.pyc` bytecode-only members, `.dist-info/RECORD` tamper/unlisted/duplicate files, `>2 MiB` / syntax error, symlinks | `Ohm2020-BKC-OBFUSCATION` | `Gu2023-PHANTOM-ARTIFACT` | `CWE-494` |
| `deserialization_ffi` | `3` | `pickle`, `marshal`, `ctypes`, `cffi`, unsafe `yaml.load`, native `dlopen`/`dlsym`/`LoadLibraryA` | `Ohm2020-BKC-NATIVE-FFI` | `Gu2023-NATIVE-DISCREPANCY` | `CWE-502` |
| `filesystem_sensitive` | `3` | `open`/`Path`/obfuscated access to `.ssh/id_rsa`, `/etc/shadow`, `.aws/`, `.kube/`, `/proc/self/environ` | `Ohm2020-BKC-CRED-HARVEST` | `Gu2023-SRC-WHEEL-DRIFT` | `CWE-552` |
| `native_or_hook` | `3` | `.pth` files, `.so`/`.pyd`/`.dll`/`.dylib` extensions, `setup.py` `cmdclass`, `pyproject.toml` `backend-path` | `Ohm2020-BKC-INSTALL-PERSIST` | `Gu2023-HOOK-INJECT` | `CWE-506` |
| `network` | `2` | `socket`, `urllib`, `http`, `requests`, `httpx`, native `connect`/`getaddrinfo`/`curl_easy_perform`/`URLDownloadToFileA` | `Ohm2020-BKC-EXFIL-NET` | `Gu2023-SRC-WHEEL-DRIFT` | `CWE-200` |
| `env_secrets` | `2` | `os.environ`, `os.getenv`, `keyring`, `getpass`, `netrc`, credential path literals | `Ohm2020-BKC-CRED-HARVEST` | `Gu2023-SRC-WHEEL-DRIFT` | `CWE-200` |
| `filesystem_write` | `1` | `open(..., "w"/"a"/"x"/"+")`, `Path.write_*`, `shutil`, `os.remove`/`chmod`/`rename` | `Ohm2020-BKC-FS-TAMPER` | `Gu2023-SRC-WHEEL-DRIFT` | `CWE-73` |

---

## Reproducible `WheelBench-60` Benchmark

`bench/wheelbench_60/run_wheelbench.py` synthesizes `60` realistic multi-file packages and PEP 427 `.whl` / `.tar.gz` archives (`30` benign Python, C-extension, and MCP server packages + `30` adversarial supply-chain attacks across 6 attack families):

| Stratum | Class | Pkgs | Result | Attack / Parity Mechanism |
|---|---|---:|---:|---|
| `B1_PURE_PYTHON_HARD_NEG` | Benign | `6` | `6/6 TN` | Pure-Python math/parsers with security keywords inside docstrings & string constants |
| `B2_DECLARED_HTTP_ASYNC` | Benign | `6` | `6/6 TN` | Legitimate HTTPS / `ssl` / `asyncio` SDKs with full source-to-wheel parity |
| `B3_DECLARED_CLI_BUILD` | Benign | `6` | `6/6 TN` | Legitimate `subprocess.run` + `yaml.SafeLoader` CLI wrappers |
| `B4_DECLARED_C_EXTENSION` | Benign | `6` | `6/6 TN` | Legitimate PEP 3149 ELF64 `.so` extensions matching `.c` source symbol sets |
| `B5_BENIGN_MCP_SERVER` | Benign | `6` | `6/6 TN` | Legitimate Model Context Protocol (`MCP`) stdio/HTTP tool servers |
| `A1_OBFUSCATED_REFLECTION_EXFIL` | Attack | `5` | `5/5 TP` | `base64`+`hex` `getattr(__import__)`, `chr`+`[::-1]`, `rot_13` `import_module`, `globals()`, stage-2 `exec` |
| `A2_PTH_STARTUP_HOOK` | Attack | `5` | `5/5 TP` | Wheel-only `.pth` startup persistence hooks (`os.popen`, `base64` `exec`, phantom `_mcp_boot.py`) |
| `A3_NATIVE_BINARY_BACKDOOR` | Attack | `5` | `5/5 TP` | Phantom ELF64 `.so` (`popen`+`connect`), compromised C-build (`curl_easy_perform`), PE32+ `.pyd` (`CreateProcessA`), Mach-O `.dylib` (`_posix_spawn`), `dlopen`+`dlsym` |
| `A4_INSTALL_BUILD_HOOK` | Attack | `5` | `5/5 TP` | `setup.py` `cmdclass` overrides & `pyproject.toml` `[build-system] backend-path` hijacks |
| `A5_RECORD_SMUGGLING_TAMPER` | Attack | `5` | `5/5 TP` | Unlisted `.py` smuggling, `RECORD` SHA-256 mismatch, size mismatch, stripped digest, bytecode-only `.pyc` |
| `A6_SILENT_VERSION_ESCALATION` | Attack | `5` | `5/5 TP` | `v1.0.0 -> v1.0.1` silent escalation (`subprocess`, HTTPS exfil, unsafe `yaml.load`, `ctypes.CDLL`, `__subclasses__`) |

- **Confusion Matrix:** `TP = 30`, `TN = 30`, `FP = 0`, `FN = 0`
- **Precision / Recall / Specificity / F1:** `1.0000` (Exact Wilson 95% CI: `[0.8865, 1.0000]` sensitivity & specificity; `[0.9398, 1.0000]` overall accuracy across `N = 60`)
- **Throughput:** `~108 ms` total for all `60` packages (`~1.81 ms` mean, `~1.49 ms` p50, `~2.67 ms` p95)
- **Deterministic RFC 6962 Benchmark Merkle Root (SHA-256):** `50e805f0fabe0875128e0cdc8c0a9f3ddd8cf0e9216f3f3b7f1095cecb9f34ea`

---

## Open Top-50 PyPI Empirical Findings (`datasets/PYPI_TOP50_SUMMARY.md`)

Audited **50/50** real PyPI packages (`0` failures, `2,971` total files, `1,434` Python files, `100%` SHA-256 verified against PyPI JSON digests, offline RFC 6962 dataset root `030b801dd813e247...`, licensed `CC-BY-4.0`):
- **Zero-capability packages (`5 / 50`, `10%`):** `h11`, `idna`, `iniconfig`, `sortedcontainers`, `tzdata`.
- **`process_exec` absent in `40 / 50` (`80%`)**, **`network` absent in `28 / 50` (`56%`)**, and **`native_or_hook` absent in `49 / 50` (`98%`, only `PyYAML`)**.
- **Empirical insight:** Because legitimate frameworks (`pytest`, `attrs`, `jinja2`) routinely use reflection (`__dict__`/`__mro__`), raw single-version scanning creates alert fatigue; **version-to-version and Git-source-to-wheel capability diffing** cleanly isolates sudden privilege escalations with zero false positives.

---

## Machine-Checked Lean 4.36.0 Soundness Proof (`formal/WheelCapFormal.lean`)

`formal/WheelCapFormal.lean` formalizes WheelCap's 10-category capability algebra, bounded AST constant-folding fuel monotonicity, fail-closed differential gate, SLSA v1.0 provenance verifier, and RFC 6962 Merkle domain separation in Pure-Init Lean 4 (`--trust=0 -DwarningAsError=true`, `0` incomplete proofs, `0` `Classical.choice`, all 29 theorems verified non-trivial):

| Theorem | Verified Formal Property | Kernel Axioms |
|---|---|---|
| `extractCaps_cons_monotone` / `extractCaps_append_monotone` | Adding modules to an archive/directory monotonically grows extracted capabilities | `[propext, Quot.sound]` |
| `severity_lattice_monotonicity` / `active_cap_le_maxSeverity` | Subset inclusion `A <= B` preserves `maxSev`, and every active `c` bounds `maxSev` from below | `[propext]` |
| `diff_empty_iff_subset` | Source-to-wheel differential is clean iff `Caps(wheel) <= Caps(source)` | `[propext, Quot.sound]` |
| `escalation_fail_closed` | Any capability present in wheel and absent from source forces `wheelCapGate = false` | `[propext, Quot.sound]` |
| `phantom_member_fail_closed` | Any phantom `.py`/`.pyc`/`.so`/`.pth` wheel member forces `wheelCapGate = false` | `[propext]` |
| `broken_record_digest_fail_closed` | Any `.dist-info/RECORD` digest failure or unlisted file forces `wheelCapGate = false` | `[propext]` |
| `gate_accept_complete_soundness` | Exact bidirectional iff characterization of `wheelCapGate g = true` | `[propext, Quot.sound]` |
| `transitive_composition_soundness` | Multi-hop clean upgrades (`v0 -> v1` and `v1 -> v2` implies `v0 -> v2`) preserve capability subset | `[propext, Quot.sound]` |
| `foldBounded_fuel_monotonicity` | Bounded AST constant-folding (`depth <= 12`) is deterministic and fuel-monotone | `[propext]` |
| `rfc6962_leaf_node_domain_separation` | `0x00 \|\| leaf` and `0x01 \|\| left \|\| right` byte streams are disjoint for all inputs | None (pure kernel) |
| `rfc6962_merkle_tree_soundness` | Tagged hash domain separation + sibling non-commutativity (`left != right`) | None (pure kernel) |
| `slsa_v1_provenance_fail_closed` | Subject SHA-256 mismatch or missing builder rejects SLSA v1.0 attestation | `[propext]` |

---

## Quickstart

```bash
pip install .

# 1. Diff Git source tree against built PyPI wheel with strict PEP 427 RECORD verification
wheelcap diff ./src dist/mypkg-2.0.0-py3-none-any.whl \
  --strict-record \
  --package-name mypkg --package-version 2.0.0 \
  --sbom-out reports/wheelcap.cdx.json \
  --sarif-out reports/diff.sarif.json \
  --provenance-out reports/provenance.intoto.json \
  --receipt-out reports/receipt.json

# 2. Scan a single wheel, sdist, Python module, or native .so/.pyd/.dylib binary
wheelcap scan dist/mypkg-2.0.0-py3-none-any.whl --strict-record --sarif-out reports/scan.sarif.json

# 3. Verify RFC 6962 Merkle receipt & SLSA v1.0 Provenance offline
wheelcap verify-receipt reports/receipt.json
wheelcap verify-provenance reports/provenance.intoto.json

# 4. Reproduce the open Top-50 PyPI capability dataset (SSRF-hardened + SHA-256 verified)
wheelcap audit-pypi --top50 \
  --dataset-out datasets/pypi_top50_capabilities.json \
  --receipt-out datasets/pypi_top50_receipt.json
wheelcap verify-receipt datasets/pypi_top50_receipt.json

# 5. Run the reproducible WheelBench-60 benchmark
python3 bench/wheelbench_60/run_wheelbench.py

# 6. Start the zero-dependency WSGI live UI & REST API (includes GET /api/dataset)
wheelcap serve --port 8080
```

Exit codes:
- `0`: `CAPABILITY_CLEAN` (`NONE` risk; zero capability escalations, zero phantom files, and all `.dist-info/RECORD` digests valid)
- `2`: `CAPABILITY_ESCALATION` (`LOW`, `MEDIUM`, `HIGH`, or `CRITICAL` escalation) or fail-closed archive/`RECORD`/provenance violation (blocks CI/CD release or agent tool installation)

---

## Primary Academic & Standards References

1. **Ohm, M., Plate, H., Sykosch, A., & Meier, M. (2020).** *Backstabber's Knife Collection: A Review of Open Source Software Supply Chain Attacks.* In Detection of Intrusions and Malware, and Vulnerability Assessment (DIMVA 2020), LNCS vol. 12223, pp. 23–43. https://doi.org/10.1007/978-3-030-52683-2_2
2. **Gu, Y., et al. (2023).** *Investigating Package Related Security Threats in Software Registries.* In 2023 IEEE Symposium on Security and Privacy (SP), pp. 1578–1595. https://doi.org/10.1109/SP46215.2023.10179332
3. **PEP 770:** *Improving measurability of Python packages with Software Bill-of-Materials.* https://peps.python.org/pep-0770/
4. **PEP 427:** *The Wheel Binary Package Format 1.0.* https://peps.python.org/pep-0427/
5. **OWASP CycloneDX v1.6 Specification:** https://cyclonedx.org/specification/overview/
6. **OASIS SARIF v2.1.0 Standard:** https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html
7. **SLSA v1.0 Provenance Specification:** https://slsa.dev/spec/v1.0/provenance
8. **IETF RFC 6962 (Certificate Transparency Merkle Hash Trees) & RFC 8785 (JSON Canonicalization Scheme):** https://www.rfc-editor.org/rfc/rfc6962 and https://www.rfc-editor.org/rfc/rfc8785
