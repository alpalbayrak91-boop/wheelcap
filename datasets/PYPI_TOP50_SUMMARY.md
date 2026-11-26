# WheelCap Open PyPI Top-50 Capability Metadata Dataset (v0.2.0)

- **Generated (UTC):** `2026-11-26T23:49:10Z`
- **License:** `CC-BY-4.0`
- **Packages Audited:** `50` (`0` failed) — `2971` total files (`1434` Python files)
- **Median / P95 Scan Latency:** `995.1 ms` / `6699.62 ms` (Pure Python stdlib, 0 external deps)
- **Offline RFC 6962 Dataset Merkle Root:** `030b801dd813e247f24edeefa42ccfa6d139a886de618e00fd70e376f0de1e9a` (`datasets/pypi_top50_receipt.json`, `RFC6962_ROOT_MATCH`)

## Key Empirical Finding: Why Capability Diffing Beats Raw Static Alerts

- Only **`5 / 50`** packages (`h11, idna, iniconfig, sortedcontainers, tzdata`) have zero flagged capabilities.
- By contrast, **`40 / 50` (`80.0%`)** have zero `process_exec`, **`28 / 50` (`56.0%`)** have zero `network`, and **`49 / 50` (`98.0%`)** have zero `native_or_hook`.
- Legitimate meta-frameworks (`pytest`, `attrs`, `jinja2`, `typing-extensions`) routinely read `__dict__`/`__mro__`, so single-version scanners create alert fatigue. **Version-to-version and Git-source-to-wheel capability diffing** isolates sudden privilege escalations (`NONE -> process_exec / network / native_or_hook`).

## Capability Prevalence Across Top-50 PyPI Packages

| Capability | Packages | Share |
|---|---:|---:|
| `filesystem_write` | 32 / 50 | 64.0% |
| `dunder_escape` | 31 / 50 | 62.0% |
| `dynamic_code` | 31 / 50 | 62.0% |
| `env_secrets` | 22 / 50 | 44.0% |
| `network` | 22 / 50 | 44.0% |
| `deserialization_ffi` | 11 / 50 | 22.0% |
| `process_exec` | 10 / 50 | 20.0% |
| `native_or_hook` | 1 / 50 | 2.0% |

## Full Top-50 Audited Package Table

| Package | Version | Kind | Py Files | Max Sev | Capabilities | SHA-256 (prefix) |
|---|---|---|---:|---:|---|---|
| `anyio` | `4.16.0` | wheel | 46 | 5/5 | dunder_escape, dynamic_code, process_exec, deserialization_ffi, network, filesystem_write | `c66ae634e0b8` |
| `attrs` | `26.1.0` | wheel | 19 | 5/5 | dunder_escape, dynamic_code | `c647aa4a12df` |
| `blinker` | `1.9.0` | wheel | 3 | 5/5 | dunder_escape | `ba0efaa9080b` |
| `cachetools` | `8.0.3` | wheel | 7 | 5/5 | dunder_escape, filesystem_write | `08bc12eeb7c7` |
| `certifi` | `2026.11.20` | wheel | 5 | 4/5 | dynamic_code | `7422df252437` |
| `charset-normalizer` | `3.5.3` | wheel | 12 | 5/5 | dunder_escape, dynamic_code, filesystem_write | `96e268b0cbda` |
| `click` | `8.5.1` | wheel | 17 | 5/5 | dunder_escape, dynamic_code, process_exec, deserialization_ffi, env_secrets, network, filesystem_write | `8bb5376d2006` |
| `colorama` | `0.4.6` | wheel | 13 | 5/5 | dunder_escape, deserialization_ffi, env_secrets | `4f1d9991f5ac` |
| `distro` | `1.9.0` | wheel | 3 | 5/5 | dunder_escape, process_exec, env_secrets, filesystem_write | `7bffd925d651` |
| `exceptiongroup` | `1.3.2` | wheel | 6 | 5/5 | dunder_escape, env_secrets | `41c6a70dfec2` |
| `fastapi` | `0.165.0` | wheel | 54 | 5/5 | dunder_escape, dynamic_code, env_secrets, network, filesystem_write | `896f48462042` |
| `filelock` | `4.3.1` | wheel | 70 | 5/5 | dunder_escape, dynamic_code, deserialization_ffi, network, filesystem_write | `79e43df8e9fe` |
| `Flask` | `3.1.3` | wheel | 24 | 5/5 | dunder_escape, dynamic_code, env_secrets, network | `f4bcbefc1242` |
| `h11` | `0.16.0` | wheel | 11 | 0/5 | none | `63cf8bbe7522` |
| `httpcore` | `1.0.9` | wheel | 31 | 5/5 | dunder_escape, network | `2d400746a406` |
| `httpx` | `0.29.0` | wheel | 23 | 5/5 | dunder_escape, env_secrets, network, filesystem_write | `6734dcf742ce` |
| `idna` | `3.20` | wheel | 10 | 0/5 | none | `ab7ae7122974` |
| `iniconfig` | `2.3.1` | wheel | 4 | 0/5 | none | `9121e2c1fdb3` |
| `itsdangerous` | `2.2.0` | wheel | 8 | 4/5 | dynamic_code | `c6242fc49e35` |
| `Jinja2` | `3.1.6` | wheel | 25 | 5/5 | dunder_escape, dynamic_code, deserialization_ffi, network, filesystem_write | `85ece4451f49` |
| `jsonschema` | `4.26.0` | wheel | 37 | 4/5 | dynamic_code, process_exec, env_secrets, network, filesystem_write | `d489f15263b8` |
| `markdown-it-py` | `4.3.0` | wheel | 66 | 5/5 | dunder_escape, network, filesystem_write | `7aa1511a46c3` |
| `mdurl` | `0.1.2` | wheel | 6 | 2/5 | network | `84008a41e516` |
| `more-itertools` | `11.2.1` | wheel | 3 | 5/5 | dunder_escape, dynamic_code | `35a7377edd1d` |
| `packaging` | `26.4` | wheel | 22 | 5/5 | dunder_escape, dynamic_code, process_exec, deserialization_ffi, network, filesystem_write | `81383611a09c` |
| `platformdirs` | `4.14.8` | wheel | 15 | 3/5 | deserialization_ffi, env_secrets, filesystem_write | `1e34af590de4` |
| `pluggy` | `1.7.0` | wheel | 13 | 5/5 | dunder_escape, dynamic_code | `7dd7b0d8832b` |
| `Pygments` | `2.21.0` | wheel | 343 | 5/5 | dunder_escape, dynamic_code, process_exec, env_secrets, network, filesystem_write | `2363c69b61c4` |
| `pyparsing` | `3.3.3` | wheel | 17 | 5/5 | dunder_escape, dynamic_code, env_secrets, filesystem_write | `ece8c00a69cf` |
| `pytest` | `9.2.0` | wheel | 82 | 5/5 | dunder_escape, dynamic_code, process_exec, deserialization_ffi, env_secrets, network, filesystem_write | `07acdcf88ec1` |
| `python-dateutil` | `4.0.0` | wheel | 21 | 5/5 | dunder_escape, dynamic_code, deserialization_ffi, env_secrets, filesystem_write | `a5e246f79eb8` |
| `pytz` | `2026.6` | wheel | 6 | 4/5 | dynamic_code, filesystem_write | `7fed3fee8fd6` |
| `PyYAML` | `6.0.4` | wheel | 18 | 5/5 | dunder_escape, dynamic_code, native_or_hook, filesystem_write | `78be5a1b05a5` |
| `referencing` | `0.37.0` | wheel | 13 | 2/5 | env_secrets, network, filesystem_write | `381329a9f996` |
| `requests` | `2.34.2` | wheel | 19 | 5/5 | dunder_escape, dynamic_code, env_secrets, network, filesystem_write | `2a0d60c172f8` |
| `rich` | `15.0.0` | wheel | 100 | 5/5 | dunder_escape, dynamic_code, process_exec, deserialization_ffi, env_secrets, filesystem_write | `33bd4ef74232` |
| `six` | `1.17.0` | wheel | 1 | 5/5 | dunder_escape, dynamic_code, filesystem_write | `4721f391ed90` |
| `sniffio` | `1.3.1` | wheel | 5 | 2/5 | network | `2f6da418d1f1` |
| `sortedcontainers` | `2.4.0` | wheel | 4 | 0/5 | none | `a163dcaede0f` |
| `starlette` | `1.10.0` | wheel | 36 | 5/5 | dunder_escape, dynamic_code, env_secrets, network, filesystem_write | `478c0ab3b4ce` |
| `tabulate` | `0.10.0` | wheel | 1 | 4/5 | dynamic_code, filesystem_write | `f0b0622e5673` |
| `tomli` | `2.5.0` | wheel | 4 | 1/5 | filesystem_write | `32a7b79ac57a` |
| `tomli-w` | `1.2.0` | wheel | 2 | 1/5 | filesystem_write | `188306098d01` |
| `tqdm` | `4.70.1` | wheel | 31 | 5/5 | dunder_escape, dynamic_code, process_exec, env_secrets, network, filesystem_write | `c293e525e6fe` |
| `typing-extensions` | `4.16.0` | wheel | 1 | 5/5 | dunder_escape, dynamic_code, network | `481caa481374` |
| `tzdata` | `2026.6` | wheel | 22 | 0/5 | none | `0a10eec6e13e` |
| `urllib3` | `2.8.0` | wheel | 36 | 4/5 | dynamic_code, env_secrets, network, filesystem_write | `0cf3cae568d3` |
| `wcwidth` | `0.9.5` | wheel | 52 | 4/5 | dynamic_code, env_secrets, filesystem_write | `ef205150ff31` |
| `Werkzeug` | `3.1.9` | wheel | 52 | 5/5 | dunder_escape, dynamic_code, process_exec, env_secrets, network, filesystem_write | `6392e50c7846` |
| `wheel` | `0.48.0` | wheel | 15 | 4/5 | dynamic_code, deserialization_ffi, env_secrets, filesystem_write | `3217dcc80715` |
