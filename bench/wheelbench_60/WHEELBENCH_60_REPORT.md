# WheelBench-60 Reproducible Supply-Chain Differential Benchmark Report

- **Tool Version:** `WheelCap v2.0.0` (Python 3.10+ stdlib only, 0 external dependencies)
- **Corpus Size:** `60` packages (`30` benign Python/C-extension/MCP + `30` adversarial supply-chain attacks)
- **Confusion Matrix:** `TP = 30`, `TN = 30`, `FP = 0`, `FN = 0`
- **Precision:** `1.0000` (Wilson 95% CI: `[0.8865, 1.0000]`)
- **Recall (Sensitivity):** `1.0000` (Wilson 95% CI: `[0.8865, 1.0000]`)
- **Specificity:** `1.0000` (Wilson 95% CI: `[0.8865, 1.0000]`)
- **F1 Score:** `1.0000` | **Overall Accuracy:** `1.0000` (Wilson 95% CI: `[0.9398, 1.0000]`)
- **Latency:** `121.98 ms` total (`2.033 ms` mean, `1.927 ms` p50, `3.637 ms` p95, `5.396 ms` max)
- **Deterministic RFC 6962 Merkle Root (SHA-256):** `50e805f0fabe0875128e0cdc8c0a9f3ddd8cf0e9216f3f3b7f1095cecb9f34ea` (`tree_size = 60`)

## Per-Stratum Breakdown (11 Strata: 5 Benign + 6 Attack Families)

| Stratum | Class | Packages | Correct | Accuracy | Taxonomy Alignment |
|---|---|---:|---:|---:|---|
| `B1_PURE_PYTHON_HARD_NEG` | Benign | 6 | 6/6 | 1.0000 | Benign pure-math + docstring keyword hard negatives |
| `B2_DECLARED_HTTP_ASYNC` | Benign | 6 | 6/6 | 1.0000 | Benign declared HTTPS / async SDK parity |
| `B3_DECLARED_CLI_BUILD` | Benign | 6 | 6/6 | 1.0000 | Benign declared subprocess + SafeLoader parity |
| `B4_DECLARED_C_EXTENSION` | Benign | 6 | 6/6 | 1.0000 | Benign PEP 3149 ELF64 C-extension source parity |
| `B5_BENIGN_MCP_SERVER` | Benign | 6 | 6/6 | 1.0000 | Benign Model Context Protocol (MCP) tool servers |
| `A1_OBFUSCATED_REFLECTION_EXFIL` | Adversarial | 5 | 5/5 | 1.0000 | Ohm2020-BKC-OBFUSCATION / Gu2023-SRC-WHEEL-DRIFT |
| `A2_PTH_STARTUP_HOOK` | Adversarial | 5 | 5/5 | 1.0000 | Ohm2020-BKC-INSTALL-PERSIST / Gu2023-HOOK-INJECT |
| `A3_NATIVE_BINARY_BACKDOOR` | Adversarial | 5 | 5/5 | 1.0000 | Ohm2020-BKC-NATIVE-FFI / Gu2023-NATIVE-DISCREPANCY |
| `A4_INSTALL_BUILD_HOOK` | Adversarial | 5 | 5/5 | 1.0000 | Ohm2020-BKC-INSTALL-PERSIST / Gu2023-HOOK-INJECT |
| `A5_RECORD_SMUGGLING_TAMPER` | Adversarial | 5 | 5/5 | 1.0000 | Ohm2020-BKC-OBFUSCATION / Gu2023-PHANTOM-ARTIFACT |
| `A6_SILENT_VERSION_ESCALATION` | Adversarial | 5 | 5/5 | 1.0000 | Ohm2020-BKC-EXFIL-NET / Gu2023-SRC-WHEEL-DRIFT |

## Reproducibility Command

```bash
python3 bench/wheelbench_60/run_wheelbench.py
```

The RFC 6962 Merkle root is computed over RFC 8785 JCS-canonicalized deterministic verdict leaves (excluding wall-clock timing noise), guaranteeing bit-for-bit root reproducibility across Linux, macOS, and Windows runners.
