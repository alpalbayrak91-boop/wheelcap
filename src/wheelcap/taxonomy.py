# SPDX-License-Identifier: MIT
"""Academic supply-chain attack taxonomy and CWE mappings for WheelCap v2.0.0.

Primary Academic References:
- Marc Ohm, Henrik Plate, Arnold Sykosch, and Michael Meier. 2020.
  "Backstabber's Knife Collection: A Review of Open Source Software Supply Chain Attacks."
  In Detection of Intrusions and Malware, and Vulnerability Assessment (DIMVA 2020),
  LNCS vol. 12223, pp. 23-43. DOI: 10.1007/978-3-030-52683-2_2.
- Yacong Gu et al. 2023.
  "Investigating Package Related Security Threats in Software Registries."
  In 2023 IEEE Symposium on Security and Privacy (SP), pp. 1578-1595.
  DOI: 10.1109/SP46215.2023.10179332.
"""

from __future__ import annotations

from typing import Dict, Tuple

CAPABILITY_SEVERITY: Dict[str, int] = {
    "filesystem_write": 1,
    "env_secrets": 2,
    "network": 2,
    "deserialization_ffi": 3,
    "filesystem_sensitive": 3,
    "native_or_hook": 3,
    "opaque_or_unscanned": 4,
    "process_exec": 4,
    "dynamic_code": 4,
    "dunder_escape": 5,
}

# Maps capability -> (ohm_2020_id, gu_2023_id, cwe_id)
CAPABILITY_TAXONOMY: Dict[str, Tuple[str, str, str]] = {
    "dunder_escape": (
        "Ohm2020-BKC-OBFUSCATION",
        "Gu2023-SRC-WHEEL-DRIFT",
        "CWE-94",
    ),
    "process_exec": (
        "Ohm2020-BKC-RUNTIME-EXEC",
        "Gu2023-SRC-WHEEL-DRIFT",
        "CWE-78",
    ),
    "dynamic_code": (
        "Ohm2020-BKC-OBFUSCATION",
        "Gu2023-SRC-WHEEL-DRIFT",
        "CWE-94",
    ),
    "opaque_or_unscanned": (
        "Ohm2020-BKC-OBFUSCATION",
        "Gu2023-PHANTOM-ARTIFACT",
        "CWE-494",
    ),
    "deserialization_ffi": (
        "Ohm2020-BKC-NATIVE-FFI",
        "Gu2023-NATIVE-DISCREPANCY",
        "CWE-502",
    ),
    "filesystem_sensitive": (
        "Ohm2020-BKC-CRED-HARVEST",
        "Gu2023-SRC-WHEEL-DRIFT",
        "CWE-552",
    ),
    "native_or_hook": (
        "Ohm2020-BKC-INSTALL-PERSIST",
        "Gu2023-HOOK-INJECT",
        "CWE-506",
    ),
    "network": (
        "Ohm2020-BKC-EXFIL-NET",
        "Gu2023-SRC-WHEEL-DRIFT",
        "CWE-200",
    ),
    "env_secrets": (
        "Ohm2020-BKC-CRED-HARVEST",
        "Gu2023-SRC-WHEEL-DRIFT",
        "CWE-200",
    ),
    "filesystem_write": (
        "Ohm2020-BKC-FS-TAMPER",
        "Gu2023-SRC-WHEEL-DRIFT",
        "CWE-73",
    ),
}


def resolve_taxonomy(capability: str, symbol: str = "", obfuscated: bool = False) -> Tuple[str, str, str]:
    """Return deterministic (ohm_taxonomy, gu_taxonomy, cwe_id) tuple for a finding."""
    ohm, gu, cwe = CAPABILITY_TAXONOMY.get(
        capability,
        ("Ohm2020-BKC-UNKNOWN", "Gu2023-SRC-WHEEL-DRIFT", "CWE-506"),
    )
    if symbol.startswith("native_symbol:"):
        return ("Ohm2020-BKC-NATIVE-FFI", "Gu2023-NATIVE-DISCREPANCY", cwe)
    if symbol.startswith("record_") or symbol == "multiple_record_files":
        return ("Ohm2020-BKC-OBFUSCATION", "Gu2023-PHANTOM-ARTIFACT", "CWE-494")
    if symbol in (".pth", "pth_startup_exec", "setup.py:cmdclass", "pyproject.toml:backend-path"):
        return ("Ohm2020-BKC-INSTALL-PERSIST", "Gu2023-HOOK-INJECT", "CWE-506")
    if obfuscated and capability not in ("opaque_or_unscanned", "dunder_escape"):
        return (f"{ohm}+OBFUSCATED", gu, cwe)
    return (ohm, gu, cwe)
