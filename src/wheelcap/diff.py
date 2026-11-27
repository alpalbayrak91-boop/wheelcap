# SPDX-License-Identifier: MIT
"""Version-to-version and Git-source-to-PyPI-wheel differential capability engine."""

from __future__ import annotations

import os
import re
from collections import Counter
from dataclasses import asdict, dataclass, field
from typing import Dict, List, Optional, Set, Tuple

from .extractor import (
    BYTECODE_SUFFIXES,
    CAPABILITY_SEVERITY,
    NATIVE_SOURCE_SUFFIXES,
    NATIVE_SUFFIXES,
    Finding,
    ScanResult,
)

HOOK_SYMBOLS: Set[str] = {
    ".pth",
    "pth_startup_exec",
    "setup.py:cmdclass",
    "pyproject.toml:backend-path",
    "pyproject.toml:unsafe_backend_path",
}

# Strict PEP 3149 / platform ABI suffix stripper (anchored with \Z, zero chr(36))
_PEP3149_ABI_TAG_RE = re.compile(
    r"\.(?:cpython-[A-Za-z0-9_-]+|cp\d+[A-Za-z0-9_-]*|pypy[A-Za-z0-9_.-]*|abi3|graalpy[A-Za-z0-9_.-]*)\Z"
)


@dataclass
class DiffResult:
    baseline_target: str
    candidate_target: str
    verdict: str
    risk_escalation: str
    exit_code_recommended: int
    added_capabilities: List[str]
    removed_capabilities: List[str]
    unchanged_capabilities: List[str]
    new_findings: List[Dict[str, object]]
    phantom_python_files: List[str]
    modified_python_files: List[str]
    record_anomalies: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, object]:
        return asdict(self)


def _normalize_py_key(path: str) -> str:
    """Strip leading src/ prefix and metadata folders so Git src/ trees align with wheel paths."""
    norm = path.replace("\\", "/").lstrip("/")
    if norm.startswith("src/"):
        return norm[4:]
    return norm


def _is_packaging_metadata(path: str) -> bool:
    parts = path.split("/")
    return any(part.endswith(".dist-info") or part.endswith(".egg-info") for part in parts)


def _is_source_build_only_file(norm_path: str) -> bool:
    """Build-time root files present in Git/sdist that are legitimately omitted from built wheels."""
    return norm_path in ("setup.py", "setup.cfg", "pyproject.toml")


def _extract_native_stem(norm_path: str) -> Optional[str]:
    """Strictly normalize PEP 3149 native binary paths and C/Rust sources to a clean module stem."""
    low = norm_path.lower()
    for suf in NATIVE_SUFFIXES:
        if low.endswith(suf):
            without_ext = norm_path[: -len(suf)]
            parent = os.path.dirname(without_ext)
            base = os.path.basename(without_ext)
            stem_base = _PEP3149_ABI_TAG_RE.sub("", base)
            # Valid Python extension module identifiers cannot contain remaining dots
            if not stem_base or "." in stem_base:
                return None
            return f"{parent}/{stem_base}" if parent else stem_base
    for suf in NATIVE_SOURCE_SUFFIXES:
        if low.endswith(suf):
            without_ext = norm_path[: -len(suf)]
            parent = os.path.dirname(without_ext)
            base = os.path.basename(without_ext)
            if not base or "." in base:
                return None
            return f"{parent}/{base}" if parent else base
    return None


def _finding_signature(
    f: Finding,
    matched_native_stems: Set[str],
) -> Tuple[str, str, str]:
    """Build normalized deduplication signature so legitimate C source -> .so compilation aligns."""
    norm_file = _normalize_py_key(f.file)
    nat_stem = _extract_native_stem(norm_file)
    if nat_stem and nat_stem in matched_native_stems:
        if f.capability == "native_or_hook" and (
            norm_file.lower().endswith(NATIVE_SUFFIXES) or norm_file.lower().endswith(NATIVE_SOURCE_SUFFIXES)
        ):
            return ("native_or_hook", f"native_ext:{nat_stem}", "compiled_extension")
        if f.symbol.startswith("native_symbol:"):
            raw_sym = f.symbol.split(":", 2)[-1]
            return (f.capability, f"native_ext:{nat_stem}", f"native_sym:{raw_sym}")
        if f.symbol.startswith("native_src_symbol:"):
            raw_sym = f.symbol.split(":", 1)[-1]
            return (f.capability, f"native_ext:{nat_stem}", f"native_sym:{raw_sym}")
    return (f.capability, norm_file, f.symbol)


def diff_scans(baseline: ScanResult, candidate: ScanResult) -> DiffResult:
    """Compare a baseline scan (old version or Git source) against a candidate scan (new version or PyPI wheel)."""
    base_caps: Set[str] = set(baseline.capabilities)
    cand_caps: Set[str] = set(candidate.capabilities)

    added = sorted(cand_caps - base_caps, key=lambda c: (-CAPABILITY_SEVERITY.get(c, 0), c))
    removed = sorted(base_caps - cand_caps, key=lambda c: (-CAPABILITY_SEVERITY.get(c, 0), c))
    unchanged = sorted(base_caps & cand_caps, key=lambda c: (-CAPABILITY_SEVERITY.get(c, 0), c))

    # Determine declared native extension stems in baseline (.c/.cpp/.pyx/.rs or prior .so/.pyd/.dylib)
    base_native_stems: Set[str] = set()
    for raw_k in baseline.file_hashes:
        nk = _normalize_py_key(raw_k)
        st = _extract_native_stem(nk)
        if st:
            base_native_stems.add(st)

    cand_native_stems: Set[str] = set()
    cand_bins_per_stem: Dict[str, List[str]] = {}
    for raw_k in sorted(candidate.file_hashes):
        nk = _normalize_py_key(raw_k)
        st = _extract_native_stem(nk)
        if st:
            cand_native_stems.add(st)
            if nk.lower().endswith(NATIVE_SUFFIXES):
                cand_bins_per_stem.setdefault(st, []).append(nk)

    # Only allow 1-to-1 stem folding when candidate does not ship ambiguous multi-ABI duplicate binaries
    matched_native_stems = {
        st for st in (base_native_stems & cand_native_stems) if len(cand_bins_per_stem.get(st, [])) <= 1
    }

    base_sig_counts: Counter[Tuple[str, str, str]] = Counter(
        _finding_signature(f, matched_native_stems) for f in baseline.findings
    )
    seen_cand_counts: Counter[Tuple[str, str, str]] = Counter()
    new_findings: List[Finding] = []
    for f in candidate.findings:
        sig = _finding_signature(f, matched_native_stems)
        seen_cand_counts[sig] += 1
        if seen_cand_counts[sig] > base_sig_counts[sig]:
            new_findings.append(f)

    base_code_set: Set[str] = {_normalize_py_key(p) for p in baseline.code_files}
    cand_code_set: Set[str] = {_normalize_py_key(p) for p in candidate.code_files}

    def _is_tracked_code_file(raw_p: str, norm_p: str, code_set: Set[str]) -> bool:
        if _is_packaging_metadata(raw_p):
            return False
        low = raw_p.lower()
        return (
            norm_p in code_set
            or low.endswith(".py")
            or low.endswith(".pth")
            or low.endswith(BYTECODE_SUFFIXES)
            or low.endswith(NATIVE_SUFFIXES)
            or "/scripts/" in low
        )

    base_py_map: Dict[str, str] = {}
    for k, v in baseline.file_hashes.items():
        nk = _normalize_py_key(k)
        if _is_tracked_code_file(k, nk, base_code_set) and not _is_source_build_only_file(nk):
            base_py_map[nk] = v

    cand_py_map: Dict[str, str] = {}
    for k, v in candidate.file_hashes.items():
        nk = _normalize_py_key(k)
        if _is_tracked_code_file(k, nk, cand_code_set) and not _is_source_build_only_file(nk):
            cand_py_map[nk] = v

    phantom_files: List[str] = []
    for k in sorted(cand_py_map):
        if k in base_py_map:
            continue
        nat_stem = _extract_native_stem(k)
        # Accept compiled native binary only if its strict PEP 3149 stem matches baseline AND is unique
        if nat_stem and nat_stem in matched_native_stems:
            continue
        phantom_files.append(k)

    modified_files = sorted(k for k in cand_py_map if k in base_py_map and cand_py_map[k] != base_py_map[k])
    record_anomalies = list(candidate.record_anomalies)

    max_added_sev = max((CAPABILITY_SEVERITY.get(c, 0) for c in added), default=0)
    max_new_finding_sev = max((f.severity for f in new_findings), default=0)

    phantom_set = set(phantom_files)
    has_phantom_with_finding = any(_normalize_py_key(f.file) in phantom_set for f in new_findings)
    has_pth_phantom = any(p.lower().endswith(".pth") for p in phantom_files)
    has_native_or_pyc_phantom = any(
        p.lower().endswith(NATIVE_SUFFIXES) or p.lower().endswith(BYTECODE_SUFFIXES) for p in phantom_files
    )
    has_new_hook = any(f.symbol in HOOK_SYMBOLS for f in new_findings)

    if (
        record_anomalies
        or has_pth_phantom
        or has_native_or_pyc_phantom
        or max_added_sev >= 4
        or (has_phantom_with_finding and max_new_finding_sev >= 3)
    ):
        escalation = "CRITICAL"
    elif max_added_sev >= 3 or has_phantom_with_finding or has_new_hook or phantom_files:
        escalation = "HIGH"
    elif max_added_sev >= 2 or max_new_finding_sev >= 4:
        escalation = "MEDIUM"
    elif added or new_findings:
        escalation = "LOW"
    else:
        escalation = "NONE"

    # Aligned with WheelCapFormal.lean (`escalation_fail_closed` & `gate_accept_complete_soundness`):
    # ANY capability escalation (including LOW / severity 1), new finding, phantom file, or RECORD anomaly fails closed.
    blocked = escalation in ("LOW", "MEDIUM", "HIGH", "CRITICAL")
    verdict = "CAPABILITY_ESCALATION" if blocked else "CAPABILITY_CLEAN"
    exit_code = 2 if blocked else 0

    return DiffResult(
        baseline_target=baseline.target,
        candidate_target=candidate.target,
        verdict=verdict,
        risk_escalation=escalation,
        exit_code_recommended=exit_code,
        added_capabilities=added,
        removed_capabilities=removed,
        unchanged_capabilities=unchanged,
        new_findings=[f.to_dict() for f in new_findings],
        phantom_python_files=phantom_files,
        modified_python_files=modified_files,
        record_anomalies=record_anomalies,
    )
