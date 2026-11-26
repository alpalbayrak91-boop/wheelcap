# SPDX-License-Identifier: MIT
"""Version-to-version and Git-source-to-PyPI-wheel capability diff engine."""

from __future__ import annotations

from collections import Counter
from dataclasses import asdict, dataclass
from typing import Dict, List, Set, Tuple

from .extractor import CAPABILITY_SEVERITY, Finding, ScanResult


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


def diff_scans(baseline: ScanResult, candidate: ScanResult) -> DiffResult:
    """Compare a baseline scan (old version or Git source) against a candidate scan (new version or PyPI wheel)."""
    base_caps: Set[str] = set(baseline.capabilities)
    cand_caps: Set[str] = set(candidate.capabilities)

    added = sorted(cand_caps - base_caps, key=lambda c: (-CAPABILITY_SEVERITY.get(c, 0), c))
    removed = sorted(base_caps - cand_caps, key=lambda c: (-CAPABILITY_SEVERITY.get(c, 0), c))
    unchanged = sorted(base_caps & cand_caps, key=lambda c: (-CAPABILITY_SEVERITY.get(c, 0), c))

    base_sig_counts: Counter[Tuple[str, str, str]] = Counter(
        (f.capability, _normalize_py_key(f.file), f.symbol) for f in baseline.findings
    )
    seen_cand_counts: Counter[Tuple[str, str, str]] = Counter()
    new_findings: List[Finding] = []
    for f in candidate.findings:
        sig = (f.capability, _normalize_py_key(f.file), f.symbol)
        seen_cand_counts[sig] += 1
        if seen_cand_counts[sig] > base_sig_counts[sig]:
            new_findings.append(f)

    def _is_tracked_code_file(p: str) -> bool:
        low = p.lower()
        return (
            not _is_packaging_metadata(p)
            and (
                low.endswith(".py")
                or low.endswith(".pth")
                or low.endswith(".pyc")
                or low.endswith(".pyo")
                or "/scripts/" in low
            )
        )

    base_py_map: Dict[str, str] = {
        _normalize_py_key(k): v for k, v in baseline.file_hashes.items() if _is_tracked_code_file(k)
    }
    cand_py_map: Dict[str, str] = {
        _normalize_py_key(k): v for k, v in candidate.file_hashes.items() if _is_tracked_code_file(k)
    }

    phantom_files = sorted(k for k in cand_py_map if k not in base_py_map)
    modified_files = sorted(k for k in cand_py_map if k in base_py_map and cand_py_map[k] != base_py_map[k])

    max_added_sev = max((CAPABILITY_SEVERITY.get(c, 0) for c in added), default=0)
    max_new_finding_sev = max((f.severity for f in new_findings), default=0)

    has_phantom_with_finding = any(_normalize_py_key(f.file) in set(phantom_files) for f in new_findings)
    has_pth_phantom = any(p.endswith(".pth") for p in phantom_files)

    if has_pth_phantom or max_added_sev >= 4 or (has_phantom_with_finding and max_new_finding_sev >= 3):
        escalation = "CRITICAL"
    elif max_added_sev >= 3 or has_phantom_with_finding:
        escalation = "HIGH"
    elif max_added_sev >= 2 or max_new_finding_sev >= 4:
        escalation = "MEDIUM"
    elif added or new_findings or phantom_files:
        escalation = "LOW"
    else:
        escalation = "NONE"

    blocked = escalation in ("MEDIUM", "HIGH", "CRITICAL")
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
    )
