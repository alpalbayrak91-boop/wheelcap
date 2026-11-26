# SPDX-License-Identifier: MIT
"""PEP 770 CycloneDX 1.6 metadata, SARIF 2.1.0, RFC 8785 JCS, and RFC 6962 Merkle receipt emitters."""

from __future__ import annotations

import hashlib
import json
import math
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence

from . import __version__
from .diff import DiffResult
from .extractor import ScanResult


def jcs_canonical(obj: Any) -> str:
    """RFC 8785 deterministic JSON Canonicalization Scheme (UTF-16BE key sort, ASCII-safe)."""
    if obj is None:
        return "null"
    if isinstance(obj, bool):
        return "true" if obj else "false"
    if isinstance(obj, int):
        return str(obj)
    if isinstance(obj, float):
        if not math.isfinite(obj):
            raise ValueError("NON_FINITE_FLOAT")
        if obj == 0.0:
            return "0"
        if obj.is_integer() and abs(obj) < (1 << 53):
            return str(int(obj))
        return json.dumps(obj, ensure_ascii=True)
    if isinstance(obj, str):
        return json.dumps(obj, ensure_ascii=True)
    if isinstance(obj, (list, tuple)):
        return "[" + ",".join(jcs_canonical(x) for x in obj) + "]"
    if isinstance(obj, dict):
        keys = sorted(obj.keys(), key=lambda s: s.encode("utf-16-be"))
        return "{" + ",".join(json.dumps(k, ensure_ascii=True) + ":" + jcs_canonical(obj[k]) for k in keys) + "}"
    raise TypeError(type(obj).__name__)


def rfc6962_leaf_hash(payload: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + payload).digest()


def rfc6962_node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def rfc6962_merkle_root(leaves: Sequence[bytes]) -> str:
    n = len(leaves)
    if n == 0:
        return hashlib.sha256(b"").hexdigest()
    if n == 1:
        return rfc6962_leaf_hash(leaves[0]).hex()
    k = 1
    while (k << 1) < n:
        k <<= 1
    left = bytes.fromhex(rfc6962_merkle_root(leaves[:k]))
    right = bytes.fromhex(rfc6962_merkle_root(leaves[k:]))
    return rfc6962_node_hash(left, right).hex()


def build_cyclonedx_pep770(
    scan: ScanResult,
    *,
    package_name: str = "audited-package",
    package_version: str = "0.0.0",
    timestamp_utc: Optional[str] = None,
) -> Dict[str, Any]:
    """Build a PEP 770-compatible CycloneDX 1.6 SBOM enriched with deterministic capability metadata."""
    ts = timestamp_utc or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    props: List[Dict[str, str]] = [
        {"name": "wheelcap:schema", "value": "wheelcap-pep770-v1"},
        {"name": "wheelcap:target_kind", "value": scan.target_kind},
        {"name": "wheelcap:files_scanned", "value": str(scan.files_scanned)},
        {"name": "wheelcap:python_files", "value": str(scan.python_files)},
        {"name": "wheelcap:max_severity", "value": str(scan.max_severity)},
        {"name": "wheelcap:capabilities_csv", "value": ",".join(scan.capabilities) if scan.capabilities else "none"},
    ]
    for cap, count in sorted(scan.capability_counts.items()):
        props.append({"name": f"wheelcap:capability:{cap}", "value": str(count)})

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "timestamp": ts,
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "wheelcap",
                        "version": __version__,
                        "licenses": [{"license": {"id": "MIT"}}],
                    }
                ]
            },
            "component": {
                "type": "library",
                "name": package_name,
                "version": package_version,
                "purl": f"pkg:pypi/{package_name}@{package_version}",
                "properties": props,
            },
        },
        "components": [
            {
                "type": "file",
                "name": relpath,
                "hashes": [{"alg": "SHA-256", "content": digest}],
            }
            for relpath, digest in sorted(scan.file_hashes.items())
        ],
    }


def build_sarif_report(scan: ScanResult, diff: Optional[DiffResult] = None) -> Dict[str, Any]:
    """Emit SARIF 2.1.0 report suitable for GitHub Code Scanning and CI/CD gating."""
    results: List[Dict[str, Any]] = []
    target_findings = diff.new_findings if diff is not None else [f.to_dict() for f in scan.findings]

    for f in target_findings:
        sev = int(f["severity"])
        level = "error" if sev >= 4 else ("warning" if sev >= 2 else "note")
        results.append(
            {
                "ruleId": f"wheelcap/{f['capability']}",
                "level": level,
                "message": {"text": f"{f['detail']} (symbol: {f['symbol']})"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": str(f["file"])},
                            "region": {"startLine": max(1, int(f["line"]))},
                        }
                    }
                ],
            }
        )

    if diff is not None:
        for phantom in diff.phantom_python_files:
            results.append(
                {
                    "ruleId": "wheelcap/phantom_wheel_file",
                    "level": "error",
                    "message": {"text": f"Python or .pth file present in candidate wheel/package but absent in baseline source: {phantom}"},
                    "locations": [{"physicalLocation": {"artifactLocation": {"uri": phantom}, "region": {"startLine": 1}}}],
                }
            )

    return {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "wheelcap",
                        "version": __version__,
                        "informationUri": "https://github.com/alpalbayrak91-boop/wheelcap",
                    }
                },
                "results": results,
            }
        ],
    }


def build_rfc6962_receipt(scan: ScanResult, diff: Optional[DiffResult] = None) -> Dict[str, Any]:
    """Generate an offline-verifiable RFC 6962 Merkle receipt over file hashes and findings."""
    leaf_payloads: List[str] = []
    for relpath, digest in sorted(scan.file_hashes.items()):
        leaf_payloads.append(jcs_canonical({"kind": "file", "path": relpath, "sha256": digest}))
    for f in scan.findings:
        leaf_payloads.append(jcs_canonical({"kind": "finding", **f.to_dict()}))
    if diff is not None:
        leaf_payloads.append(
            jcs_canonical(
                {
                    "kind": "diff_verdict",
                    "verdict": diff.verdict,
                    "risk_escalation": diff.risk_escalation,
                    "added_capabilities": diff.added_capabilities,
                    "phantom_python_files": diff.phantom_python_files,
                }
            )
        )

    root_hex = rfc6962_merkle_root([p.encode("utf-8") for p in leaf_payloads])
    return {
        "schema": "wheelcap-rfc6962-receipt-v1",
        "authentication": "unauthenticated_integrity_checksum_only",
        "tool_version": __version__,
        "target": scan.target,
        "artifact_sha256": scan.artifact_sha256,
        "tree_size": len(leaf_payloads),
        "merkle_root_sha256": root_hex,
        "leaves_jcs": leaf_payloads,
    }


def verify_rfc6962_receipt(receipt: Dict[str, Any]) -> Dict[str, Any]:
    """Verify an offline RFC 6962 receipt deterministically with zero external dependencies."""
    leaves = receipt.get("leaves_jcs")
    claimed_root = receipt.get("merkle_root_sha256")
    claimed_size = receipt.get("tree_size")
    if not isinstance(leaves, list) or not isinstance(claimed_root, str):
        return {"verified": False, "reason": "MALFORMED_RECEIPT"}
    computed = rfc6962_merkle_root([str(x).encode("utf-8") for x in leaves])
    size_ok = claimed_size == len(leaves)
    root_ok = computed == claimed_root
    ok = size_ok and root_ok
    if ok:
        reason = "RFC6962_ROOT_MATCH"
    elif not root_ok:
        reason = "RFC6962_ROOT_MISMATCH"
    else:
        reason = "RFC6962_TREE_SIZE_MISMATCH"
    return {
        "verified": ok,
        "tree_size": len(leaves),
        "claimed_root_sha256": claimed_root,
        "computed_root_sha256": computed,
        "reason": reason,
    }
