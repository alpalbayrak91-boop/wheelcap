# SPDX-License-Identifier: MIT
"""PEP 770 CycloneDX 1.6, OASIS SARIF 2.1.0, SLSA v1.0 Provenance, RFC 8785 JCS, and RFC 6962 Merkle emitters."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
import re
import urllib.parse
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence

from . import __version__
from .diff import DiffResult
from .extractor import ScanResult
from .taxonomy import CAPABILITY_SEVERITY, CAPABILITY_TAXONOMY

_HEX64_RE = re.compile(r"\A[0-9a-f]{64}\Z")

_JCS_SHORT_ESCAPES: Dict[int, str] = {
    0x08: "\\b",
    0x09: "\\t",
    0x0A: "\\n",
    0x0C: "\\f",
    0x0D: "\\r",
    0x22: '\\"',
    0x5C: "\\\\",
}


def _jcs_check_no_surrogates(s: str) -> None:
    for ch in s:
        cp = ord(ch)
        if 0xD800 <= cp <= 0xDFFF:
            raise ValueError("SURROGATE_CODEPOINT_REJECTED")


def _jcs_encode_str(s: str) -> str:
    """RFC 8785 Section 3.2.2.2 string serialization (literal UTF-8, lone surrogates rejected)."""
    out: List[str] = ['"']
    for ch in s:
        cp = ord(ch)
        if 0xD800 <= cp <= 0xDFFF:
            raise ValueError("SURROGATE_CODEPOINT_REJECTED")
        esc = _JCS_SHORT_ESCAPES.get(cp)
        if esc is not None:
            out.append(esc)
        elif cp < 0x20:
            out.append(f"\\u{cp:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _jcs_format_float(val: float) -> str:
    """RFC 8785 Section 3.2.2.3 / ECMA-262 Section 7.1.12.1 Number::toString IEEE-754 formatter."""
    if not math.isfinite(val):
        raise ValueError("NON_FINITE_FLOAT")
    if val == 0.0:
        return "0"
    sign = "-" if val < 0.0 else ""
    av = -val if val < 0.0 else val

    # Python repr(float) uses David Gay's shortest round-trip dtoa significand
    s = repr(av).lower()
    if "e" in s:
        mant, exp_s = s.split("e", 1)
        exp10 = int(exp_s)
    else:
        mant, exp10 = s, 0

    if "." in mant:
        int_p, frac_p = mant.split(".", 1)
        raw_digits = int_p + frac_p
        dec_shift = -len(frac_p)
    else:
        raw_digits = mant
        dec_shift = 0

    stripped = raw_digits.lstrip("0")
    k_digits = stripped.rstrip("0")
    trailing_zeros = len(stripped) - len(k_digits)
    k = len(k_digits)
    n = k + exp10 + dec_shift + trailing_zeros

    if k <= n <= 21:
        body = k_digits + ("0" * (n - k))
    elif 0 < n <= 21:
        body = k_digits[:n] + "." + k_digits[n:]
    elif -6 < n <= 0:
        body = "0." + ("0" * (-n)) + k_digits
    else:
        e = n - 1
        e_sign = "+" if e >= 0 else "-"
        m_str = k_digits if k == 1 else (k_digits[0] + "." + k_digits[1:])
        body = f"{m_str}e{e_sign}{abs(e)}"
    return sign + body


def _jcs_utf16_sort_key(k: Any) -> bytes:
    if not isinstance(k, str):
        raise TypeError(f"JCS_KEY_NOT_STR:{type(k).__name__}")
    _jcs_check_no_surrogates(k)
    return k.encode("utf-16-be")


def jcs_canonical(obj: Any) -> str:
    """RFC 8785 deterministic JSON Canonicalization Scheme (ECMA-262 numbers, literal UTF-8, UTF-16BE key sort)."""
    if obj is None:
        return "null"
    if isinstance(obj, bool):
        return "true" if obj else "false"
    if isinstance(obj, int):
        return str(obj)
    if isinstance(obj, float):
        return _jcs_format_float(obj)
    if isinstance(obj, str):
        return _jcs_encode_str(obj)
    if isinstance(obj, (list, tuple)):
        return "[" + ",".join(jcs_canonical(x) for x in obj) + "]"
    if isinstance(obj, dict):
        keys = sorted(obj.keys(), key=_jcs_utf16_sort_key)
        return "{" + ",".join(_jcs_encode_str(k) + ":" + jcs_canonical(obj[k]) for k in keys) + "}"
    raise TypeError(type(obj).__name__)


def _is_strict_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def rfc6962_leaf_hash(payload: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + payload).digest()


def rfc6962_node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def _largest_power_of_two_less_than(n: int) -> int:
    k = 1
    while (k << 1) < n:
        k <<= 1
    return k


def rfc6962_merkle_root(leaves: Sequence[bytes]) -> str:
    n = len(leaves)
    if n == 0:
        return hashlib.sha256(b"").hexdigest()
    if n == 1:
        return rfc6962_leaf_hash(leaves[0]).hex()
    k = _largest_power_of_two_less_than(n)
    left = bytes.fromhex(rfc6962_merkle_root(leaves[:k]))
    right = bytes.fromhex(rfc6962_merkle_root(leaves[k:]))
    return rfc6962_node_hash(left, right).hex()


def rfc6962_inclusion_proof(leaves: Sequence[bytes], leaf_index: int) -> List[str]:
    """Compute RFC 6962 Section 2.1.1 Merkle audit path (inclusion proof) for leaf_index."""
    if not _is_strict_int(leaf_index):
        raise TypeError("LEAF_INDEX_MUST_BE_INT")
    n = len(leaves)
    if not (0 <= leaf_index < n):
        raise IndexError("LEAF_INDEX_OUT_OF_RANGE")
    if n == 1:
        return []
    k = _largest_power_of_two_less_than(n)
    if leaf_index < k:
        sub_path = rfc6962_inclusion_proof(leaves[:k], leaf_index)
        sibling_root = rfc6962_merkle_root(leaves[k:])
        return sub_path + [sibling_root]
    sub_path = rfc6962_inclusion_proof(leaves[k:], leaf_index - k)
    sibling_root = rfc6962_merkle_root(leaves[:k])
    return sub_path + [sibling_root]


def verify_rfc6962_inclusion_proof(
    leaf: bytes,
    leaf_index: int,
    tree_size: int,
    audit_path_hex: Sequence[str],
    expected_root_hex: str,
) -> bool:
    """Verify an RFC 6962 Section 2.1.1 Merkle audit path in O(log2 N) hash operations."""
    if not isinstance(leaf, (bytes, bytearray)):
        return False
    if not _is_strict_int(leaf_index) or not _is_strict_int(tree_size):
        return False
    if tree_size <= 0 or not (0 <= leaf_index < tree_size):
        return False
    if not isinstance(expected_root_hex, str) or not _HEX64_RE.match(expected_root_hex.lower()):
        return False
    if not isinstance(audit_path_hex, (list, tuple)) or not all(isinstance(h, str) for h in audit_path_hex):
        return False

    fn = leaf_index
    sn = tree_size - 1
    cur = rfc6962_leaf_hash(bytes(leaf))
    for sibling_hex in audit_path_hex:
        if sn == 0 or not _HEX64_RE.match(sibling_hex.lower()):
            return False
        sibling = bytes.fromhex(sibling_hex)
        if (fn & 1) == 1 or fn == sn:
            cur = rfc6962_node_hash(sibling, cur)
            while fn != 0 and (fn & 1) == 0:
                fn >>= 1
                sn >>= 1
        else:
            cur = rfc6962_node_hash(cur, sibling)
        fn >>= 1
        sn >>= 1
    return sn == 0 and cur.hex() == expected_root_hex.lower()


def build_cyclonedx_pep770(
    scan: ScanResult,
    *,
    package_name: str = "audited-package",
    package_version: str = "0.0.0",
    timestamp_utc: Optional[str] = None,
    diff: Optional[DiffResult] = None,
) -> Dict[str, Any]:
    """Build a PEP 770-compatible OWASP CycloneDX 1.6 SBOM enriched with capability and taxonomy metadata."""
    ts = timestamp_utc or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    ohm_set = sorted({f.ohm_taxonomy for f in scan.findings if f.ohm_taxonomy})
    gu_set = sorted({f.gu_taxonomy for f in scan.findings if f.gu_taxonomy})
    obf_count = sum(1 for f in scan.findings if f.obfuscated)

    props: List[Dict[str, str]] = [
        {"name": "wheelcap:schema", "value": "wheelcap-pep770-v1"},
        {"name": "wheelcap:spec_release", "value": __version__},
        {"name": "wheelcap:target_kind", "value": scan.target_kind},
        {"name": "wheelcap:files_scanned", "value": str(scan.files_scanned)},
        {"name": "wheelcap:python_files", "value": str(scan.python_files)},
        {"name": "wheelcap:max_severity", "value": str(scan.max_severity)},
        {"name": "wheelcap:capabilities_csv", "value": ",".join(scan.capabilities) if scan.capabilities else "none"},
        {"name": "wheelcap:obfuscated_findings", "value": str(obf_count)},
        {"name": "wheelcap:record_anomalies", "value": str(len(scan.record_anomalies))},
        {"name": "wheelcap:taxonomy:ohm2020", "value": ",".join(ohm_set) if ohm_set else "none"},
        {"name": "wheelcap:taxonomy:gu2023", "value": ",".join(gu_set) if gu_set else "none"},
    ]
    for cap, count in sorted(scan.capability_counts.items()):
        props.append({"name": f"wheelcap:capability:{cap}", "value": str(count)})

    if diff is not None:
        props.extend(
            [
                {"name": "wheelcap:diff:verdict", "value": diff.verdict},
                {"name": "wheelcap:diff:risk_escalation", "value": diff.risk_escalation},
                {"name": "wheelcap:diff:added_capabilities", "value": ",".join(diff.added_capabilities) if diff.added_capabilities else "none"},
                {"name": "wheelcap:diff:phantom_files", "value": ",".join(diff.phantom_python_files) if diff.phantom_python_files else "none"},
            ]
        )

    comp_entry: Dict[str, Any] = {
        "type": "library",
        "name": package_name,
        "version": package_version,
        "purl": f"pkg:pypi/{package_name}@{package_version}",
        "properties": props,
    }
    if scan.artifact_sha256:
        comp_entry["hashes"] = [{"alg": "SHA-256", "content": scan.artifact_sha256}]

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
            "component": comp_entry,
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


def _build_sarif_rules() -> List[Dict[str, Any]]:
    rules: List[Dict[str, Any]] = []
    for cap in sorted(CAPABILITY_SEVERITY.keys()):
        sev = CAPABILITY_SEVERITY[cap]
        ohm, gu, cwe = CAPABILITY_TAXONOMY[cap]
        level = "error" if sev >= 4 else ("warning" if sev >= 2 else "note")
        rules.append(
            {
                "id": f"wheelcap/{cap}",
                "shortDescription": {"text": f"WheelCap static capability class: {cap} (severity {sev}/5)"},
                "defaultConfiguration": {"level": level},
                "properties": {
                    "tags": ["security", "supply-chain", cwe, ohm, gu],
                    "ohm_2020_ref": ohm,
                    "gu_2023_ref": gu,
                    "cwe_id": cwe,
                },
            }
        )
    rules.append(
        {
            "id": "wheelcap/phantom_wheel_file",
            "shortDescription": {"text": "Code-bearing member present in wheel archive but absent from source baseline"},
            "defaultConfiguration": {"level": "error"},
            "properties": {
                "tags": ["security", "supply-chain", "CWE-506", "Ohm2020-BKC-OBFUSCATION", "Gu2023-PHANTOM-ARTIFACT"],
            },
        }
    )
    rules.append(
        {
            "id": "wheelcap/record_anomaly",
            "shortDescription": {"text": "PEP 427 .dist-info/RECORD integrity mismatch or unlisted wheel member"},
            "defaultConfiguration": {"level": "error"},
            "properties": {
                "tags": ["security", "supply-chain", "CWE-494", "Ohm2020-BKC-OBFUSCATION", "Gu2023-PHANTOM-ARTIFACT"],
            },
        }
    )
    return rules


_SARIF_MAX_UNQUOTE_ROUNDS = 4
_SARIF_PCT_HEX_RE = re.compile(r"%[0-9A-Fa-f]{2}")
_SARIF_URI_SCHEME_RE = re.compile(r"\A[A-Za-z][A-Za-z0-9+.-]*://+")
_SARIF_DANGEROUS_SCHEME_RE = re.compile(r"\A(?:javascript|data|vbscript|file):", re.IGNORECASE)
_SARIF_WIN_DRIVE_RE = re.compile(r"\A[A-Za-z]:/?")
_SARIF_RFC3986_SAFE = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"


def _sanitize_sarif_uri_once(s: str) -> tuple[str, bool]:
    exceeded_depth = False
    for _ in range(_SARIF_MAX_UNQUOTE_ROUNDS):
        decoded = urllib.parse.unquote(s)
        if decoded == s:
            break
        s = decoded
    else:
        if _SARIF_PCT_HEX_RE.search(s):
            exceeded_depth = True
            s = _SARIF_PCT_HEX_RE.sub("_pct_", s)

    s = s.replace("\\", "/")
    s = "".join(ch for ch in s if ord(ch) >= 0x20 and ord(ch) != 0x7F)

    while True:
        prev = s
        s = s.split("#", 1)[0].split("?", 1)[0].strip()
        if _SARIF_URI_SCHEME_RE.match(s):
            s = _SARIF_URI_SCHEME_RE.sub("", s)
        if _SARIF_DANGEROUS_SCHEME_RE.match(s):
            s = _SARIF_DANGEROUS_SCHEME_RE.sub("", s)
        if _SARIF_WIN_DRIVE_RE.match(s):
            s = _SARIF_WIN_DRIVE_RE.sub("", s)
        while s.startswith("./"):
            s = s[2:]
        s = s.strip().strip("/")
        if s == prev:
            break

    parts: List[str] = []
    parent_escapes = 0
    for raw_seg in s.split("/"):
        seg = raw_seg.strip()
        if seg == "" or seg == ".":
            continue
        if seg == "..":
            if parts:
                parts.pop()
            else:
                parent_escapes += 1
        else:
            parts.append(urllib.parse.quote(seg, safe=_SARIF_RFC3986_SAFE))

    prefix: List[str] = []
    if exceeded_depth:
        prefix.append("_encoded_depth_exceeded_")
    if parent_escapes > 0:
        prefix.extend(["_parent_"] * parent_escapes)
    final_parts = prefix + parts
    return ("/".join(final_parts) if final_parts else "unknown"), exceeded_depth


def sanitize_sarif_artifact_uri(artifact_uri: Any) -> str:
    """Idempotent, traversal-free, RFC 3986 relative SARIF 2.1.0 artifactLocation.uri sanitizer."""
    cur = str(artifact_uri if artifact_uri is not None else "")
    for _ in range(4):
        nxt, _ = _sanitize_sarif_uri_once(cur)
        if nxt == cur:
            return nxt
        cur = nxt
    return cur


def build_sarif_report(scan: ScanResult, diff: Optional[DiffResult] = None) -> Dict[str, Any]:
    """Emit OASIS SARIF 2.1.0 report suitable for GitHub Code Scanning and CI/CD gating."""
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
                            "artifactLocation": {"uri": sanitize_sarif_artifact_uri(f["file"])},
                            "region": {"startLine": max(1, int(f["line"]))},
                        }
                    }
                ],
                "properties": {
                    "obfuscated": bool(f.get("obfuscated", False)),
                    "ohm_taxonomy": str(f.get("ohm_taxonomy", "")),
                    "gu_taxonomy": str(f.get("gu_taxonomy", "")),
                    "cwe_id": str(f.get("cwe_id", "")),
                },
            }
        )

    if diff is not None:
        for phantom in diff.phantom_python_files:
            results.append(
                {
                    "ruleId": "wheelcap/phantom_wheel_file",
                    "level": "error",
                    "message": {
                        "text": f"Code or persistence file present in candidate wheel/package but absent in baseline source: {phantom}"
                    },
                    "locations": [{"physicalLocation": {"artifactLocation": {"uri": sanitize_sarif_artifact_uri(phantom)}, "region": {"startLine": 1}}}],
                    "properties": {
                        "ohm_taxonomy": "Ohm2020-BKC-OBFUSCATION",
                        "gu_taxonomy": "Gu2023-PHANTOM-ARTIFACT",
                        "cwe_id": "CWE-506",
                    },
                }
            )

    anomalies = diff.record_anomalies if diff is not None else scan.record_anomalies
    for anom in anomalies:
        uri_guess = anom.split(":", 1)[1] if ":" in anom else scan.target
        results.append(
            {
                "ruleId": "wheelcap/record_anomaly",
                "level": "error",
                "message": {"text": f"PEP 427 .dist-info/RECORD integrity violation: {anom}"},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": sanitize_sarif_artifact_uri(uri_guess)}, "region": {"startLine": 1}}}],
                "properties": {
                    "ohm_taxonomy": "Ohm2020-BKC-OBFUSCATION",
                    "gu_taxonomy": "Gu2023-PHANTOM-ARTIFACT",
                    "cwe_id": "CWE-494",
                },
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
                        "rules": _build_sarif_rules(),
                    }
                },
                "results": results,
            }
        ],
    }


def dsse_pae(payload_type: str, payload: bytes) -> bytes:
    """DSSEv1 Pre-Authentication Encoding (PAE) per Dead Simple Signing Envelope specification."""
    pt_bytes = payload_type.encode("utf-8")
    return (
        b"DSSEv1 "
        + str(len(pt_bytes)).encode("ascii")
        + b" "
        + pt_bytes
        + b" "
        + str(len(payload)).encode("ascii")
        + b" "
        + payload
    )


def build_slsa_v1_provenance(
    scan: ScanResult,
    *,
    diff: Optional[DiffResult] = None,
    baseline: Optional[ScanResult] = None,
    package_name: str = "audited-package",
    package_version: str = "0.0.0",
    builder_id: str = "https://github.com/alpalbayrak91-boop/wheelcap@v2.0.0",
    timestamp_utc: Optional[str] = None,
) -> Dict[str, Any]:
    """Build an in-toto v1 Statement carrying a SLSA v1.0 Provenance predicate."""
    ts = timestamp_utc or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    receipt = build_rfc6962_receipt(scan, diff=diff)
    subject_sha = scan.artifact_sha256 or hashlib.sha256(jcs_canonical(scan.file_hashes).encode("utf-8")).hexdigest()

    resolved_deps: List[Dict[str, Any]] = []
    if baseline is not None:
        base_sha = baseline.artifact_sha256 or hashlib.sha256(jcs_canonical(baseline.file_hashes).encode("utf-8")).hexdigest()
        resolved_deps.append(
            {
                "uri": f"wheelcap+baseline://{baseline.target_kind}/{baseline.target}",
                "digest": {"sha256": base_sha},
            }
        )

    return {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [
            {
                "name": f"pkg:pypi/{package_name}@{package_version}",
                "digest": {"sha256": subject_sha},
            }
        ],
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {
            "buildDefinition": {
                "buildType": "https://alpalbayrak91-boop.github.io/wheelcap/slsa-diff-gate/v2",
                "externalParameters": {
                    "target": scan.target,
                    "target_kind": scan.target_kind,
                    "baseline_target": diff.baseline_target if diff is not None else "",
                },
                "internalParameters": {
                    "wheelcap_version": __version__,
                    "capabilities": list(scan.capabilities),
                    "max_severity": scan.max_severity,
                    "verdict": diff.verdict if diff is not None else ("CAPABILITY_ESCALATION" if scan.record_anomalies else "SCANNED"),
                    "risk_escalation": diff.risk_escalation if diff is not None else "NONE",
                    "record_anomalies": list(scan.record_anomalies),
                },
                "resolvedDependencies": resolved_deps,
            },
            "runDetails": {
                "builder": {
                    "id": builder_id,
                    "version": {"wheelcap": __version__},
                },
                "metadata": {
                    "invocationId": receipt["merkle_root_sha256"],
                    "startedOn": ts,
                    "finishedOn": ts,
                },
            },
        },
    }


def wrap_dsse_envelope(
    statement: Dict[str, Any],
    *,
    hmac_key: Optional[bytes] = None,
    key_id: str = "wheelcap-ci-hmac-sha256",
) -> Dict[str, Any]:
    """Wrap an in-toto v1 SLSA statement into a DSSE envelope with optional HMAC-SHA256 authentication."""
    payload_type = "application/vnd.in-toto+json"
    raw_payload = jcs_canonical(statement).encode("utf-8")
    payload_b64 = base64.b64encode(raw_payload).decode("ascii")
    signatures: List[Dict[str, str]] = []
    if hmac_key is not None:
        pae_bytes = dsse_pae(payload_type, raw_payload)
        sig_bytes = hmac.new(hmac_key, pae_bytes, hashlib.sha256).digest()
        signatures.append(
            {
                "keyid": key_id,
                "sig": base64.b64encode(sig_bytes).decode("ascii"),
            }
        )
    return {
        "payloadType": payload_type,
        "payload": payload_b64,
        "signatures": signatures,
    }


def verify_slsa_v1_provenance(
    statement_or_envelope: Dict[str, Any],
    *,
    expected_subject_sha256: Optional[str] = None,
    hmac_key: Optional[bytes] = None,
) -> Dict[str, Any]:
    """Fail-closed verifier for SLSA v1.0 Provenance in-toto v1 statements and DSSEv1 envelopes."""
    if not isinstance(statement_or_envelope, dict):
        return {"verified": False, "reason": "MALFORMED_STATEMENT"}
    stmt: Dict[str, Any]
    if "payloadType" in statement_or_envelope and "payload" in statement_or_envelope:
        pt = statement_or_envelope.get("payloadType")
        if pt != "application/vnd.in-toto+json":
            return {"verified": False, "reason": "UNSUPPORTED_DSSE_PAYLOAD_TYPE"}
        if not isinstance(statement_or_envelope["payload"], str):
            return {"verified": False, "reason": "MALFORMED_DSSE_PAYLOAD"}
        try:
            raw_payload = base64.b64decode(statement_or_envelope["payload"], validate=True)
            stmt = json.loads(raw_payload.decode("utf-8"))
        except Exception:
            return {"verified": False, "reason": "MALFORMED_DSSE_PAYLOAD"}
        if not isinstance(stmt, dict):
            return {"verified": False, "reason": "MALFORMED_DSSE_PAYLOAD"}
        if hmac_key is not None:
            sigs = statement_or_envelope.get("signatures")
            if not isinstance(sigs, list) or not sigs:
                return {"verified": False, "reason": "MISSING_DSSE_SIGNATURE"}
            expected_mac = hmac.new(hmac_key, dsse_pae(pt, raw_payload), hashlib.sha256).digest()
            matched = False
            for entry in sigs:
                if isinstance(entry, dict) and isinstance(entry.get("sig"), str):
                    try:
                        cand_sig = base64.b64decode(entry["sig"], validate=True)
                    except Exception:
                        continue
                    if hmac.compare_digest(cand_sig, expected_mac):
                        matched = True
                        break
            if not matched:
                return {"verified": False, "reason": "INVALID_DSSE_SIGNATURE"}
    else:
        if hmac_key is not None:
            return {"verified": False, "reason": "UNSIGNED_STATEMENT_REJECTED"}
        stmt = statement_or_envelope

    if stmt.get("_type") != "https://in-toto.io/Statement/v1":
        return {"verified": False, "reason": "INVALID_INTOTO_STATEMENT_TYPE"}
    if stmt.get("predicateType") != "https://slsa.dev/provenance/v1":
        return {"verified": False, "reason": "INVALID_SLSA_PREDICATE_TYPE"}

    subjects = stmt.get("subject")
    if not isinstance(subjects, list) or not subjects:
        return {"verified": False, "reason": "MISSING_SLSA_SUBJECT"}
    first_digest = subjects[0].get("digest", {}) if isinstance(subjects[0], dict) else {}
    sha256_val = first_digest.get("sha256", "") if isinstance(first_digest, dict) else ""
    if not isinstance(sha256_val, str) or not _HEX64_RE.match(sha256_val.lower()):
        return {"verified": False, "reason": "INVALID_SUBJECT_SHA256"}
    if expected_subject_sha256 is not None and sha256_val.lower() != expected_subject_sha256.lower():
        return {"verified": False, "reason": "SUBJECT_SHA256_MISMATCH"}

    pred = stmt.get("predicate")
    if not isinstance(pred, dict):
        return {"verified": False, "reason": "MISSING_SLSA_PREDICATE"}
    builder = pred.get("runDetails", {}).get("builder", {}) if isinstance(pred.get("runDetails"), dict) else {}
    builder_id = builder.get("id", "") if isinstance(builder, dict) else ""
    if not isinstance(builder_id, str) or not builder_id.strip():
        return {"verified": False, "reason": "MISSING_SLSA_BUILDER_ID"}

    return {
        "verified": True,
        "reason": "SLSA_V1_PROVENANCE_VALID",
        "subject_sha256": sha256_val.lower(),
        "builder_id": builder_id,
    }


def build_rfc6962_receipt(scan: ScanResult, diff: Optional[DiffResult] = None) -> Dict[str, Any]:
    """Generate an offline-verifiable RFC 6962 Merkle receipt over file hashes, findings, and anomalies."""
    leaf_payloads: List[str] = []
    for relpath, digest in sorted(scan.file_hashes.items()):
        leaf_payloads.append(jcs_canonical({"kind": "file", "path": relpath, "sha256": digest}))
    for f in scan.findings:
        leaf_payloads.append(jcs_canonical({"kind": "finding", **f.to_dict()}))
    for anom in scan.record_anomalies:
        leaf_payloads.append(jcs_canonical({"kind": "record_anomaly", "anomaly": anom}))
    if diff is not None:
        leaf_payloads.append(
            jcs_canonical(
                {
                    "kind": "diff_verdict",
                    "verdict": diff.verdict,
                    "risk_escalation": diff.risk_escalation,
                    "added_capabilities": diff.added_capabilities,
                    "phantom_python_files": diff.phantom_python_files,
                    "record_anomalies": diff.record_anomalies,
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
    """Verify an offline RFC 6962 receipt deterministically with strict type and hex validation."""
    if not isinstance(receipt, dict):
        return {"verified": False, "reason": "MALFORMED_RECEIPT"}
    leaves = receipt.get("leaves_jcs")
    claimed_root = receipt.get("merkle_root_sha256")
    claimed_size = receipt.get("tree_size")

    if (
        not isinstance(leaves, list)
        or not all(isinstance(x, str) for x in leaves)
        or not _is_strict_int(claimed_size)
        or claimed_size < 0
        or not isinstance(claimed_root, str)
        or not _HEX64_RE.match(claimed_root.lower())
    ):
        return {"verified": False, "reason": "MALFORMED_RECEIPT"}

    try:
        for item in leaves:
            _jcs_check_no_surrogates(item)
        leaf_bytes = [item.encode("utf-8") for item in leaves]
    except ValueError:
        return {"verified": False, "reason": "MALFORMED_RECEIPT"}

    computed = rfc6962_merkle_root(leaf_bytes)
    size_ok = claimed_size == len(leaves)
    root_ok = computed == claimed_root.lower()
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
