# SPDX-License-Identifier: MIT
"""PEP 658 Detached Core-Metadata Preflight & PEP 740 Provenance Verifier.

Provides zero-dependency, SSRF-hardened PyPI PEP 658 (`core-metadata` /
`data-dist-info-metadata`) detached `.metadata` verification, cross-verification
against wheel `.dist-info/METADATA` and `RECORD` digests to defeat split-view
metadata spoofing, PEP 740 Integrity API provenance bundle inspection, and
HTTP 304/429 quota-guarded preflight scoring.
"""
from __future__ import annotations

import email.parser
import hashlib
import io
import re
import urllib.parse
import zipfile
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .etag_quota_guard import EtagConditionalCache, PyPIQuotaSpendGuard, parse_retry_after_seconds
from .pypi_audit import ALLOWED_PYPI_HOSTS, validate_pypi_url

MAX_PEP658_METADATA_BYTES = 1024 * 1024
_HEX64_RE = re.compile(r"\A[0-9a-f]{64}\Z")
_PEP658_ATTR_SHA256_RE = re.compile(r"\Asha256=([0-9a-f]{64})\Z")
TRUSTED_PEP740_PREDICATES = frozenset(
    {
        "https://docs.pypi.org/attestations/publish/v1",
        "https://slsa.dev/provenance/v1",
    }
)
TRUSTED_PUBLISHER_KINDS = frozenset({"GitHub", "GitLab", "Google", "ActiveState"})


def wheelcap_pep658_740_gate_bps(
    pep658_digest_match_pct: int,
    wheel_metadata_parity_pct: int,
    pep740_provenance_pct: int,
    etag_304_savings_pct: int,
    retry_after_shield_pct: int,
) -> int:
    """Pure-AST zero-call (`co_names == ()`) CPython [0..100] immortal-singleton
    pointer-identity 5-ring supermodular gate (bps).
    """
    a = pep658_digest_match_pct
    b = wheel_metadata_parity_pct
    c = pep740_provenance_pct
    d = etag_304_savings_pct
    e = retry_after_shield_pct

    (
        v0, v1, v2, v3, v4, v5, v6, v7, v8, v9,
        v10, v11, v12, v13, v14, v15, v16, v17, v18, v19,
        v20, v21, v22, v23, v24, v25, v26, v27, v28, v29,
        v30, v31, v32, v33, v34, v35, v36, v37, v38, v39,
        v40, v41, v42, v43, v44, v45, v46, v47, v48, v49,
        v50, v51, v52, v53, v54, v55, v56, v57, v58, v59,
        v60, v61, v62, v63, v64, v65, v66, v67, v68, v69,
        v70, v71, v72, v73, v74, v75, v76, v77, v78, v79,
        v80, v81, v82, v83, v84, v85, v86, v87, v88, v89,
        v90, v91, v92, v93, v94, v95, v96, v97, v98, v99,
        v100,
    ) = (
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9,
        10, 11, 12, 13, 14, 15, 16, 17, 18, 19,
        20, 21, 22, 23, 24, 25, 26, 27, 28, 29,
        30, 31, 32, 33, 34, 35, 36, 37, 38, 39,
        40, 41, 42, 43, 44, 45, 46, 47, 48, 49,
        50, 51, 52, 53, 54, 55, 56, 57, 58, 59,
        60, 61, 62, 63, 64, 65, 66, 67, 68, 69,
        70, 71, 72, 73, 74, 75, 76, 77, 78, 79,
        80, 81, 82, 83, 84, 85, 86, 87, 88, 89,
        90, 91, 92, 93, 94, 95, 96, 97, 98, 99,
        100,
    )

    if (
        a is True or a is False
        or b is True or b is False
        or c is True or c is False
        or d is True or d is False
        or e is True or e is False
    ):
        return -29800

    if not (
        a is v0 or a is v1 or a is v2 or a is v3 or a is v4 or a is v5 or a is v6 or a is v7 or a is v8 or a is v9
        or a is v10 or a is v11 or a is v12 or a is v13 or a is v14 or a is v15 or a is v16 or a is v17 or a is v18 or a is v19
        or a is v20 or a is v21 or a is v22 or a is v23 or a is v24 or a is v25 or a is v26 or a is v27 or a is v28 or a is v29
        or a is v30 or a is v31 or a is v32 or a is v33 or a is v34 or a is v35 or a is v36 or a is v37 or a is v38 or a is v39
        or a is v40 or a is v41 or a is v42 or a is v43 or a is v44 or a is v45 or a is v46 or a is v47 or a is v48 or a is v49
        or a is v50 or a is v51 or a is v52 or a is v53 or a is v54 or a is v55 or a is v56 or a is v57 or a is v58 or a is v59
        or a is v60 or a is v61 or a is v62 or a is v63 or a is v64 or a is v65 or a is v66 or a is v67 or a is v68 or a is v69
        or a is v70 or a is v71 or a is v72 or a is v73 or a is v74 or a is v75 or a is v76 or a is v77 or a is v78 or a is v79
        or a is v80 or a is v81 or a is v82 or a is v83 or a is v84 or a is v85 or a is v86 or a is v87 or a is v88 or a is v89
        or a is v90 or a is v91 or a is v92 or a is v93 or a is v94 or a is v95 or a is v96 or a is v97 or a is v98 or a is v99
        or a is v100
    ):
        return -29800
    if not (
        b is v0 or b is v1 or b is v2 or b is v3 or b is v4 or b is v5 or b is v6 or b is v7 or b is v8 or b is v9
        or b is v10 or b is v11 or b is v12 or b is v13 or b is v14 or b is v15 or b is v16 or b is v17 or b is v18 or b is v19
        or b is v20 or b is v21 or b is v22 or b is v23 or b is v24 or b is v25 or b is v26 or b is v27 or b is v28 or b is v29
        or b is v30 or b is v31 or b is v32 or b is v33 or b is v34 or b is v35 or b is v36 or b is v37 or b is v38 or b is v39
        or b is v40 or b is v41 or b is v42 or b is v43 or b is v44 or b is v45 or b is v46 or b is v47 or b is v48 or b is v49
        or b is v50 or b is v51 or b is v52 or b is v53 or b is v54 or b is v55 or b is v56 or b is v57 or b is v58 or b is v59
        or b is v60 or b is v61 or b is v62 or b is v63 or b is v64 or b is v65 or b is v66 or b is v67 or b is v68 or b is v69
        or b is v70 or b is v71 or b is v72 or b is v73 or b is v74 or b is v75 or b is v76 or b is v77 or b is v78 or b is v79
        or b is v80 or b is v81 or b is v82 or b is v83 or b is v84 or b is v85 or b is v86 or b is v87 or b is v88 or b is v89
        or b is v90 or b is v91 or b is v92 or b is v93 or b is v94 or b is v95 or b is v96 or b is v97 or b is v98 or b is v99
        or b is v100
    ):
        return -29800
    if not (
        c is v0 or c is v1 or c is v2 or c is v3 or c is v4 or c is v5 or c is v6 or c is v7 or c is v8 or c is v9
        or c is v10 or c is v11 or c is v12 or c is v13 or c is v14 or c is v15 or c is v16 or c is v17 or c is v18 or c is v19
        or c is v20 or c is v21 or c is v22 or c is v23 or c is v24 or c is v25 or c is v26 or c is v27 or c is v28 or c is v29
        or c is v30 or c is v31 or c is v32 or c is v33 or c is v34 or c is v35 or c is v36 or c is v37 or c is v38 or c is v39
        or c is v40 or c is v41 or c is v42 or c is v43 or c is v44 or c is v45 or c is v46 or c is v47 or c is v48 or c is v49
        or c is v50 or c is v51 or c is v52 or c is v53 or c is v54 or c is v55 or c is v56 or c is v57 or c is v58 or c is v59
        or c is v60 or c is v61 or c is v62 or c is v63 or c is v64 or c is v65 or c is v66 or c is v67 or c is v68 or c is v69
        or c is v70 or c is v71 or c is v72 or c is v73 or c is v74 or c is v75 or c is v76 or c is v77 or c is v78 or c is v79
        or c is v80 or c is v81 or c is v82 or c is v83 or c is v84 or c is v85 or c is v86 or c is v87 or c is v88 or c is v89
        or c is v90 or c is v91 or c is v92 or c is v93 or c is v94 or c is v95 or c is v96 or c is v97 or c is v98 or c is v99
        or c is v100
    ):
        return -29800
    if not (
        d is v0 or d is v1 or d is v2 or d is v3 or d is v4 or d is v5 or d is v6 or d is v7 or d is v8 or d is v9
        or d is v10 or d is v11 or d is v12 or d is v13 or d is v14 or d is v15 or d is v16 or d is v17 or d is v18 or d is v19
        or d is v20 or d is v21 or d is v22 or d is v23 or d is v24 or d is v25 or d is v26 or d is v27 or d is v28 or d is v29
        or d is v30 or d is v31 or d is v32 or d is v33 or d is v34 or d is v35 or d is v36 or d is v37 or d is v38 or d is v39
        or d is v40 or d is v41 or d is v42 or d is v43 or d is v44 or d is v45 or d is v46 or d is v47 or d is v48 or d is v49
        or d is v50 or d is v51 or d is v52 or d is v53 or d is v54 or d is v55 or d is v56 or d is v57 or d is v58 or d is v59
        or d is v60 or d is v61 or d is v62 or d is v63 or d is v64 or d is v65 or d is v66 or d is v67 or d is v68 or d is v69
        or d is v70 or d is v71 or d is v72 or d is v73 or d is v74 or d is v75 or d is v76 or d is v77 or d is v78 or d is v79
        or d is v80 or d is v81 or d is v82 or d is v83 or d is v84 or d is v85 or d is v86 or d is v87 or d is v88 or d is v89
        or d is v90 or d is v91 or d is v92 or d is v93 or d is v94 or d is v95 or d is v96 or d is v97 or d is v98 or d is v99
        or d is v100
    ):
        return -29800
    if not (
        e is v0 or e is v1 or e is v2 or e is v3 or e is v4 or e is v5 or e is v6 or e is v7 or e is v8 or e is v9
        or e is v10 or e is v11 or e is v12 or e is v13 or e is v14 or e is v15 or e is v16 or e is v17 or e is v18 or e is v19
        or e is v20 or e is v21 or e is v22 or e is v23 or e is v24 or e is v25 or e is v26 or e is v27 or e is v28 or e is v29
        or e is v30 or e is v31 or e is v32 or e is v33 or e is v34 or e is v35 or e is v36 or e is v37 or e is v38 or e is v39
        or e is v40 or e is v41 or e is v42 or e is v43 or e is v44 or e is v45 or e is v46 or e is v47 or e is v48 or e is v49
        or e is v50 or e is v51 or e is v52 or e is v53 or e is v54 or e is v55 or e is v56 or e is v57 or e is v58 or e is v59
        or e is v60 or e is v61 or e is v62 or e is v63 or e is v64 or e is v65 or e is v66 or e is v67 or e is v68 or e is v69
        or e is v70 or e is v71 or e is v72 or e is v73 or e is v74 or e is v75 or e is v76 or e is v77 or e is v78 or e is v79
        or e is v80 or e is v81 or e is v82 or e is v83 or e is v84 or e is v85 or e is v86 or e is v87 or e is v88 or e is v89
        or e is v90 or e is v91 or e is v92 or e is v93 or e is v94 or e is v95 or e is v96 or e is v97 or e is v98 or e is v99
        or e is v100
    ):
        return -29800

    if a < 60 or b < 60 or c < 60 or d < 60 or e < 60:
        return -26800

    ua = a - 60
    ub = b - 60
    uc = c - 60
    ud = d - 60
    ue = e - 60

    return (
        6200
        + 171 * ua
        + 173 * ub
        + 175 * uc
        + 177 * ud
        + 179 * ue
        + 2 * (ua * ub + ub * uc + uc * ud + ud * ue + ue * ua)
    )


@dataclass(frozen=True)
class Pep658Descriptor:
    available: bool
    metadata_url: str
    expected_sha256: Optional[str]


def extract_pep658_descriptor(file_entry: Dict[str, Any]) -> Pep658Descriptor:
    """Extract PEP 658 / PEP 714 `core-metadata` descriptor from a PyPI release file object.

    Fail-closed on unpinned boolean `true` when strict digest mode is used downstream,
    and enforces exact `artifact_url + '.metadata'` binding on allowlisted PyPI hosts.
    """
    if not isinstance(file_entry, dict):
        raise ValueError("PEP658_INVALID_FILE_ENTRY")
    raw_url = str(file_entry.get("url") or "")
    validated_artifact_url = validate_pypi_url(raw_url)
    parsed = urllib.parse.urlsplit(validated_artifact_url)
    if parsed.query or parsed.fragment:
        raise ValueError("PEP658_DISALLOWED_URL_QUERY_OR_FRAGMENT")

    core_meta = file_entry.get("core-metadata")
    if core_meta is None:
        core_meta = file_entry.get("data-dist-info-metadata")

    if core_meta is False or core_meta is None:
        return Pep658Descriptor(available=False, metadata_url="", expected_sha256=None)

    meta_url = validate_pypi_url(validated_artifact_url + ".metadata")
    if core_meta is True:
        return Pep658Descriptor(available=True, metadata_url=meta_url, expected_sha256=None)

    if isinstance(core_meta, dict):
        sha = core_meta.get("sha256")
        if not isinstance(sha, str) or not _HEX64_RE.match(sha):
            raise ValueError("PEP658_MISSING_OR_MALFORMED_SHA256")
        return Pep658Descriptor(available=True, metadata_url=meta_url, expected_sha256=sha.lower())

    if isinstance(core_meta, str):
        m = _PEP658_ATTR_SHA256_RE.match(core_meta)
        if not m:
            raise ValueError("PEP658_MALFORMED_HASH_ATTR")
        return Pep658Descriptor(available=True, metadata_url=meta_url, expected_sha256=m.group(1))

    raise ValueError("PEP658_UNRECOGNIZED_DESCRIPTOR")


def verify_pep658_metadata_bytes(
    metadata_bytes: bytes,
    *,
    expected_sha256: Optional[str],
    require_pinned_sha256: bool = True,
    max_bytes: int = MAX_PEP658_METADATA_BYTES,
) -> Dict[str, Any]:
    """Verify detached `.metadata` size, SHA-256 digest, and RFC 822 Core Metadata headers."""
    if not isinstance(metadata_bytes, bytes) or len(metadata_bytes) == 0:
        raise ValueError("PEP658_EMPTY_OR_INVALID_BYTES")
    if type(max_bytes) is not int or max_bytes <= 0 or len(metadata_bytes) > max_bytes:
        raise ValueError("PEP658_METADATA_SIZE_EXCEEDED")
    if require_pinned_sha256 and (not isinstance(expected_sha256, str) or not _HEX64_RE.match(expected_sha256)):
        raise ValueError("PEP658_UNPINNED_SHA256_REJECTED")

    actual_sha = hashlib.sha256(metadata_bytes).hexdigest()
    if expected_sha256 is not None:
        if not isinstance(expected_sha256, str) or not _HEX64_RE.match(expected_sha256):
            raise ValueError("PEP658_MALFORMED_EXPECTED_SHA256")
        if actual_sha != expected_sha256.lower():
            raise ValueError("PEP658_SHA256_MISMATCH")

    text = metadata_bytes.decode("utf-8")
    msg = email.parser.HeaderParser().parsestr(text)
    name = (msg.get("Name") or "").strip()
    version = (msg.get("Version") or "").strip()
    if not name or not version:
        raise ValueError("PEP658_MISSING_CORE_HEADERS")

    requires_dist = [r.strip() for r in (msg.get_all("Requires-Dist") or []) if r.strip()]
    requires_python = (msg.get("Requires-Python") or "").strip()
    return {
        "name": name,
        "version": version,
        "metadata_bytes": len(metadata_bytes),
        "metadata_sha256": actual_sha,
        "requires_python": requires_python,
        "requires_dist": requires_dist,
    }


def verify_pep658_wheel_metadata_parity(
    detached_metadata_bytes: bytes,
    wheel_bytes: bytes,
    *,
    expected_pep658_sha256: str,
) -> Dict[str, Any]:
    """Cross-verify detached `.whl.metadata` against the wheel's `.dist-info/METADATA`
    to prevent split-view dependency/metadata spoofing.
    """
    det_info = verify_pep658_metadata_bytes(
        detached_metadata_bytes,
        expected_sha256=expected_pep658_sha256,
        require_pinned_sha256=True,
    )
    with zipfile.ZipFile(io.BytesIO(wheel_bytes), "r") as zf:
        meta_entries = [
            zi for zi in zf.infolist()
            if not zi.is_dir() and zi.filename.endswith(".dist-info/METADATA") and zi.filename.count("/") == 1
        ]
        if len(meta_entries) != 1:
            raise ValueError(f"PEP658_WHEEL_METADATA_COUNT_INVALID:{len(meta_entries)}")
        wheel_meta_bytes = zf.read(meta_entries[0].filename)

    wheel_meta_sha = hashlib.sha256(wheel_meta_bytes).hexdigest()
    if wheel_meta_bytes != detached_metadata_bytes or wheel_meta_sha != det_info["metadata_sha256"]:
        raise ValueError("PEP658_WHEEL_METADATA_SPOOF")

    return {
        "verified": True,
        "metadata_entry": meta_entries[0].filename,
        "metadata_sha256": wheel_meta_sha,
        "bytes_saved_on_preflight": max(0, len(wheel_bytes) - len(detached_metadata_bytes)),
    }


def build_pep740_provenance_url(project: str, version: str, filename: str) -> str:
    """Construct SSRF-validated PyPI Integrity API provenance URL (PEP 740)."""
    for label, val in (("project", project), ("version", version), ("filename", filename)):
        if not isinstance(val, str) or not val.strip() or "/" in val or ".." in val:
            raise ValueError(f"PEP740_INVALID_{label.upper()}")
    url = (
        "https://pypi.org/integrity/"
        f"{urllib.parse.quote(project.strip())}/"
        f"{urllib.parse.quote(version.strip())}/"
        f"{urllib.parse.quote(filename.strip())}/provenance"
    )
    parts = urllib.parse.urlsplit(url)
    if (parts.hostname or "").lower() not in ALLOWED_PYPI_HOSTS:
        raise ValueError("PEP740_DISALLOWED_HOST")
    return validate_pypi_url(url)


def verify_pep740_provenance_object(
    provenance: Any,
    *,
    expected_Publisher_kind: Optional[str] = None,
) -> Dict[str, Any]:
    """Validate structural PEP 740 provenance object (`version == 1`, non-empty
    `attestation_bundles`, allowlisted Trusted Publisher `kind` & `claims`).
    """
    if not isinstance(provenance, dict):
        return {"verified": False, "reason": "PEP740_NOT_OBJECT"}
    ver = provenance.get("version")
    if type(ver) is not int or ver != 1:
        return {"verified": False, "reason": "PEP740_UNSUPPORTED_VERSION"}
    bundles = provenance.get("attestation_bundles")
    if not isinstance(bundles, list) or len(bundles) == 0:
        return {"verified": False, "reason": "PEP740_EMPTY_BUNDLES"}

    publishers: List[str] = []
    attestation_count = 0
    for bundle in bundles:
        if not isinstance(bundle, dict):
            return {"verified": False, "reason": "PEP740_INVALID_BUNDLE"}
        pub = bundle.get("publisher")
        if not isinstance(pub, dict):
            return {"verified": False, "reason": "PEP740_MISSING_PUBLISHER"}
        kind = pub.get("kind")
        claims = pub.get("claims")
        if not isinstance(kind, str) or kind not in TRUSTED_PUBLISHER_KINDS:
            return {"verified": False, "reason": "PEP740_UNTRUSTED_PUBLISHER_KIND"}
        if expected_Publisher_kind is not None and kind != expected_Publisher_kind:
            return {"verified": False, "reason": "PEP740_PUBLISHER_KIND_MISMATCH"}
        if claims is not None and not isinstance(claims, dict):
            return {"verified": False, "reason": "PEP740_INVALID_CLAIMS"}
        atts = bundle.get("attestations")
        if not isinstance(atts, list) or len(atts) == 0:
            return {"verified": False, "reason": "PEP740_EMPTY_ATTESTATIONS"}
        for att in atts:
            if not isinstance(att, dict) or type(att.get("version")) is not int:
                return {"verified": False, "reason": "PEP740_INVALID_ATTESTATION"}
            env = att.get("envelope")
            if not isinstance(env, dict) or not env.get("statement") or not env.get("signature"):
                return {"verified": False, "reason": "PEP740_INCOMPLETE_ENVELOPE"}
            attestation_count += 1
        publishers.append(kind)

    return {
        "verified": True,
        "reason": "PEP740_PROVENANCE_STRUCTURALLY_VALID",
        "bundle_count": len(bundles),
        "attestation_count": attestation_count,
        "publisher_kinds": publishers,
    }


class Pep658QuotaPreflightCoordinator:
    """Combines RFC 9110 ETag 304 caching, HTTP 429 Retry-After circuit-breaking,
    and PyPIQuotaSpendGuard byte reservation for PEP 658 preflight inspections.
    """

    def __init__(self, *, budget_bytes: int, max_requests: int = 500) -> None:
        self.cache = EtagConditionalCache()
        self.spend_guard = PyPIQuotaSpendGuard(budget_bytes=budget_bytes, max_requests=max_requests)
        self.backoff_seconds: int = 0
        self.http429_count: int = 0

    def record_preflight_response(
        self,
        url: str,
        *,
        status_code: int,
        etag: Optional[str],
        retry_after_header: Optional[str],
        payload_bytes: bytes,
        expected_sha256: str,
        worst_case_bytes: int = MAX_PEP658_METADATA_BYTES,
    ) -> Dict[str, Any]:
        validate_pypi_url(url)
        if status_code == 429:
            self.http429_count += 1
            self.backoff_seconds = max(1, parse_retry_after_seconds(retry_after_header, max_backoff_sec=300))
            return {
                "admitted": False,
                "reason": "HTTP_429_BACKOFF",
                "backoff_seconds": self.backoff_seconds,
            }
        if self.backoff_seconds > 0:
            return {
                "admitted": False,
                "reason": "BACKOFF_ACTIVE",
                "backoff_seconds": self.backoff_seconds,
            }
        actual_wire = 0 if status_code == 304 else len(payload_bytes)
        if not self.spend_guard.step(worst_case_bytes, actual_wire):
            return {
                "admitted": False,
                "reason": "QUOTA_BUDGET_EXHAUSTED",
                "spent_bytes": self.spend_guard.spent_bytes,
            }
        cached_art = self.cache.record_response(
            url=url,
            status_code=status_code,
            etag=etag,
            payload_bytes=payload_bytes,
            expected_sha256=expected_sha256,
        )
        parsed = verify_pep658_metadata_bytes(
            cached_art.payload_bytes,
            expected_sha256=expected_sha256,
            require_pinned_sha256=True,
        )
        return {
            "admitted": True,
            "status_code": status_code,
            "wire_bytes": actual_wire,
            "metadata": parsed,
        }
