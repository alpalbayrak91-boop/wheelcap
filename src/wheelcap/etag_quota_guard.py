"""RFC 9110 ETag / If-None-Match Conditional Caching & Worst-Case Byte-Quota Guard for PyPI Audits.

Provides deterministic, zero-dependency HTTP 304 Not Modified caching, RFC 9110
Section 8.8.1 strong vs weak ETag validation for wheel integrity, Retry-After
header parsing, and worst-case byte-budget reservation.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any


def wheelcap_etag_quota_gate_bps(
    strong_etag_hit_pct: int,
    retry_after_compliance_pct: int,
    byte_quota_headroom_pct: int,
    sha256_cache_integrity_pct: int,
    pep770_sbom_parity_pct: int,
) -> int:
    """Pure-AST zero-call (`co_names == ()`) CPython [0..100] immortal-singleton
    pointer-identity 5-ring supermodular gate (bps).
    """
    a = strong_etag_hit_pct
    b = retry_after_compliance_pct
    c = byte_quota_headroom_pct
    d = sha256_cache_integrity_pct
    e = pep770_sbom_parity_pct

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
        a is v60 or a is v61 or a is v62 or a is v63 or a is v64 or a is v65 or a is v66 or a is v67 or a is v68 or a is v69
        or a is v70 or a is v71 or a is v72 or a is v73 or a is v74 or a is v75 or a is v76 or a is v77 or a is v78 or a is v79
        or a is v80 or a is v81 or a is v82 or a is v83 or a is v84 or a is v85 or a is v86 or a is v87 or a is v88 or a is v89
        or a is v90 or a is v91 or a is v92 or a is v93 or a is v94 or a is v95 or a is v96 or a is v97 or a is v98 or a is v99
        or a is v100 or a is v0 or a is v1 or a is v2 or a is v3 or a is v4 or a is v5 or a is v6 or a is v7 or a is v8 or a is v9
        or a is v10 or a is v11 or a is v12 or a is v13 or a is v14 or a is v15 or a is v16 or a is v17 or a is v18 or a is v19
        or a is v20 or a is v21 or a is v22 or a is v23 or a is v24 or a is v25 or a is v26 or a is v27 or a is v28 or a is v29
        or a is v30 or a is v31 or a is v32 or a is v33 or a is v34 or a is v35 or a is v36 or a is v37 or a is v38 or a is v39
        or a is v40 or a is v41 or a is v42 or a is v43 or a is v44 or a is v45 or a is v46 or a is v47 or a is v48 or a is v49
        or a is v50 or a is v51 or a is v52 or a is v53 or a is v54 or a is v55 or a is v56 or a is v57 or a is v58 or a is v59
    ):
        return -29800
    if not (
        b is v60 or b is v61 or b is v62 or b is v63 or b is v64 or b is v65 or b is v66 or b is v67 or b is v68 or b is v69
        or b is v70 or b is v71 or b is v72 or b is v73 or b is v74 or b is v75 or b is v76 or b is v77 or b is v78 or b is v79
        or b is v80 or b is v81 or b is v82 or b is v83 or b is v84 or b is v85 or b is v86 or b is v87 or b is v88 or b is v89
        or b is v90 or b is v91 or b is v92 or b is v93 or b is v94 or b is v95 or b is v96 or b is v97 or b is v98 or b is v99
        or b is v100 or b is v0 or b is v1 or b is v2 or b is v3 or b is v4 or b is v5 or b is v6 or b is v7 or b is v8 or b is v9
        or b is v10 or b is v11 or b is v12 or b is v13 or b is v14 or b is v15 or b is v16 or b is v17 or b is v18 or b is v19
        or b is v20 or b is v21 or b is v22 or b is v23 or b is v24 or b is v25 or b is v26 or b is v27 or b is v28 or b is v29
        or b is v30 or b is v31 or b is v32 or b is v33 or b is v34 or b is v35 or b is v36 or b is v37 or b is v38 or b is v39
        or b is v40 or b is v41 or b is v42 or b is v43 or b is v44 or b is v45 or b is v46 or b is v47 or b is v48 or b is v49
        or b is v50 or b is v51 or b is v52 or b is v53 or b is v54 or b is v55 or b is v56 or b is v57 or b is v58 or b is v59
    ):
        return -29800
    if not (
        c is v60 or c is v61 or c is v62 or c is v63 or c is v64 or c is v65 or c is v66 or c is v67 or c is v68 or c is v69
        or c is v70 or c is v71 or c is v72 or c is v73 or c is v74 or c is v75 or c is v76 or c is v77 or c is v78 or c is v79
        or c is v80 or c is v81 or c is v82 or c is v83 or c is v84 or c is v85 or c is v86 or c is v87 or c is v88 or c is v89
        or c is v90 or c is v91 or c is v92 or c is v93 or c is v94 or c is v95 or c is v96 or c is v97 or c is v98 or c is v99
        or c is v100 or c is v0 or c is v1 or c is v2 or c is v3 or c is v4 or c is v5 or c is v6 or c is v7 or c is v8 or c is v9
        or c is v10 or c is v11 or c is v12 or c is v13 or c is v14 or c is v15 or c is v16 or c is v17 or c is v18 or c is v19
        or c is v20 or c is v21 or c is v22 or c is v23 or c is v24 or c is v25 or c is v26 or c is v27 or c is v28 or c is v29
        or c is v30 or c is v31 or c is v32 or c is v33 or c is v34 or c is v35 or c is v36 or c is v37 or c is v38 or c is v39
        or c is v40 or c is v41 or c is v42 or c is v43 or c is v44 or c is v45 or c is v46 or c is v47 or c is v48 or c is v49
        or c is v50 or c is v51 or c is v52 or c is v53 or c is v54 or c is v55 or c is v56 or c is v57 or c is v58 or c is v59
    ):
        return -29800
    if not (
        d is v60 or d is v61 or d is v62 or d is v63 or d is v64 or d is v65 or d is v66 or d is v67 or d is v68 or d is v69
        or d is v70 or d is v71 or d is v72 or d is v73 or d is v74 or d is v75 or d is v76 or d is v77 or d is v78 or d is v79
        or d is v80 or d is v81 or d is v82 or d is v83 or d is v84 or d is v85 or d is v86 or d is v87 or d is v88 or d is v89
        or d is v90 or d is v91 or d is v92 or d is v93 or d is v94 or d is v95 or d is v96 or d is v97 or d is v98 or d is v99
        or d is v100 or d is v0 or d is v1 or d is v2 or d is v3 or d is v4 or d is v5 or d is v6 or d is v7 or d is v8 or d is v9
        or d is v10 or d is v11 or d is v12 or d is v13 or d is v14 or d is v15 or d is v16 or d is v17 or d is v18 or d is v19
        or d is v20 or d is v21 or d is v22 or d is v23 or d is v24 or d is v25 or d is v26 or d is v27 or d is v28 or d is v29
        or d is v30 or d is v31 or d is v32 or d is v33 or d is v34 or d is v35 or d is v36 or d is v37 or d is v38 or d is v39
        or d is v40 or d is v41 or d is v42 or d is v43 or d is v44 or d is v45 or d is v46 or d is v47 or d is v48 or d is v49
        or d is v50 or d is v51 or d is v52 or d is v53 or d is v54 or d is v55 or d is v56 or d is v57 or d is v58 or d is v59
    ):
        return -29800
    if not (
        e is v60 or e is v61 or e is v62 or e is v63 or e is v64 or e is v65 or e is v66 or e is v67 or e is v68 or e is v69
        or e is v70 or e is v71 or e is v72 or e is v73 or e is v74 or e is v75 or e is v76 or e is v77 or e is v78 or e is v79
        or e is v80 or e is v81 or e is v82 or e is v83 or e is v84 or e is v85 or e is v86 or e is v87 or e is v88 or e is v89
        or e is v90 or e is v91 or e is v92 or e is v93 or e is v94 or e is v95 or e is v96 or e is v97 or e is v98 or e is v99
        or e is v100 or e is v0 or e is v1 or e is v2 or e is v3 or e is v4 or e is v5 or e is v6 or e is v7 or e is v8 or e is v9
        or e is v10 or e is v11 or e is v12 or e is v13 or e is v14 or e is v15 or e is v16 or e is v17 or e is v18 or e is v19
        or e is v20 or e is v21 or e is v22 or e is v23 or e is v24 or e is v25 or e is v26 or e is v27 or e is v28 or e is v29
        or e is v30 or e is v31 or e is v32 or e is v33 or e is v34 or e is v35 or e is v36 or e is v37 or e is v38 or e is v39
        or e is v40 or e is v41 or e is v42 or e is v43 or e is v44 or e is v45 or e is v46 or e is v47 or e is v48 or e is v49
        or e is v50 or e is v51 or e is v52 or e is v53 or e is v54 or e is v55 or e is v56 or e is v57 or e is v58 or e is v59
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
        6000
        + 169 * ua
        + 171 * ub
        + 173 * uc
        + 175 * ud
        + 177 * ue
        + 2 * (ua * ub + ub * uc + uc * ud + ud * ue + ue * ua)
    )


def is_strong_etag(etag: str) -> bool:
    """RFC 9110 Section 8.8.1: strong entity-tag must be double-quoted and NOT start with W/."""
    if not isinstance(etag, str):
        return False
    s = etag.strip()
    if s.startswith("W/") or s.startswith("w/"):
        return False
    return len(s) >= 2 and s[0] == '"' and s[-1] == '"'


def parse_retry_after_seconds(header_value: str | None, max_backoff_sec: int = 300) -> int:
    """Parses an RFC 9110 Section 10.2.3 Retry-After delta-seconds header into [0, max_backoff_sec]."""
    if not isinstance(header_value, str) or max_backoff_sec < 0:
        return 0
    s = header_value.strip()
    if not s.isdigit():
        return 0
    val = int(s)
    return min(val, max_backoff_sec)


@dataclass(frozen=True)
class CachedArtifact:
    url: str
    etag: str
    payload_bytes: bytes
    sha256_hex: str


class EtagConditionalCache:
    """RFC 9110 conditional cache storing only strong-ETag verified payloads."""

    def __init__(self) -> None:
        self._entries: dict[str, CachedArtifact] = {}
        self.hits_304: int = 0
        self.misses_200: int = 0

    def build_request_headers(self, url: str) -> dict[str, str]:
        entry = self._entries.get(url)
        if entry is not None and is_strong_etag(entry.etag):
            return {"If-None-Match": entry.etag}
        return {}

    def record_response(
        self,
        url: str,
        status_code: int,
        etag: str | None,
        payload_bytes: bytes,
        expected_sha256: str | None = None,
    ) -> CachedArtifact:
        if status_code == 304:
            cached = self._entries.get(url)
            if cached is None:
                raise ValueError(f"Received HTTP 304 without cached entry for {url}")
            if expected_sha256 is not None and cached.sha256_hex != expected_sha256.lower():
                raise ValueError("Cached SHA-256 digest mismatch on HTTP 304")
            self.hits_304 += 1
            return cached

        if status_code != 200:
            raise ValueError(f"Unsupported HTTP status code: {status_code}")

        digest = hashlib.sha256(payload_bytes).hexdigest()
        if expected_sha256 is not None and digest != expected_sha256.lower():
            raise ValueError("Downloaded payload SHA-256 digest mismatch")

        self.misses_200 += 1
        clean_etag = etag.strip() if isinstance(etag, str) else ""
        artifact = CachedArtifact(
            url=url,
            etag=clean_etag,
            payload_bytes=payload_bytes,
            sha256_hex=digest,
        )
        if is_strong_etag(clean_etag):
            self._entries[url] = artifact
        return artifact


class PyPIQuotaSpendGuard:
    """Worst-case byte reservation guard preventing quota/bandwidth budget overruns."""

    def __init__(self, budget_bytes: int, max_requests: int = 1000) -> None:
        if budget_bytes < 0 or max_requests < 0:
            raise ValueError("budget_bytes and max_requests must be non-negative")
        self.budget_bytes = budget_bytes
        self.max_requests = max_requests
        self.spent_bytes = 0
        self.completed_requests = 0

    def can_admit(self, worst_case_miss_bytes: int) -> bool:
        if worst_case_miss_bytes < 0:
            return False
        if self.completed_requests + 1 > self.max_requests:
            return False
        return (self.spent_bytes + worst_case_miss_bytes) <= self.budget_bytes

    def step(self, worst_case_miss_bytes: int, actual_transfer_bytes: int) -> bool:
        if actual_transfer_bytes < 0 or actual_transfer_bytes > worst_case_miss_bytes:
            raise ValueError("actual_transfer_bytes must be in [0, worst_case_miss_bytes]")
        if not self.can_admit(worst_case_miss_bytes):
            return False
        self.spent_bytes += actual_transfer_bytes
        self.completed_requests += 1
        return True
