# SPDX-License-Identifier: MIT
"""Zero-dependency, SSRF-hardened PyPI wheel fetcher and reproducible open capability dataset builder."""

from __future__ import annotations

import hashlib
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple

from . import __version__
from .extractor import MAX_UNCOMPRESSED_BYTES, ScanResult, scan_sdist_bytes, scan_wheel_bytes
from .sbom_receipt import jcs_canonical, rfc6962_merkle_root

ALLOWED_PYPI_HOSTS = frozenset({"pypi.org", "files.pythonhosted.org"})
MAX_DOWNLOAD_BYTES = 24 * 1024 * 1024
DEFAULT_TIMEOUT_SECONDS = 25
_PKG_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")

CURATED_TOP50_PYPI: Tuple[str, ...] = (
    "packaging",
    "typing-extensions",
    "certifi",
    "urllib3",
    "idna",
    "charset-normalizer",
    "requests",
    "python-dateutil",
    "six",
    "pyyaml",
    "click",
    "jinja2",
    "attrs",
    "pluggy",
    "iniconfig",
    "pytest",
    "colorama",
    "tqdm",
    "filelock",
    "tomli",
    "pyparsing",
    "more-itertools",
    "wcwidth",
    "sniffio",
    "h11",
    "httpcore",
    "httpx",
    "anyio",
    "starlette",
    "fastapi",
    "flask",
    "werkzeug",
    "itsdangerous",
    "blinker",
    "rich",
    "pygments",
    "markdown-it-py",
    "mdurl",
    "cachetools",
    "tzdata",
    "pytz",
    "sortedcontainers",
    "exceptiongroup",
    "tabulate",
    "platformdirs",
    "distro",
    "wheel",
    "tomli-w",
    "jsonschema",
    "referencing",
)


def validate_pypi_url(url: str) -> str:
    """Enforce HTTPS and strict PyPI host allowlist to prevent SSRF."""
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "https":
        raise ValueError(f"DISALLOWED_SCHEME:{parsed.scheme}")
    host = (parsed.hostname or "").lower()
    if host not in ALLOWED_PYPI_HOSTS:
        raise ValueError(f"DISALLOWED_HOST:{host}")
    if parsed.username or parsed.password:
        raise ValueError("DISALLOWED_URL_CREDENTIALS")
    return url


def validate_package_name(name: str) -> str:
    cleaned = name.strip()
    if not _PKG_NAME_RE.fullmatch(cleaned):
        raise ValueError(f"INVALID_PACKAGE_NAME:{name[:64]}")
    return cleaned


class _StrictPyPIRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        validate_pypi_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _http_get_bounded(url: str, *, max_bytes: int = MAX_DOWNLOAD_BYTES, timeout: int = DEFAULT_TIMEOUT_SECONDS) -> bytes:
    validate_pypi_url(url)
    opener = urllib.request.build_opener(_StrictPyPIRedirectHandler())
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": f"wheelcap/{__version__} (+https://github.com/alpalbayrak91-boop/wheelcap)",
            "Accept": "application/json, application/octet-stream",
        },
        method="GET",
    )
    with opener.open(req, timeout=timeout) as resp:
        validate_pypi_url(resp.geturl())
        chunks: List[bytes] = []
        total = 0
        while True:
            chunk = resp.read(65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"DOWNLOAD_SIZE_LIMIT_EXCEEDED:{total}")
            chunks.append(chunk)
    return b"".join(chunks)


def select_best_release_file(urls: Sequence[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """Prefer universal pure-Python wheel (py3-none-any.whl), then any wheel, then tar.gz sdist."""
    wheels = [u for u in urls if u.get("packagetype") == "bdist_wheel" and str(u.get("filename", "")).endswith(".whl")]
    for u in wheels:
        fn = str(u.get("filename", "")).lower()
        if fn.endswith("py3-none-any.whl") or fn.endswith("py2.py3-none-any.whl"):
            return u
    for u in wheels:
        if int(u.get("size") or 0) <= MAX_DOWNLOAD_BYTES:
            return u
    sdists = [
        u
        for u in urls
        if u.get("packagetype") == "sdist"
        and (str(u.get("filename", "")).endswith(".tar.gz") or str(u.get("filename", "")).endswith(".tgz"))
    ]
    for u in sdists:
        if int(u.get("size") or 0) <= MAX_DOWNLOAD_BYTES:
            return u
    return None


def verify_and_scan_artifact(
    artifact_bytes: bytes,
    *,
    filename: str,
    expected_sha256: str,
) -> ScanResult:
    """Verify exact SHA-256 digest before scanning untrusted artifact bytes."""
    actual = hashlib.sha256(artifact_bytes).hexdigest()
    if expected_sha256 and actual.lower() != expected_sha256.lower():
        raise ValueError(f"PYPI_SHA256_MISMATCH:expected={expected_sha256[:16]}:actual={actual[:16]}")
    low = filename.lower()
    if low.endswith(".whl") or low.endswith(".zip"):
        return scan_wheel_bytes(artifact_bytes, target_label=filename)
    if low.endswith(".tar.gz") or low.endswith(".tgz"):
        return scan_sdist_bytes(artifact_bytes, target_label=filename)
    raise ValueError(f"UNSUPPORTED_PYPI_ARTIFACT:{filename}")


def audit_pypi_package(package_name: str, *, timeout: int = DEFAULT_TIMEOUT_SECONDS) -> Dict[str, Any]:
    """Fetch latest PyPI release metadata & artifact, verify SHA-256, and scan capabilities."""
    pkg = validate_package_name(package_name)
    meta_url = f"https://pypi.org/pypi/{urllib.parse.quote(pkg)}/json"
    t0 = time.perf_counter()
    raw_meta = _http_get_bounded(meta_url, max_bytes=4 * 1024 * 1024, timeout=timeout)
    meta = json.loads(raw_meta.decode("utf-8"))
    info = meta.get("info") or {}
    version = str(info.get("version") or "0.0.0")
    canonical_name = str(info.get("name") or pkg)
    license_str = str(info.get("license_expression") or info.get("license") or "UNKNOWN").splitlines()[0][:64]

    chosen = select_best_release_file(meta.get("urls") or [])
    if chosen is None:
        raise ValueError(f"NO_SUPPORTED_ARTIFACT:{canonical_name}@{version}")

    dl_url = validate_pypi_url(str(chosen.get("url") or ""))
    filename = str(chosen.get("filename") or f"{canonical_name}-{version}.whl")
    expected_sha256 = str((chosen.get("digests") or {}).get("sha256") or "")
    size_bytes = int(chosen.get("size") or 0)
    if size_bytes > MAX_DOWNLOAD_BYTES:
        raise ValueError(f"ARTIFACT_TOO_LARGE:{size_bytes}")

    artifact_bytes = _http_get_bounded(dl_url, max_bytes=MAX_DOWNLOAD_BYTES, timeout=timeout)
    t_scan = time.perf_counter()
    scan = verify_and_scan_artifact(artifact_bytes, filename=filename, expected_sha256=expected_sha256)
    scan_ms = round((time.perf_counter() - t_scan) * 1000.0, 2)
    total_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    return {
        "package": canonical_name,
        "version": version,
        "purl": f"pkg:pypi/{canonical_name.lower()}@{version}",
        "license": license_str,
        "artifact_filename": filename,
        "artifact_kind": scan.target_kind,
        "artifact_bytes": len(artifact_bytes),
        "artifact_sha256": scan.artifact_sha256,
        "files_scanned": scan.files_scanned,
        "python_files": scan.python_files,
        "max_severity": scan.max_severity,
        "capabilities": list(scan.capabilities),
        "capability_counts": dict(sorted(scan.capability_counts.items())),
        "finding_count": len(scan.findings),
        "warning_count": len(scan.warnings),
        "scan_ms": scan_ms,
        "total_ms": total_ms,
    }


def build_dataset_bundle(
    records: Sequence[Dict[str, Any]],
    *,
    errors: Optional[Sequence[Dict[str, str]]] = None,
    generated_at_utc: Optional[str] = None,
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Package audited PyPI records into an open JSON dataset plus an offline RFC 6962 Merkle receipt."""
    ts = generated_at_utc or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    ordered = sorted(records, key=lambda r: str(r.get("package", "")).lower())

    cap_prevalence: Dict[str, int] = {}
    zero_cap_count = 0
    total_py_files = 0
    total_files = 0
    latencies: List[float] = []

    for rec in ordered:
        caps = rec.get("capabilities") or []
        if not caps:
            zero_cap_count += 1
        for cap in caps:
            cap_prevalence[cap] = cap_prevalence.get(cap, 0) + 1
        total_py_files += int(rec.get("python_files") or 0)
        total_files += int(rec.get("files_scanned") or 0)
        if isinstance(rec.get("scan_ms"), (int, float)):
            latencies.append(float(rec["scan_ms"]))

    latencies.sort()
    median_ms = round(latencies[len(latencies) // 2], 2) if latencies else 0.0
    p95_ms = round(latencies[min(len(latencies) - 1, int(len(latencies) * 0.95))], 2) if latencies else 0.0

    leaves_jcs = [jcs_canonical({"kind": "pypi_package_audit", **rec}) for rec in ordered]
    merkle_root = rfc6962_merkle_root([leaf.encode("utf-8") for leaf in leaves_jcs])

    dataset = {
        "schema": "wheelcap-pypi-dataset-v1",
        "tool_version": __version__,
        "license": "CC-BY-4.0",
        "generated_at_utc": ts,
        "authentication": "unauthenticated_integrity_checksum_only",
        "dataset_merkle_root_sha256": merkle_root,
        "summary": {
            "packages_audited": len(ordered),
            "packages_failed": len(errors or ()),
            "zero_capability_packages": zero_cap_count,
            "total_files_scanned": total_files,
            "total_python_files": total_py_files,
            "median_scan_ms": median_ms,
            "p95_scan_ms": p95_ms,
            "capability_prevalence": dict(sorted(cap_prevalence.items(), key=lambda kv: (-kv[1], kv[0]))),
        },
        "packages": ordered,
        "errors": list(errors or ()),
    }

    receipt = {
        "schema": "wheelcap-rfc6962-receipt-v1",
        "authentication": "unauthenticated_integrity_checksum_only",
        "tool_version": __version__,
        "target": f"pypi-open-dataset-{len(ordered)}",
        "artifact_sha256": hashlib.sha256(jcs_canonical(dataset).encode("utf-8")).hexdigest(),
        "tree_size": len(leaves_jcs),
        "merkle_root_sha256": merkle_root,
        "leaves_jcs": leaves_jcs,
    }
    return dataset, receipt


def audit_pypi_batch(
    packages: Sequence[str],
    *,
    max_workers: int = 6,
    timeout: int = DEFAULT_TIMEOUT_SECONDS,
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Concurrently audit a batch of PyPI packages and assemble the verified open dataset."""
    records: List[Dict[str, Any]] = []
    errors: List[Dict[str, str]] = []
    unique_pkgs = list(dict.fromkeys(validate_package_name(p) for p in packages))

    with ThreadPoolExecutor(max_workers=max(1, min(max_workers, 8))) as pool:
        futs = {pool.submit(audit_pypi_package, pkg, timeout=timeout): pkg for pkg in unique_pkgs}
        for fut in as_completed(futs):
            pkg = futs[fut]
            try:
                records.append(fut.result())
            except Exception as exc:
                errors.append({"package": pkg, "error": f"{type(exc).__name__}:{exc}"})

    return build_dataset_bundle(records, errors=errors)
