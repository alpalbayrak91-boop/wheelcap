# SPDX-License-Identifier: MIT
"""Command-line interface for WheelCap v2.0.0."""

from __future__ import annotations

import argparse
import json
import pathlib
import tarfile
import zipfile
from typing import Optional, Sequence

from . import __version__
from .diff import diff_scans
from .extractor import scan_path
from .pypi_audit import CURATED_TOP50_PYPI, audit_pypi_batch
from .sbom_receipt import (
    build_cyclonedx_pep770,
    build_rfc6962_receipt,
    build_sarif_report,
    build_slsa_v1_provenance,
    verify_rfc6962_receipt,
    verify_slsa_v1_provenance,
)
from .server import serve_forever


def _write_json(path: str, payload: object) -> None:
    out = pathlib.Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(payload, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")


def _cmd_scan(args: argparse.Namespace) -> int:
    res = scan_path(args.target, strict_record=bool(args.strict_record))
    payload = res.to_dict()
    if args.sbom_out:
        _write_json(
            args.sbom_out,
            build_cyclonedx_pep770(res, package_name=args.package_name, package_version=args.package_version),
        )
    if args.sarif_out:
        _write_json(args.sarif_out, build_sarif_report(res))
    if args.receipt_out:
        _write_json(args.receipt_out, build_rfc6962_receipt(res))
    if args.provenance_out:
        _write_json(
            args.provenance_out,
            build_slsa_v1_provenance(res, package_name=args.package_name, package_version=args.package_version),
        )
    print(json.dumps(payload, indent=2, ensure_ascii=True))
    return 2 if res.record_anomalies else 0


def _cmd_diff(args: argparse.Namespace) -> int:
    base = scan_path(args.baseline, strict_record=bool(args.strict_record))
    cand = scan_path(args.candidate, strict_record=bool(args.strict_record))
    diff = diff_scans(base, cand)
    if args.sbom_out:
        _write_json(
            args.sbom_out,
            build_cyclonedx_pep770(
                cand,
                package_name=args.package_name,
                package_version=args.package_version,
                diff=diff,
            ),
        )
    if args.sarif_out:
        _write_json(args.sarif_out, build_sarif_report(cand, diff=diff))
    if args.receipt_out:
        _write_json(args.receipt_out, build_rfc6962_receipt(cand, diff=diff))
    if args.provenance_out:
        _write_json(
            args.provenance_out,
            build_slsa_v1_provenance(
                cand,
                diff=diff,
                baseline=base,
                package_name=args.package_name,
                package_version=args.package_version,
            ),
        )
    print(json.dumps(diff.to_dict(), indent=2, ensure_ascii=True))
    return diff.exit_code_recommended


def _cmd_verify_receipt(args: argparse.Namespace) -> int:
    data = json.loads(pathlib.Path(args.receipt).read_text(encoding="utf-8"))
    verdict = verify_rfc6962_receipt(data)
    print(json.dumps(verdict, indent=2, ensure_ascii=True))
    return 0 if verdict["verified"] else 2


def _cmd_verify_provenance(args: argparse.Namespace) -> int:
    data = json.loads(pathlib.Path(args.provenance).read_text(encoding="utf-8"))
    verdict = verify_slsa_v1_provenance(data, expected_subject_sha256=args.subject_sha256)
    print(json.dumps(verdict, indent=2, ensure_ascii=True))
    return 0 if verdict["verified"] else 2


def _cmd_serve(args: argparse.Namespace) -> int:
    serve_forever(host=args.host, port=args.port)
    return 0


def _cmd_audit_pypi(args: argparse.Namespace) -> int:
    pkgs = list(CURATED_TOP50_PYPI) if args.top50 else list(args.packages)
    if not pkgs:
        raise ValueError("NO_PACKAGES_SPECIFIED")
    dataset, receipt = audit_pypi_batch(pkgs, max_workers=args.workers)
    if args.dataset_out:
        _write_json(args.dataset_out, dataset)
    if args.receipt_out:
        _write_json(args.receipt_out, receipt)
    print(json.dumps(dataset["summary"], indent=2, ensure_ascii=True))
    return 0 if dataset["summary"]["packages_failed"] == 0 else 2


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="wheelcap",
        description=f"WheelCap v{__version__} - Zero-dependency Python wheel capability gate, PEP 770 SBOM, SLSA v1.0, Open PyPI Dataset, and RFC 6962 receipt verifier",
    )
    p.add_argument("--version", action="version", version=f"wheelcap {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="Statically scan a .whl, .tar.gz, .py, native binary, or source directory")
    p_scan.add_argument("target", help="Path to .whl, .tar.gz, .py, native binary, or directory")
    p_scan.add_argument("--package-name", default="audited-package")
    p_scan.add_argument("--package-version", default="0.0.0")
    p_scan.add_argument("--strict-record", action="store_true", help="Fail closed if wheel lacks a populated .dist-info/RECORD")
    p_scan.add_argument("--sbom-out", default=None, help="Write PEP 770 CycloneDX 1.6 JSON")
    p_scan.add_argument("--sarif-out", default=None, help="Write OASIS SARIF 2.1.0 JSON")
    p_scan.add_argument("--receipt-out", default=None, help="Write offline RFC 6962 Merkle receipt JSON")
    p_scan.add_argument("--provenance-out", default=None, help="Write SLSA v1.0 in-toto Provenance JSON")
    p_scan.set_defaults(func=_cmd_scan)

    p_diff = sub.add_parser("diff", help="Diff capabilities between baseline (old version/Git src) and candidate (new version/wheel)")
    p_diff.add_argument("baseline", help="Baseline .whl, .tar.gz, .py, or directory")
    p_diff.add_argument("candidate", help="Candidate .whl, .tar.gz, .py, or directory")
    p_diff.add_argument("--package-name", default="audited-package")
    p_diff.add_argument("--package-version", default="0.0.0")
    p_diff.add_argument("--strict-record", action="store_true", help="Fail closed if wheel lacks a populated .dist-info/RECORD")
    p_diff.add_argument("--sbom-out", default=None)
    p_diff.add_argument("--sarif-out", default=None)
    p_diff.add_argument("--receipt-out", default=None)
    p_diff.add_argument("--provenance-out", default=None)
    p_diff.set_defaults(func=_cmd_diff)

    p_ver = sub.add_parser("verify-receipt", help="Verify an offline RFC 6962 receipt JSON")
    p_ver.add_argument("receipt", help="Path to receipt JSON")
    p_ver.set_defaults(func=_cmd_verify_receipt)

    p_prov = sub.add_parser("verify-provenance", help="Verify a SLSA v1.0 Provenance statement or DSSE envelope JSON")
    p_prov.add_argument("provenance", help="Path to SLSA v1.0 provenance JSON")
    p_prov.add_argument("--subject-sha256", default=None, help="Optional expected SHA-256 hex digest of artifact")
    p_prov.set_defaults(func=_cmd_verify_provenance)

    p_srv = sub.add_parser("serve", help="Start zero-dependency WSGI API & UI server")
    p_srv.add_argument("--host", default=None)
    p_srv.add_argument("--port", type=int, default=None)
    p_srv.set_defaults(func=_cmd_serve)

    p_pypi = sub.add_parser("audit-pypi", help="Fetch, SHA-256 verify, and statically audit PyPI packages into an open dataset")
    p_pypi.add_argument("packages", nargs="*", help="PyPI package names (or pass --top50)")
    p_pypi.add_argument("--top50", action="store_true", help="Audit curated Top-50 PyPI pure-Python ecosystem packages")
    p_pypi.add_argument("--workers", type=int, default=6)
    p_pypi.add_argument("--dataset-out", default=None, help="Write open JSON capability dataset")
    p_pypi.add_argument("--receipt-out", default=None, help="Write offline RFC 6962 dataset Merkle receipt")
    p_pypi.set_defaults(func=_cmd_audit_pypi)

    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (ValueError, FileNotFoundError, zipfile.BadZipFile, tarfile.TarError, OSError, RecursionError) as exc:
        print(json.dumps({"error": type(exc).__name__, "detail": str(exc), "fail_closed": True}, ensure_ascii=True))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
