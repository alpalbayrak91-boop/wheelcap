# SPDX-License-Identifier: MIT
"""WheelCap v2.0.0: Multi-layered source-to-wheel differential capability gate, open PyPI dataset, and formal attestation engine."""

__version__ = "2.0.0"

from .deobfuscate import MAX_FOLD_DEPTH, MAX_FOLD_STEPS, fold_ast_int, fold_ast_string
from .diff import DiffResult, diff_scans
from .extractor import (
    CAPABILITY_SEVERITY,
    Finding,
    ScanResult,
    scan_directory,
    scan_path,
    scan_python_source,
    scan_sdist_bytes,
    scan_wheel_bytes,
)
from .native_scanner import detect_binary_format, scan_native_binary_symbols
from .pep658_740_preflight import (
    Pep658Descriptor,
    Pep658QuotaPreflightCoordinator,
    build_pep740_provenance_url,
    extract_pep658_descriptor,
    verify_pep658_metadata_bytes,
    verify_pep658_wheel_metadata_parity,
    verify_pep740_provenance_object,
    wheelcap_pep658_740_gate_bps,
)
from .pypi_audit import (
    CURATED_TOP50_PYPI,
    audit_pypi_batch,
    audit_pypi_package,
    build_dataset_bundle,
    select_best_release_file,
    validate_package_name,
    validate_pypi_url,
    verify_and_scan_artifact,
)
from .sbom_receipt import (
    build_cyclonedx_pep770,
    build_rfc6962_receipt,
    build_sarif_report,
    build_slsa_v1_provenance,
    jcs_canonical,
    rfc6962_inclusion_proof,
    rfc6962_merkle_root,
    verify_rfc6962_inclusion_proof,
    verify_rfc6962_receipt,
    verify_slsa_v1_provenance,
    wrap_dsse_envelope,
)

__all__ = [
    "__version__",
    "CAPABILITY_SEVERITY",
    "CURATED_TOP50_PYPI",
    "MAX_FOLD_DEPTH",
    "MAX_FOLD_STEPS",
    "Finding",
    "ScanResult",
    "DiffResult",
    "Pep658Descriptor",
    "Pep658QuotaPreflightCoordinator",
    "fold_ast_int",
    "fold_ast_string",
    "detect_binary_format",
    "scan_native_binary_symbols",
    "scan_python_source",
    "scan_wheel_bytes",
    "scan_sdist_bytes",
    "scan_directory",
    "scan_path",
    "diff_scans",
    "validate_pypi_url",
    "validate_package_name",
    "select_best_release_file",
    "verify_and_scan_artifact",
    "audit_pypi_package",
    "audit_pypi_batch",
    "build_dataset_bundle",
    "extract_pep658_descriptor",
    "verify_pep658_metadata_bytes",
    "verify_pep658_wheel_metadata_parity",
    "build_pep740_provenance_url",
    "verify_pep740_provenance_object",
    "wheelcap_pep658_740_gate_bps",
    "jcs_canonical",
    "rfc6962_merkle_root",
    "rfc6962_inclusion_proof",
    "verify_rfc6962_inclusion_proof",
    "build_cyclonedx_pep770",
    "build_sarif_report",
    "build_slsa_v1_provenance",
    "wrap_dsse_envelope",
    "verify_slsa_v1_provenance",
    "build_rfc6962_receipt",
    "verify_rfc6962_receipt",
]
