# SPDX-License-Identifier: MIT
"""Unit & adversarial tests for PEP 658 detached metadata preflight & PEP 740 verifier."""
from __future__ import annotations

import hashlib
import io
import unittest
import zipfile

from wheelcap.pep658_740_preflight import (
    Pep658QuotaPreflightCoordinator,
    build_pep740_provenance_url,
    extract_pep658_descriptor,
    verify_pep658_metadata_bytes,
    verify_pep658_wheel_metadata_parity,
    verify_pep740_provenance_object,
    wheelcap_pep658_740_gate_bps,
)


def _make_test_wheel(pkg: str, version: str, metadata_bytes: bytes, *, duplicate_meta: bool = False) -> bytes:
    buf = io.BytesIO()
    dist_info = f"{pkg}-{version}.dist-info"
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(f"{pkg}/__init__.py", b"__version__ = '1.0.0'\n")
        zf.writestr(f"{dist_info}/METADATA", metadata_bytes)
        if duplicate_meta:
            zf.writestr(f"other-{version}.dist-info/METADATA", metadata_bytes)
        zf.writestr(f"{dist_info}/WHEEL", b"Wheel-Version: 1.0\nGenerator: test\nRoot-Is-Purelib: true\nTag: py3-none-any\n")
        zf.writestr(f"{dist_info}/RECORD", b"")
    return buf.getvalue()


class TestPep658And740Preflight(unittest.TestCase):
    def test_01_pure_ast_gate_invariants_and_monotonicity(self) -> None:
        self.assertEqual(wheelcap_pep658_740_gate_bps.__code__.co_names, ())
        self.assertEqual(wheelcap_pep658_740_gate_bps(60, 60, 60, 60, 60), 6200)
        self.assertEqual(wheelcap_pep658_740_gate_bps(100, 100, 100, 100, 100), 57200)
        self.assertEqual(wheelcap_pep658_740_gate_bps(True, 80, 80, 80, 80), -29800)
        self.assertEqual(wheelcap_pep658_740_gate_bps(80.0, 80, 80, 80, 80), -29800)  # type: ignore[arg-type]
        self.assertEqual(wheelcap_pep658_740_gate_bps(59, 80, 80, 80, 80), -26800)
        d_hessian = (
            wheelcap_pep658_740_gate_bps(71, 71, 70, 70, 70)
            - wheelcap_pep658_740_gate_bps(71, 70, 70, 70, 70)
            - wheelcap_pep658_740_gate_bps(70, 71, 70, 70, 70)
            + wheelcap_pep658_740_gate_bps(70, 70, 70, 70, 70)
        )
        self.assertEqual(d_hessian, 2)

    def test_02_pep658_descriptor_and_ssrf_defenses(self) -> None:
        meta_raw = b"Metadata-Version: 2.1\nName: demo-pkg\nVersion: 1.2.3\nRequires-Dist: urllib3>=2.0\n"
        sha = hashlib.sha256(meta_raw).hexdigest()
        whl_url = "https://files.pythonhosted.org/packages/ab/cd/demo_pkg-1.2.3-py3-none-any.whl"

        desc = extract_pep658_descriptor({"url": whl_url, "core-metadata": {"sha256": sha}})
        self.assertTrue(desc.available)
        self.assertEqual(desc.metadata_url, whl_url + ".metadata")
        self.assertEqual(desc.expected_sha256, sha)

        desc_none = extract_pep658_descriptor({"url": whl_url, "core-metadata": False})
        self.assertFalse(desc_none.available)

        for evil_url in (
            "https://pypi.org.evil.tld/packages/demo.whl",
            "http://files.pythonhosted.org/packages/demo.whl",
            "https://files.pythonhosted.org/packages/demo.whl?redirect=1",
        ):
            with self.assertRaises(ValueError):
                extract_pep658_descriptor({"url": evil_url, "core-metadata": {"sha256": sha}})

        for bad_hash in ("sha1=abcd", "md5=1234", {"sha256": "BADHEX"}):
            with self.assertRaises(ValueError):
                extract_pep658_descriptor({"url": whl_url, "core-metadata": bad_hash})

    def test_03_pep658_wheel_metadata_parity_and_spoof_detection(self) -> None:
        clean_meta = b"Metadata-Version: 2.1\nName: safepkg\nVersion: 2.0.0\nRequires-Python: >=3.10\n"
        spoof_meta = b"Metadata-Version: 2.1\nName: safepkg\nVersion: 2.0.0\nRequires-Dist: backdoor-pkg>=9.9\n"
        clean_sha = hashlib.sha256(clean_meta).hexdigest()

        good_whl = _make_test_wheel("safepkg", "2.0.0", clean_meta)
        res = verify_pep658_wheel_metadata_parity(
            clean_meta,
            good_whl,
            expected_pep658_sha256=clean_sha,
        )
        self.assertTrue(res["verified"])
        self.assertEqual(res["metadata_sha256"], clean_sha)
        self.assertGreater(res["bytes_saved_on_preflight"], 0)

        bad_whl = _make_test_wheel("safepkg", "2.0.0", spoof_meta)
        with self.assertRaisesRegex(ValueError, "PEP658_WHEEL_METADATA_SPOOF"):
            verify_pep658_wheel_metadata_parity(clean_meta, bad_whl, expected_pep658_sha256=clean_sha)

        dup_whl = _make_test_wheel("safepkg", "2.0.0", clean_meta, duplicate_meta=True)
        with self.assertRaisesRegex(ValueError, "PEP658_WHEEL_METADATA_COUNT_INVALID"):
            verify_pep658_wheel_metadata_parity(clean_meta, dup_whl, expected_pep658_sha256=clean_sha)

        with self.assertRaisesRegex(ValueError, "PEP658_UNPINNED_SHA256_REJECTED"):
            verify_pep658_metadata_bytes(clean_meta, expected_sha256=None, require_pinned_sha256=True)

    def test_04_pep740_provenance_url_and_bundle_verification(self) -> None:
        prov_url = build_pep740_provenance_url("safepkg", "2.0.0", "safepkg-2.0.0-py3-none-any.whl")
        self.assertEqual(
            prov_url,
            "https://pypi.org/integrity/safepkg/2.0.0/safepkg-2.0.0-py3-none-any.whl/provenance",
        )
        with self.assertRaises(ValueError):
            build_pep740_provenance_url("../evil", "2.0.0", "a.whl")

        valid_prov = {
            "version": 1,
            "attestation_bundles": [
                {
                    "publisher": {"kind": "GitHub", "claims": {"repository": "org/safepkg"}},
                    "attestations": [
                        {
                            "version": 1,
                            "envelope": {"statement": "eyJ0eXBlIjoiaW4tdG90byJ9", "signature": "c2ln"},
                        }
                    ],
                }
            ],
        }
        ok = verify_pep740_provenance_object(valid_prov, expected_Publisher_kind="GitHub")
        self.assertTrue(ok["verified"])
        self.assertEqual(ok["attestation_count"], 1)

        self.assertFalse(verify_pep740_provenance_object({"version": True, "attestation_bundles": []})["verified"])
        self.assertFalse(
            verify_pep740_provenance_object(
                {
                    "version": 1,
                    "attestation_bundles": [
                        {"publisher": {"kind": "UntrustedForge"}, "attestations": [{"version": 1, "envelope": {"statement": "a", "signature": "b"}}]}
                    ],
                }
            )["verified"]
        )

    def test_05_quota_preflight_coordinator_etag304_and_429_backoff(self) -> None:
        meta_raw = b"Metadata-Version: 2.1\nName: cachepkg\nVersion: 0.4.0\n"
        sha = hashlib.sha256(meta_raw).hexdigest()
        url = "https://files.pythonhosted.org/packages/11/22/cachepkg-0.4.0-py3-none-any.whl.metadata"

        coord = Pep658QuotaPreflightCoordinator(budget_bytes=2048, max_requests=5)
        r200 = coord.record_preflight_response(
            url,
            status_code=200,
            etag='"strong-tag-1"',
            retry_after_header=None,
            payload_bytes=meta_raw,
            expected_sha256=sha,
            worst_case_bytes=1024,
        )
        self.assertTrue(r200["admitted"])
        self.assertEqual(r200["wire_bytes"], len(meta_raw))

        r304 = coord.record_preflight_response(
            url,
            status_code=304,
            etag='"strong-tag-1"',
            retry_after_header=None,
            payload_bytes=b"",
            expected_sha256=sha,
            worst_case_bytes=1024,
        )
        self.assertTrue(r304["admitted"])
        self.assertEqual(r304["wire_bytes"], 0)

        r429 = coord.record_preflight_response(
            url,
            status_code=429,
            etag=None,
            retry_after_header="45",
            payload_bytes=b"",
            expected_sha256=sha,
            worst_case_bytes=1024,
        )
        self.assertFalse(r429["admitted"])
        self.assertEqual(r429["backoff_seconds"], 45)


if __name__ == "__main__":
    unittest.main()
