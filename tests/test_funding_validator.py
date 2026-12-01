"""Unit tests for FLOSS/fund funding.json v1.0.0/v1.1.0 & go-funding-json validator."""
from __future__ import annotations

import copy
import json
import pathlib
import tempfile
import unittest

from wheelcap.funding_validator import (
    classify_well_known,
    is_disallowed_cdn_host,
    is_valid_id,
    is_valid_tag,
    main,
    validate_funding_manifest,
    validate_manifest_file,
)

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
CANON_WHEELCAP_URL = "https://github.com/alpalbayrak91-boop/wheelcap/blob/main/funding.json"


class TestFundingManifestValidator(unittest.TestCase):
    def setUp(self) -> None:
        self.manifest_path = REPO_ROOT / "funding.json"
        self.well_known_path = REPO_ROOT / ".well-known" / "funding-manifest-urls"
        self.base = json.loads(self.manifest_path.read_text(encoding="utf-8"))

    def test_01_repo_funding_manifest_and_well_known_strict_valid(self) -> None:
        rep = validate_manifest_file(
            self.manifest_path,
            manifest_url=CANON_WHEELCAP_URL,
            well_known_path=self.well_known_path,
            strict_warnings=True,
        )
        self.assertTrue(rep["valid"], rep)
        self.assertEqual(rep["error_count"], 0)
        self.assertEqual(rep["warning_count"], 0)
        wk_lines = [ln.strip() for ln in self.well_known_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertEqual(wk_lines, [CANON_WHEELCAP_URL])

    def test_02_version_v100_vs_v110_and_missing_version_guard(self) -> None:
        m_v110 = copy.deepcopy(self.base)
        m_v110["version"] = "v1.1.0"
        rep_110 = validate_funding_manifest(m_v110, manifest_url=CANON_WHEELCAP_URL)
        self.assertTrue(rep_110["valid"])
        self.assertGreaterEqual(rep_110["warning_count"], 1)

        m_missing = copy.deepcopy(self.base)
        del m_missing["version"]
        rep_miss = validate_funding_manifest(m_missing, schema_mode="v1.1.0")
        self.assertFalse(rep_miss["valid"])

        m_v2 = copy.deepcopy(self.base)
        m_v2["version"] = "v2.0.0"
        self.assertFalse(validate_funding_manifest(m_v2)["valid"])

    def test_03_entity_organisation_spelling_and_email_display_name_reject(self) -> None:
        bad_org = copy.deepcopy(self.base)
        bad_org["entity"]["type"] = "organization"
        self.assertFalse(validate_funding_manifest(bad_org)["valid"])

        bad_mail = copy.deepcopy(self.base)
        bad_mail["entity"]["email"] = "Alp <alpalbayrak91@gmail.com>"
        self.assertFalse(validate_funding_manifest(bad_mail)["valid"])

    def test_04_id_and_tag_lexical_rules_reject_double_hyphen_and_uppercase(self) -> None:
        self.assertTrue(is_valid_id("wheelcap-core-10k"))
        self.assertFalse(is_valid_id("ab"))
        self.assertFalse(is_valid_id("wheel--cap"))
        self.assertFalse(is_valid_id("-wheelcap"))
        self.assertFalse(is_valid_id("WheelCap"))

        self.assertTrue(is_valid_tag("supply-chain"))
        self.assertFalse(is_valid_tag("supply--chain"))
        self.assertFalse(is_valid_tag("supply_chain"))
        self.assertFalse(is_valid_tag("SupplyChain"))

    def test_05_spdx_license_validation_and_bare_license_warning(self) -> None:
        bad_spdx = copy.deepcopy(self.base)
        bad_spdx["projects"][0]["licenses"] = ["spdx:FAKE-LICENSE-99"]
        self.assertFalse(validate_funding_manifest(bad_spdx)["valid"])

        bare_lic = copy.deepcopy(self.base)
        bare_lic["projects"][0]["licenses"] = ["MIT"]
        rep_bare = validate_funding_manifest(bare_lic)
        self.assertTrue(rep_bare["valid"])
        self.assertEqual(rep_bare["warning_count"], 1)

    def test_06_channel_referential_integrity_and_duplicate_guid_reject(self) -> None:
        dangling = copy.deepcopy(self.base)
        dangling["funding"]["plans"][0]["channels"] = ["nonexistent-channel"]
        self.assertFalse(validate_funding_manifest(dangling)["valid"])

        dup_plan = copy.deepcopy(self.base)
        dup_plan["funding"]["plans"][1]["guid"] = dup_plan["funding"]["plans"][0]["guid"]
        self.assertFalse(validate_funding_manifest(dup_plan)["valid"])

    def test_07_currency_and_bool_amount_guards(self) -> None:
        bad_curr = copy.deepcopy(self.base)
        bad_curr["funding"]["plans"][0]["currency"] = "usd"
        self.assertFalse(validate_funding_manifest(bad_curr)["valid"])

        bool_amt = copy.deepcopy(self.base)
        bool_amt["funding"]["plans"][0]["amount"] = True
        self.assertFalse(validate_funding_manifest(bool_amt)["valid"])

    def test_08_cdn_domain_blocklist_rejects_raw_githubusercontent(self) -> None:
        self.assertTrue(is_disallowed_cdn_host("raw.githubusercontent.com"))
        self.assertTrue(is_disallowed_cdn_host("s3.amazonaws.com"))
        self.assertFalse(is_disallowed_cdn_host("github.com"))

        state, msg = classify_well_known(
            "https://raw.githubusercontent.com/alpalbayrak91-boop/wheelcap/main/funding.json",
            "https://github.com/alpalbayrak91-boop/wheelcap",
            "",
        )
        self.assertEqual(state, "invalid")
        self.assertIn("CDN", msg or "")

    def test_09_well_known_four_states_same_repo_profile_and_cross_origin(self) -> None:
        st_same, _ = classify_well_known(
            CANON_WHEELCAP_URL,
            "https://github.com/alpalbayrak91-boop/wheelcap",
            "",
        )
        self.assertEqual(st_same, "not_required")

        st_owner, _ = classify_well_known(
            CANON_WHEELCAP_URL,
            "https://github.com/alpalbayrak91-boop",
            "",
        )
        self.assertEqual(st_owner, "not_required")

        st_profile, _ = classify_well_known(
            "https://github.com/alpalbayrak91-boop/alpalbayrak91-boop/blob/main/funding.json",
            "https://github.com/alpalbayrak91-boop/wheelcap",
            "",
        )
        self.assertEqual(st_profile, "not_required")

        st_req, _ = classify_well_known(
            CANON_WHEELCAP_URL,
            "https://alpalbayrak91-boop.github.io/wheelcap/",
            "",
        )
        self.assertEqual(st_req, "required")

        st_val, _ = classify_well_known(
            CANON_WHEELCAP_URL,
            "https://alpalbayrak91-boop.github.io/wheelcap/",
            "https://alpalbayrak91-boop.github.io/wheelcap/.well-known/funding-manifest-urls",
            well_known_lines=[CANON_WHEELCAP_URL],
        )
        self.assertEqual(st_val, "valid")

    def test_10_well_known_provenance_mismatch_catching_cdn_url_defect(self) -> None:
        st_bad_wk, msg = classify_well_known(
            "https://github.com/alpalbayrak91-boop/proofgate/blob/main/funding.json",
            "https://alpalbayrak91-boop.github.io/proofgate/",
            "https://alpalbayrak91-boop.github.io/proofgate/.well-known/funding-manifest-urls",
            well_known_lines=["https://raw.githubusercontent.com/alpalbayrak91-boop/proofgate/main/funding.json"],
        )
        self.assertEqual(st_bad_wk, "invalid")
        self.assertIn("not found", msg or "")

    def test_11_redundant_same_origin_well_known_emits_warning(self) -> None:
        m_red = copy.deepcopy(self.base)
        m_red["projects"][0]["repositoryUrl"]["wellKnown"] = (
            "https://github.com/alpalbayrak91-boop/wheelcap/blob/main/.well-known/funding-manifest-urls"
        )
        rep = validate_funding_manifest(m_red, manifest_url=CANON_WHEELCAP_URL)
        self.assertTrue(rep["valid"])
        self.assertGreaterEqual(rep["warning_count"], 1)

    def test_12_raw_bytes_ascii_36_rejected(self) -> None:
        bad_raw = b'{"version": "' + bytes([36]) + b'1.0.0"}'
        rep = validate_funding_manifest(self.base, raw_bytes=bad_raw)
        self.assertFalse(rep["valid"])

    def test_13_cli_exit_codes_zero_and_nonzero(self) -> None:
        rc_ok = main([
            str(self.manifest_path),
            "--manifest-url",
            CANON_WHEELCAP_URL,
            "--well-known-file",
            str(self.well_known_path),
            "--strict",
        ])
        self.assertEqual(rc_ok, 0)

        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as tf:
            bad = copy.deepcopy(self.base)
            bad["version"] = "v9.0.0"
            json.dump(bad, tf)
            tmp_path = pathlib.Path(tf.name)
        try:
            rc_bad = main([str(tmp_path)])
            self.assertEqual(rc_bad, 1)
        finally:
            tmp_path.unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main()
