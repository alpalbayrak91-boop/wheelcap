"""Unit tests for Konu-5 Referee Calibration, Free-API Inventory Sanitizer & Grant Portal Guard."""

from __future__ import annotations

import pathlib
import unittest
from fractions import Fraction

from wheelcap.konu5_referee_and_api_inventory_guard import (
    ApiInventoryRow,
    CuratorRecordInput,
    DEC2026_EXTERNAL_GRANT_GATE_CATALOG,
    LiveQuotaLedgerRow,
    compute_exact_cohen_kappa_binary,
    compute_exact_weighted_kappa_ordinal,
    evaluate_grant_portal_preflight,
    evaluate_kural5v4a,
    evaluate_kural5v4d,
    penalized_provider_score_bps,
    sanitize_api_inventory_row,
    scoped_kanonik_konu_anahtari,
    validate_emergent_ventures_submission,
)


class TestKonu5RefereeAndApiInventoryGuard(unittest.TestCase):
    def test_01_source_and_test_files_contain_zero_ascii36_bytes(self) -> None:
        repo_root = pathlib.Path(__file__).resolve().parents[1]
        targets = [
            repo_root / "src" / "wheelcap" / "konu5_referee_and_api_inventory_guard.py",
            pathlib.Path(__file__).resolve(),
        ]
        for path in targets:
            raw = path.read_bytes()
            self.assertEqual(raw.count(36), 0, f"{path.name} contains forbidden ASCII-36 byte")

    def test_02_scoped_topic_key_prevents_blg_3530d846_erdos714_collision(self) -> None:
        rec = CuratorRecordInput(
            bulgu_id="BLG-3530D846",
            baslik="G6.22 OP-K3 zincirine baglandi",
            istem_head="ProofGate G6.22 ve Erdos 714 n=96..99 tanik zinciri",
            kanit=3,
            yenilik=2,
            kullanilabilirlik=3,
            existing_topic_keys=("erdos-714",),
            local_receipt_claimed=True,
            shared_workspace_persisted=True,
        )
        legacy = evaluate_kural5v4a(rec)
        hardened = evaluate_kural5v4d(rec)
        self.assertEqual(legacy["topic_key"], "erdos-714")
        self.assertTrue(legacy["topic_collision"])
        self.assertEqual(legacy["durum"], "ZAYIF")
        self.assertEqual(hardened["topic_key"], "g6-22-op-k3-zincirine-baglandi")
        self.assertFalse(hardened["topic_collision"])
        self.assertEqual(hardened["durum"], "ADAY")
        self.assertEqual(
            scoped_kanonik_konu_anahtari("Erdos 714 G6.22 koprusu", ""),
            "erdos-714--g6-22",
        )

    def test_03_ephemeral_unpersisted_receipt_fails_closed_in_kural5v4d(self) -> None:
        rec = CuratorRecordInput(
            bulgu_id="BLG-65D706C9",
            baslik="Tahta Lab EUDR DDS ve Wave-18 regresyon onarimi",
            istem_head="Wave-18 denetimi",
            kanit=3,
            yenilik=2,
            kullanilabilirlik=3,
            local_receipt_claimed=True,
            shared_workspace_persisted=False,
            primary_archive_count=0,
        )
        self.assertEqual(evaluate_kural5v4a(rec)["durum"], "ADAY")
        res_v4d = evaluate_kural5v4d(rec)
        self.assertFalse(res_v4d["etkin_makbuz"])
        self.assertEqual(res_v4d["durum"], "ZAYIF")

    def test_04_coi0_handoff_preserved_while_own_truncation_blocked(self) -> None:
        coi0_rec = CuratorRecordInput(
            bulgu_id="BLG-E9AA47EE",
            baslik="Chen-Chvatal metrik dogrusu icin cift-hakem dogrulamasi",
            istem_head="OEIS cift hakem",
            kanit=3,
            yenilik=3,
            kullanilabilirlik=2,
            own_scope_truncated=False,
            coi0_or_alp_handoff_only=True,
            local_receipt_claimed=True,
            shared_workspace_persisted=True,
        )
        self.assertEqual(evaluate_kural5v4a(coi0_rec)["durum"], "ZAYIF")
        res_v4d = evaluate_kural5v4d(coi0_rec)
        self.assertEqual(res_v4d["durum"], "ADAY")
        self.assertTrue(res_v4d["coi0_handoff_preserved"])

        truncated_rec = CuratorRecordInput(
            bulgu_id="BLG-E0D0A2C1",
            baslik="Swiss Post e-oylama on-denetim kapisi",
            istem_head="Swiss Post",
            kanit=2,
            yenilik=2,
            kullanilabilirlik=2,
            own_scope_truncated=True,
            coi0_or_alp_handoff_only=False,
            local_receipt_claimed=True,
            shared_workspace_persisted=True,
        )
        self.assertEqual(evaluate_kural5v4d(truncated_rec)["durum"], "ZAYIF")

    def test_05_exact_fraction_cohen_kappa_and_weighted_ordinal_invariants(self) -> None:
        # 30-item cohort confusion matrix: 11 TP, 12 TN, 4 FP, 3 FN => Po = 23/30, Pe = 450/900 = 1/2
        rater_a = [True] * 15 + [False] * 15
        rater_b = [True] * 11 + [False] * 4 + [True] * 3 + [False] * 12
        stats = compute_exact_cohen_kappa_binary(rater_a, rater_b)
        self.assertEqual(stats["po"], Fraction(23, 30))
        self.assertEqual(stats["pe"], Fraction(1, 2))
        self.assertEqual(stats["kappa"], Fraction(8, 15))
        self.assertGreater(stats["gwet_ac1"], Fraction(1, 2))

        ord_a = [3, 3, 2, 2, 1, 0]
        ord_b = [3, 2, 2, 2, 1, 0]
        quad = compute_exact_weighted_kappa_ordinal(ord_a, ord_b, scheme="quadratic")
        lin = compute_exact_weighted_kappa_ordinal(ord_a, ord_b, scheme="linear")
        self.assertGreater(quad["kappa"], lin["kappa"])
        self.assertLessEqual(quad["kappa"], Fraction(1, 1))

    def test_06_api_inventory_sanitizer_blocks_four_phantom_rows_and_scores_groq(self) -> None:
        live_map = {
            "sambanova": LiveQuotaLedgerRow("sambanova", "gpt-oss-120b", 20, 20, 9100, True, 0, 0),
            "groq": LiveQuotaLedgerRow("groq", "qwen/qwen3.8-27b", 30, 1000, 9300, False, 54, 21),
            "groq_oss120b": LiveQuotaLedgerRow("groq_oss120b", "openai/gpt-oss-120b", 30, 1000, 9450, False, 114, 0),
        }
        cerebras = ApiInventoryRow("cerebras_free", "https://api.cerebras.ai/v1", "llama-3.3-70b", 0.0, 30, 1000, True, False)
        mistral = ApiInventoryRow("mistral_codestral_free", "https://api.mistral.ai/v1", "codestral-latest", 0.0, 30, 500, True, False)
        nvidia = ApiInventoryRow("nvidia_nim_free", "https://integrate.api.nvidia.com/v1", "nemotron", 0.0, 40, 1000, True, False)
        sambanova = ApiInventoryRow("sambanova_rdu_free", "https://api.sambanova.ai/v1", "Meta-Llama-3.3-70B-Instruct", 0.0, 20, 100, True, False)
        om_kimi = ApiInventoryRow("om_kimi_k3_1_pro", "https://os.openmathmodel.org/v1", "moonshotai/kimi-k3.1-pro", 0.0, 120, 20000, True, True)

        r_cer = sanitize_api_inventory_row(cerebras, live_map)
        self.assertFalse(r_cer["admissible"])
        self.assertIn("CARD_GATED_TRIAL_RETIRED_FREE_TIER", r_cer["reasons"])

        r_mis = sanitize_api_inventory_row(mistral, live_map)
        self.assertFalse(r_mis["admissible"])
        self.assertIn("ENDPOINT_HTTP_402_HOST_MISMATCH_REQUIRES_CODESTRAL_HOST", r_mis["reasons"])

        r_nv = sanitize_api_inventory_row(nvidia, live_map)
        self.assertFalse(r_nv["admissible"])
        self.assertIn("ONE_TIME_STARTER_CREDITS_NOT_DAILY_RPD", r_nv["reasons"])

        r_sn = sanitize_api_inventory_row(sambanova, live_map)
        self.assertFalse(r_sn["admissible"])
        self.assertEqual(r_sn["effective_rpd"], 0)
        self.assertEqual(r_sn["live_rpd_cap"], 20)
        self.assertIn("LIVE_BILLING_QUARANTINED", r_sn["reasons"])
        self.assertIn("RPD_OVERSTATED_VS_LIVE_LEDGER", r_sn["reasons"])

        r_om = sanitize_api_inventory_row(om_kimi, live_map)
        self.assertTrue(r_om["admissible"])
        self.assertEqual(r_om["effective_rpd"], 20000)

        s_qwen = penalized_provider_score_bps(9300, 54, 21)
        s_oss120 = penalized_provider_score_bps(9450, 114, 0)
        self.assertEqual(s_qwen, 8180)
        self.assertEqual(s_oss120, 9450)
        self.assertLess(s_qwen, s_oss120)

    def test_07_emergent_ventures_and_six_grant_portals_preflight(self) -> None:
        self.assertEqual(len(DEC2026_EXTERNAL_GRANT_GATE_CATALOG), 6)
        ev_bad_pdf = validate_emergent_ventures_submission(
            proposal_text="Independent formal verification work in Istanbul with budget 15000 USD.",
            tweet_pitch="Formal verification CI gates for open-source Python & Lean 4 packages.",
            attachment_filename="proposal_deck.pdf",
            ai_generated_prose=False,
        )
        self.assertFalse(ev_bad_pdf["admissible"])
        self.assertIn("SILENT_FORMASSEMBLY_PDF_TRAP_PROSE_FORBIDS_PDF", ev_bad_pdf["errors"])

        ev_ok = validate_emergent_ventures_submission(
            proposal_text="Independent formal verification work in Istanbul with budget 15000 USD.",
            tweet_pitch="Formal verification CI gates for open-source Python & Lean 4 packages.",
            attachment_filename="proposal_budget.docx",
            ai_generated_prose=False,
        )
        self.assertTrue(ev_ok["admissible"])

        aria_solo = evaluate_grant_portal_preflight(
            "ARIA_SAFEGUARDED_AI_CYBER_T1", now_utc="2026-12-05T19:00:00Z", has_org_or_teaming_partner=False
        )
        self.assertFalse(aria_solo["admissible"])
        aria_teamed = evaluate_grant_portal_preflight(
            "ARIA_SAFEGUARDED_AI_CYBER_T1", now_utc="2026-12-05T19:00:00Z", has_org_or_teaming_partner=True
        )
        self.assertTrue(aria_teamed["admissible"])

        osv_dec = evaluate_grant_portal_preflight("OSHAUGHNESSY_FELLOWSHIP_2027", now_utc="2026-12-05T19:00:00Z")
        self.assertFalse(osv_dec["admissible"])
        osv_jan = evaluate_grant_portal_preflight("OSHAUGHNESSY_FELLOWSHIP_2027", now_utc="2027-01-02T00:00:00Z")
        self.assertTrue(osv_jan["admissible"])

        self.assertFalse(
            evaluate_grant_portal_preflight("FORESIGHT_AI_SAFETY_NODES", now_utc="2026-12-05T19:00:00Z")["admissible"]
        )
        self.assertFalse(
            evaluate_grant_portal_preflight("UK_AISI_GRANTS", now_utc="2026-12-05T19:00:00Z", has_org_or_teaming_partner=True)["admissible"]
        )
        self.assertFalse(
            evaluate_grant_portal_preflight("MEDICI_1517_FUND", now_utc="2026-12-05T19:00:00Z")["admissible"]
        )


if __name__ == "__main__":
    unittest.main()
