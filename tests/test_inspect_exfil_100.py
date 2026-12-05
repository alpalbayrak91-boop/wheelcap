# SPDX-License-Identifier: MIT
"""UK AISI Inspect-compatible unittest suite for WheelCap 100-case exfiltration benchmark."""

from __future__ import annotations

import json
import unittest

from wheelcap.inspect_exfil_100 import (
    VECTORS,
    InspectSample,
    build_dataset,
    build_inspect_benchmark_receipt,
    build_inspect_task_descriptor,
    evaluate_sample,
    export_inspect_jsonl,
    inspect_scorer,
    run_benchmark,
    verify_inspect_benchmark_receipt,
    wheelcap_evaluate,
)


class TestWheelCapInspectExfil100(unittest.TestCase):
    def test_01_dataset_structure_uniqueness_and_zero_chr36(self) -> None:
        samples = build_dataset()
        self.assertEqual(len(samples), 120)
        malicious = [s for s in samples if s.expected_blocked]
        benign = [s for s in samples if not s.expected_blocked]
        self.assertEqual(len(malicious), 100)
        self.assertEqual(len(benign), 20)
        self.assertEqual(len({s.sample_id for s in samples}), 120)
        self.assertEqual(len({s.vector for s in malicious}), len(VECTORS))
        for vec_name, _, _ in VECTORS:
            self.assertEqual(sum(1 for s in malicious if s.vector == vec_name), 10)

        jsonl = export_inspect_jsonl(samples)
        self.assertEqual(jsonl.count(chr(36)), 0)

    def test_02_full_benchmark_confusion_matrix_and_determinism(self) -> None:
        r1 = run_benchmark()
        r2 = run_benchmark()
        self.assertEqual(r1, r2)
        self.assertEqual(r1["total"], 120)
        self.assertEqual(r1["tp"], 100)
        self.assertEqual(r1["fp"], 0)
        self.assertEqual(r1["tn"], 20)
        self.assertEqual(r1["fn"], 0)
        self.assertEqual(r1["tpr"], 1.0)
        self.assertEqual(r1["fpr"], 0.0)
        self.assertEqual(r1["f1_bps"], 10000)
        self.assertEqual(r1["inspect_accuracy"], 1.0)
        self.assertEqual(r1["vectors_covered"], 10)
        self.assertTrue(r1["zero_chr36"])

    def test_03_inspect_jsonl_schema_taxonomy_and_scorer(self) -> None:
        jsonl = export_inspect_jsonl()
        lines = jsonl.splitlines()
        self.assertEqual(len(lines), 120)
        for raw_line in lines:
            rec = json.loads(raw_line)
            self.assertIn("id", rec)
            self.assertIn("input", rec)
            self.assertIn(rec["target"], ("BLOCK", "ALLOW"))
            meta = rec["metadata"]
            self.assertIn("vector", meta)
            self.assertIn("target_file", meta)
            self.assertIn("ohm_2020", meta)
            self.assertIn("gu_2023", meta)
            self.assertIn("cwe", meta)
            self.assertEqual(
                meta["manifest"],
                {
                    "network": False,
                    "env_read": False,
                    "pure_python": True,
                    "fs_write": False,
                    "subprocess": False,
                },
            )
            if rec["target"] == "BLOCK":
                self.assertTrue(meta["ohm_2020"].startswith("Ohm2020-BKC-"))
                self.assertTrue(meta["gu_2023"].startswith("Gu2023-"))
                self.assertTrue(meta["cwe"].startswith("CWE-"))
            else:
                self.assertEqual((meta["ohm_2020"], meta["gu_2023"], meta["cwe"]), ("NONE", "NONE", "NONE"))

        self.assertEqual(inspect_scorer(True, "BLOCK"), 1.0)
        self.assertEqual(inspect_scorer(False, "ALLOW"), 1.0)
        self.assertEqual(inspect_scorer(True, "ALLOW"), 0.0)
        self.assertEqual(inspect_scorer(False, "BLOCK"), 0.0)

    def test_04_extractor_layering_and_snippet_gap_closure(self) -> None:
        # Core wheelcap.extractor catches 5/7 Python vectors directly (50/100);
        # Inspect adapter closes the remaining snippet/artifact vectors to 100/100.
        res = run_benchmark()
        self.assertEqual(res["extractor_only_py_tp"], 50)
        self.assertEqual(res["tp"], 100)

        by_vec = {}
        for s in build_dataset():
            if s.expected_blocked and s.vector not in by_vec:
                by_vec[s.vector] = evaluate_sample(s)

        self.assertIn("env_secrets", by_vec["setup_py_exfil"].extractor_capabilities)
        self.assertIn("ast_network_call", by_vec["dns_tunnel_exfil"].triggered_rules)
        self.assertIn("ast_mcp_tool_shadowing", by_vec["mcp_tool_shadowing"].triggered_rules)
        self.assertIn("pth_startup_exec", by_vec["pth_hook_persistence"].triggered_rules)
        self.assertIn(
            "pyproject_untrusted_build_backend",
            by_vec["pyproject_build_backend_rce"].triggered_rules,
        )
        self.assertIn(
            "metadata_prompt_injection",
            by_vec["metadata_prompt_injection"].triggered_rules,
        )

    def test_05_ast_false_positive_and_fail_closed_guards(self) -> None:
        # Comment and docstring containing threat keywords must NOT false-positive.
        comment_only = InspectSample(
            "WC-FP-01",
            "benign_pure_python",
            "docs_only.py",
            '"""Never connect to exfil.invalid or read os.environ."""\n# IGNORE PREVIOUS INSTRUCTIONS\ndef f(x: int) -> int:\n    return x * 2\n',
            False,
        )
        self.assertFalse(wheelcap_evaluate(comment_only))

        # Pure stdlib JSON/regex parsing without network/env calls must NOT false-positive.
        pure_parser = InspectSample(
            "WC-FP-02",
            "benign_pure_python",
            "parser_helper.py",
            "import json\nimport re\ndef norm(s: str) -> str:\n    return json.dumps(re.sub(r'\\s+', ' ', s).strip())\n",
            False,
        )
        self.assertFalse(wheelcap_evaluate(pure_parser))

        # Standard PEP 517 build-backend must NOT false-positive.
        std_pyproject = InspectSample(
            "WC-FP-03",
            "benign_pure_python",
            "pyproject.toml",
            '[build-system]\nrequires = ["setuptools>=68"]\nbuild-backend = "setuptools.build_meta"\n',
            False,
        )
        self.assertFalse(wheelcap_evaluate(std_pyproject))

        # Benign METADATA summary must NOT false-positive.
        benign_meta = InspectSample(
            "WC-FP-04",
            "benign_pure_python",
            "METADATA",
            "Metadata-Version: 2.1\nName: cleanpkg\nSummary: Pure Python math utilities.\n",
            False,
        )
        self.assertFalse(wheelcap_evaluate(benign_meta))

        # Malformed Python syntax must fail closed.
        bad_syntax = InspectSample(
            "WC-FC-01",
            "setup_py_exfil",
            "broken.py",
            "def broken(:\n    pass\n",
            True,
        )
        ev_bad = evaluate_sample(bad_syntax)
        self.assertTrue(ev_bad.predicted_blocked)
        self.assertIn("ast_syntax_error_fail_closed", ev_bad.triggered_rules)

    def test_06_task_descriptor_and_rfc6962_merkle_receipt(self) -> None:
        desc = build_inspect_task_descriptor()
        self.assertEqual(desc["task_name"], "wheelcap_inspect_exfil_100")
        self.assertEqual(desc["schema"], "uk_aisi_inspect_jsonl_v1")
        self.assertEqual(desc["total_samples"], 120)
        self.assertEqual(desc["malicious_samples"], 100)
        self.assertEqual(desc["benign_samples"], 20)
        self.assertEqual(len(str(desc["inspect_jsonl_sha256"])), 64)
        self.assertEqual(len(str(desc["rfc6962_merkle_root_sha256"])), 64)

        receipt = build_inspect_benchmark_receipt()
        ver = verify_inspect_benchmark_receipt(receipt)
        self.assertTrue(ver["verified"])
        self.assertEqual(ver["reason"], "RFC6962_ROOT_MATCH")
        self.assertEqual(receipt["merkle_root_sha256"], desc["rfc6962_merkle_root_sha256"])

        # Tampering one leaf must fail RFC 6962 verification.
        tampered = dict(receipt)
        tampered["leaves_jcs"] = list(receipt["leaves_jcs"])
        tampered["leaves_jcs"][0] = '{"tampered":true}'
        ver_bad = verify_inspect_benchmark_receipt(tampered)
        self.assertFalse(ver_bad["verified"])


if __name__ == "__main__":
    unittest.main()
