# SPDX-License-Identifier: MIT
"""Regression matrix & AST guardrail for OASIS SARIF 2.1.0 artifactLocation.uri sanitization."""

from __future__ import annotations

import ast
import unittest
from pathlib import Path

from wheelcap.diff import DiffResult
from wheelcap.extractor import Finding, ScanResult
from wheelcap.sbom_receipt import build_sarif_report, sanitize_sarif_artifact_uri

REPO_ROOT = Path(__file__).resolve().parents[1]

ATTACK_PAYLOADS = (
    "javascript:alert(1)#x?q=1",
    "file://evil.example/../../etc/passwd",
    "%2e%2e/%2e%2e/etc/passwd",
    "%252e%252e/%252fetc/passwd",
    "C:\\Windows\\System32\\evil.py",
    "pkg/a\nb\x00c.py",
    "/abs/path/mod.py",
    "https://evil.example/payload.py?a=1#frag",
    "",
)


class TestSarifUriHardening(unittest.TestCase):
    def _assert_safe_uri(self, uri: str, label: str) -> None:
        low = uri.lower()
        self.assertTrue(bool(uri), f"{label}: empty uri")
        self.assertFalse(
            low.startswith(("javascript:", "file:", "data:", "vbscript:", "http:", "https:")),
            f"{label}: scheme leak {uri!r}",
        )
        self.assertNotIn("..", uri, f"{label}: traversal leak {uri!r}")
        self.assertNotIn("?", uri, f"{label}: query leak {uri!r}")
        self.assertNotIn("#", uri, f"{label}: fragment leak {uri!r}")
        self.assertNotIn(":", uri, f"{label}: colon leak {uri!r}")
        self.assertNotIn("\\", uri, f"{label}: backslash leak {uri!r}")
        self.assertNotIn("%2e", low, f"{label}: encoded-dot leak {uri!r}")
        self.assertFalse(uri.startswith("/"), f"{label}: absolute path leak {uri!r}")
        self.assertFalse(
            any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in uri),
            f"{label}: control char leak {uri!r}",
        )

    def test_01_sanitizer_blocks_all_payloads_and_is_idempotent(self) -> None:
        for payload in ATTACK_PAYLOADS:
            clean = sanitize_sarif_artifact_uri(payload)
            self._assert_safe_uri(clean, f"direct({payload!r})")
            self.assertEqual(
                sanitize_sarif_artifact_uri(clean),
                clean,
                f"not idempotent on {payload!r} -> {clean!r}",
            )

    def test_02_valid_relative_paths_preserved(self) -> None:
        for rel in (
            "pkg/mod.py",
            "pkg-1.0.dist-info/RECORD",
            "src/wheelcap/sbom_receipt.py",
        ):
            self.assertEqual(sanitize_sarif_artifact_uri(rel), rel)

    def test_03_build_sarif_report_sanitizes_all_three_sinks(self) -> None:
        for payload in ATTACK_PAYLOADS:
            finding = Finding(
                capability="dynamic_exec",
                severity=5,
                file=payload,
                line=7,
                symbol="eval",
                detail="dynamic code execution",
            )
            scan = ScanResult(
                target=payload or "/tmp/evil.whl",
                target_kind="wheel",
                files_scanned=1,
                python_files=1,
                file_hashes={"pkg/mod.py": "b" * 64},
                capabilities=["dynamic_exec"],
                capability_counts={"dynamic_exec": 1},
                max_severity=5,
                findings=[finding],
                artifact_sha256="a" * 64,
                record_anomalies=[f"unlisted_member:{payload}"],
            )
            diff = DiffResult(
                baseline_target="src.tar.gz",
                candidate_target="pkg.whl",
                verdict="BLOCK",
                risk_escalation="CRITICAL",
                exit_code_recommended=2,
                added_capabilities=["dynamic_exec"],
                removed_capabilities=[],
                unchanged_capabilities=[],
                new_findings=[finding.to_dict()],
                phantom_python_files=[payload],
                modified_python_files=[],
                record_anomalies=[f"hash_mismatch:{payload}"],
            )
            sarif = build_sarif_report(scan, diff=diff)
            results = sarif["runs"][0]["results"]
            self.assertEqual(len(results), 3)
            for res in results:
                uri = res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
                self._assert_safe_uri(uri, f"{res['ruleId']}({payload!r})")

    def test_04_ast_guard_all_artifact_locations_sanitized(self) -> None:
        checked = 0
        for py_file in sorted((REPO_ROOT / "src" / "wheelcap").rglob("*.py")):
            tree = ast.parse(py_file.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if not isinstance(node, ast.Dict):
                    continue
                for key, val in zip(node.keys, node.values):
                    if isinstance(key, ast.Constant) and key.value == "artifactLocation":
                        self.assertIsInstance(val, ast.Dict)
                        uri_vals = [
                            v
                            for k, v in zip(val.keys, val.values)
                            if isinstance(k, ast.Constant) and k.value == "uri"
                        ]
                        self.assertEqual(len(uri_vals), 1)
                        uri_node = uri_vals[0]
                        self.assertIsInstance(
                            uri_node,
                            ast.Call,
                            f"{py_file.name}: raw non-call artifactLocation.uri",
                        )
                        self.assertIsInstance(uri_node.func, ast.Name)
                        self.assertEqual(uri_node.func.id, "sanitize_sarif_artifact_uri")
                        checked += 1
        self.assertGreaterEqual(checked, 3)

    def test_05_zero_assert_and_zero_chr36(self) -> None:
        for rel in ("src/wheelcap/sbom_receipt.py", "tests/test_sarif_uri_hardening.py"):
            raw = (REPO_ROOT / rel).read_bytes()
            self.assertEqual(raw.count(bytes([36])), 0, f"ASCII-36 found in {rel}")
            tree = ast.parse(raw.decode("utf-8"))
            asserts = [n for n in ast.walk(tree) if isinstance(n, ast.Assert)]
            self.assertEqual(asserts, [], f"assert statement found in {rel}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
