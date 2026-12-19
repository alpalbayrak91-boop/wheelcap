# SPDX-License-Identifier: MIT
"""Specification and repository-link parity tests for llms.txt (llmstxt.org format)."""

from __future__ import annotations

import ast
import pathlib
import re
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
BLOB_PREFIX = "https://github.com/alpalbayrak91-boop/wheelcap/blob/main/"
MD_LINK_RE = re.compile(r"^- \[([^\]]+)\]\((https://[^)]+)\):\s+(.+)\Z")


class TestLlmsTxtSpec(unittest.TestCase):
    def test_llms_txt_structure_and_clickable_links(self) -> None:
        llms_path = REPO_ROOT / "llms.txt"
        self.assertTrue(llms_path.is_file())
        text = llms_path.read_text(encoding="utf-8")
        self.assertEqual(text.count(chr(36)), 0)

        lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
        self.assertTrue(lines[0].startswith("# WheelCap"))
        self.assertTrue(any(ln.startswith("> ") for ln in lines[:5]))
        self.assertIn("## Optional", text)

        links = []
        for ln in text.splitlines():
            if ln.startswith("- "):
                m = MD_LINK_RE.match(ln.strip())
                self.assertIsNotNone(m, msg=f"Non-compliant llms.txt bullet: {ln}")
                if m is not None:
                    links.append((m.group(1), m.group(2), m.group(3)))

        self.assertGreaterEqual(len(links), 26)

        linked_rel_paths = set()
        for label, url, desc in links:
            self.assertTrue(len(label) > 0 and len(desc) >= 10)
            if url.startswith(BLOB_PREFIX):
                rel = url[len(BLOB_PREFIX):]
                target = REPO_ROOT / rel
                self.assertTrue(target.is_file(), msg=f"Broken llms.txt repository path: {rel}")
                linked_rel_paths.add(rel)

        for py_mod in sorted((REPO_ROOT / "src" / "wheelcap").glob("*.py")):
            rel_mod = py_mod.relative_to(REPO_ROOT).as_posix()
            self.assertIn(rel_mod, linked_rel_paths, msg=f"Missing module in llms.txt: {rel_mod}")

        self.assertIn("formal/WheelCapFormal.lean", linked_rel_paths)
        self.assertIn("CITATION.cff", linked_rel_paths)
        self.assertIn(".zenodo.json", linked_rel_paths)

    def test_zero_assert_and_zero_dollar_in_spec_test(self) -> None:
        src = pathlib.Path(__file__).read_text(encoding="utf-8")
        self.assertEqual(src.count(chr(36)), 0)
        tree = ast.parse(src)
        assert_nodes = sum(1 for n in ast.walk(tree) if isinstance(n, ast.Assert))
        self.assertEqual(assert_nodes, 0)


if __name__ == "__main__":
    unittest.main()
