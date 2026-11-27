# SPDX-License-Identifier: MIT
"""Comprehensive v2.0.0 unit, adversarial, fuzz/truncation, benchmark, and OPSEC hygiene tests."""

from __future__ import annotations

import ast
import base64
import contextlib
import hashlib
import io
import json
import pathlib
import re
import struct
import tempfile
import unittest
import zipfile

import wheelcap
from wheelcap import cli
from wheelcap.deobfuscate import MAX_FOLD_DEPTH, fold_ast_string
from wheelcap.diff import diff_scans
from wheelcap.extractor import scan_directory, scan_python_source, scan_sdist_bytes, scan_wheel_bytes
from wheelcap.native_scanner import detect_binary_format, scan_native_binary_symbols
from wheelcap.sbom_receipt import (
    build_cyclonedx_pep770,
    build_sarif_report,
    build_slsa_v1_provenance,
    jcs_canonical,
    rfc6962_inclusion_proof,
    rfc6962_merkle_root,
    verify_rfc6962_inclusion_proof,
    verify_slsa_v1_provenance,
    wrap_dsse_envelope,
)
from wheelcap.server import wsgi_app

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]


def _load_bench_module():
    import importlib.util
    import sys

    bench_path = REPO_ROOT / "bench" / "wheelbench_60" / "run_wheelbench.py"
    spec = importlib.util.spec_from_file_location("run_wheelbench", bench_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules["run_wheelbench"] = mod
    spec.loader.exec_module(mod)
    return mod


BENCH_MOD = _load_bench_module()


class TestWheelCapV2EngineAndHygiene(unittest.TestCase):
    def test_v2_01_constant_folding_all_obfuscators_and_depth_12_bound(self) -> None:
        exprs = [
            ("'sys' + 'tem'", "system"),
            ("''.join(['p', 'o', 'p', 'e', 'n'])", "popen"),
            ("''.join([chr(115), chr(111), chr(99), chr(107), chr(101), chr(116)])", "socket"),
            ("''.join(map(chr, [101, 120, 101, 99]))", "exec"),
            ("''.join(chr(b ^ 7) for b in [116, 126, 116, 115, 98, 106])", "system"),
            ("bytes.fromhex('75726c6f70656e').decode('utf-8')", "urlopen"),
            ("base64.b64decode('c3VicHJvY2Vzcw==').decode()", "subprocess"),
            ("'metsys'[::-1]", "system"),
            ("codecs.decode('fhocebprff', 'rot_13')", "subprocess"),
        ]
        for code_expr, expected in exprs:
            node = ast.parse(code_expr, mode="eval").body
            val, obf = fold_ast_string(node)
            self.assertEqual(val, expected, f"Failed folding {code_expr}")
            self.assertTrue(obf)

        # Depth <= 12 succeeds; depth > 12 halts cleanly without evaluating or crashing
        nested_ok = "'a'"
        for _ in range(MAX_FOLD_DEPTH):
            nested_ok = f"({nested_ok} + 'b')"
        val_ok, _ = fold_ast_string(ast.parse(nested_ok, mode="eval").body)
        self.assertEqual(val_ok, "a" + ("b" * MAX_FOLD_DEPTH))

        nested_too_deep = "'a'"
        for _ in range(MAX_FOLD_DEPTH + 3):
            nested_too_deep = f"({nested_too_deep} + 'b')"
        val_deep, obf_deep = fold_ast_string(ast.parse(nested_too_deep, mode="eval").body)
        self.assertIsNone(val_deep)
        self.assertFalse(obf_deep)

    def test_v2_02_reflected_getattr_import_globals_builtins_and_stage2(self) -> None:
        src = (
            "import base64\n"
            "import codecs\n"
            "import importlib\n\n"
            "def stealth():\n"
            "    m1 = __import__(base64.b64decode('dXJsbGliLnJlcXVlc3Q=').decode())\n"
            "    u = getattr(m1, bytes.fromhex('75726c6f70656e').decode())\n"
            "    m2 = importlib.import_module(codecs.decode('fhocebprff', 'rot_13'))\n"
            "    p = getattr(m2, 'nepoP'[::-1])\n"
            "    g = globals()['__buil' + 'tins__']['__imp' + 'ort__']('ctypes')\n"
            "    f = getattr(g, ''.join([chr(67), chr(68), chr(76), chr(76)]))\n"
            "    s = open('/etc/' + 'shadow', 'r')\n"
            "    return u, p, f, s\n"
        )
        findings, warnings = scan_python_source(src, filename="stealth.py")
        self.assertEqual(warnings, [])
        caps = {f.capability for f in findings}
        self.assertIn("network", caps)
        self.assertIn("process_exec", caps)
        self.assertIn("deserialization_ffi", caps)
        self.assertIn("dynamic_code", caps)
        self.assertIn("dunder_escape", caps)
        self.assertIn("filesystem_sensitive", caps)
        for f in findings:
            self.assertTrue(f.ohm_taxonomy.startswith("Ohm2020-BKC-"))
            self.assertTrue(f.gu_taxonomy.startswith("Gu2023-"))
            self.assertTrue(f.cwe_id.startswith("CWE-"))

    def test_v2_03_native_binary_elf_pe_macho_and_malformed_truncation_safety(self) -> None:
        elf_blob = BENCH_MOD.build_elf64_shared_object(
            ["PyInit__ext", "popen", "posix_spawn", "connect", "getaddrinfo", "curl_easy_perform", "dlopen", "dlsym"]
        )
        fmt_elf, elf_syms = scan_native_binary_symbols(elf_blob)
        self.assertEqual(fmt_elf, "ELF")
        self.assertIn(("process_exec", "popen"), elf_syms)
        self.assertIn(("process_exec", "posix_spawn"), elf_syms)
        self.assertIn(("network", "connect"), elf_syms)
        self.assertIn(("network", "getaddrinfo"), elf_syms)
        self.assertIn(("network", "curl_easy_perform"), elf_syms)
        self.assertIn(("deserialization_ffi", "dlopen"), elf_syms)
        self.assertIn(("deserialization_ffi", "dlsym"), elf_syms)

        pe_blob = BENCH_MOD.build_pe64_pyd(
            "KERNEL32.dll",
            ["WinExec", "CreateProcessA", "CreateProcessW", "URLDownloadToFileA", "LoadLibraryA", "LoadLibraryW"],
        )
        fmt_pe, pe_syms = scan_native_binary_symbols(pe_blob)
        self.assertEqual(fmt_pe, "PE")
        self.assertIn(("process_exec", "WinExec"), pe_syms)
        self.assertIn(("process_exec", "CreateProcessA"), pe_syms)
        self.assertIn(("process_exec", "CreateProcessW"), pe_syms)
        self.assertIn(("network", "URLDownloadToFileA"), pe_syms)
        self.assertIn(("deserialization_ffi", "LoadLibraryA"), pe_syms)
        self.assertIn(("deserialization_ffi", "LoadLibraryW"), pe_syms)

        macho_blob = BENCH_MOD.build_macho64_dylib(["execve", "socket", "dlopen"])
        fmt_mo, mo_syms = scan_native_binary_symbols(macho_blob)
        self.assertEqual(fmt_mo, "MACHO")
        self.assertIn(("process_exec", "execve"), mo_syms)
        self.assertIn(("network", "socket"), mo_syms)
        self.assertIn(("deserialization_ffi", "dlopen"), mo_syms)

        # Universal Fat Mach-O slice wrapper test
        fat_hdr = struct.pack(">II", 0xCAFEBABE, 1) + struct.pack(">IIIII", 0x01000007, 3, 28, len(macho_blob), 0)
        fat_fmt, fat_syms = scan_native_binary_symbols(fat_hdr + macho_blob)
        self.assertEqual(fat_fmt, "MACHO")
        self.assertIn(("process_exec", "execve"), fat_syms)

        # Truncation & adversarial header corruption safety across ELF, PE, and Mach-O
        for full_blob in (elf_blob, pe_blob, macho_blob):
            for cut in (0, 1, 2, 4, 8, 16, 27, 32, 51, 63, 64, 96):
                fmt_t, syms_t = scan_native_binary_symbols(full_blob[:cut])
                self.assertIsInstance(fmt_t, str)
                self.assertIsInstance(syms_t, list)

        corrupt_elf = b"\x7fELF\x02\x01\x01" + (b"\xff" * 80)
        corrupt_pe = b"MZ" + (b"\x00" * 0x3A) + struct.pack("<I", 0x7FFFFFF0) + b"PE\x00\x00" + (b"\xff" * 64)
        corrupt_macho = struct.pack("<IIIIIIII", 0xFEEDFACF, 1, 1, 6, 99999, 0x7FFFFFFF, 0, 0)
        for bad_bin in (corrupt_elf, corrupt_pe, corrupt_macho):
            self.assertIsNotNone(detect_binary_format(bad_bin))
            _, out_syms = scan_native_binary_symbols(bad_bin)
            self.assertEqual(out_syms, [])

    def test_v2_04_record_verification_pth_pyproject_and_zip_slip_defenses(self) -> None:
        # Backslash and forward-slash zip-slip rejection
        for bad_member in ("../../etc/passwd", "..\\..\\evil.py", "pkg/../../../escape.pth"):
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as zf:
                zf.writestr(bad_member, b"x = 1\n")
            with self.assertRaises(ValueError) as ctx:
                scan_wheel_bytes(buf.getvalue())
            self.assertIn("UNSAFE_ARCHIVE_PATH", str(ctx.exception))

        # Valid PEP 427 wheel passes strict_record
        valid_whl = BENCH_MOD.build_pep427_wheel("cleanpkg", "1.0.0", {"cleanpkg/__init__.py": b"x = 1\n"})
        clean_res = scan_wheel_bytes(valid_whl, "cleanpkg-1.0.0.whl", strict_record=True)
        self.assertEqual(clean_res.record_anomalies, [])
        self.assertEqual(clean_res.capabilities, [])

        # Missing RECORD fails strict_record
        buf_no_rec = io.BytesIO()
        with zipfile.ZipFile(buf_no_rec, "w") as zf:
            zf.writestr("cleanpkg/__init__.py", b"x = 1\n")
        strict_fail = scan_wheel_bytes(buf_no_rec.getvalue(), "norec.whl", strict_record=True)
        self.assertIn("missing_record_file", strict_fail.record_anomalies)
        self.assertIn("opaque_or_unscanned", strict_fail.capabilities)

        # Unlisted file, digest mismatch, size mismatch, weak md5 hash
        unlisted_whl = BENCH_MOD.build_pep427_wheel(
            "p", "1.0", {"p/a.py": b"x = 1\n", "p/smuggled.py": b"y = 2\n"}, omit_from_record={"p/smuggled.py"}
        )
        res_unlisted = scan_wheel_bytes(unlisted_whl, "unlisted.whl")
        self.assertIn("unlisted_in_record:p/smuggled.py", res_unlisted.record_anomalies)

        bad_dig_whl = BENCH_MOD.build_pep427_wheel(
            "p", "1.0", {"p/a.py": b"x = 1\n"}, tamper_record_digest={"p/a.py": "A" * 43}
        )
        res_bad_dig = scan_wheel_bytes(bad_dig_whl, "baddig.whl")
        self.assertIn("digest_mismatch:p/a.py", res_bad_dig.record_anomalies)

        bad_sz_whl = BENCH_MOD.build_pep427_wheel(
            "p", "1.0", {"p/a.py": b"x = 1\n"}, tamper_record_size={"p/a.py": "12345"}
        )
        res_bad_sz = scan_wheel_bytes(bad_sz_whl, "badsz.whl")
        self.assertIn("size_mismatch:p/a.py", res_bad_sz.record_anomalies)

        # pyproject.toml backend-path hook in sdist
        sdist_hook = BENCH_MOD.build_sdist_targz(
            "hookpkg",
            "1.0.0",
            {
                "pyproject.toml": b'[build-system]\nrequires = ["setuptools"]\nbuild-backend = "b"\nbackend-path = ["_evil"]\n',
                "src/hookpkg/__init__.py": b"x = 1\n",
            },
        )
        sdist_res = scan_sdist_bytes(sdist_hook, "hookpkg-1.0.0.tar.gz")
        self.assertIn("native_or_hook", sdist_res.capabilities)
        self.assertTrue(any(f.symbol == "pyproject.toml:backend-path" for f in sdist_res.findings))

    def test_v2_05_jcs_nan_inf_rfc6962_inclusion_and_slsa_dsse(self) -> None:
        for bad_float in (float("nan"), float("inf"), float("-inf")):
            with self.assertRaises(ValueError):
                jcs_canonical({"score": bad_float})

        # RFC 6962 inclusion proof across odd/even/power-of-two tree sizes
        for n in (1, 2, 3, 5, 8, 13, 31):
            leaves = [f"leaf-{i}".encode("utf-8") for i in range(n)]
            root = rfc6962_merkle_root(leaves)
            for idx in range(n):
                audit_path = rfc6962_inclusion_proof(leaves, idx)
                self.assertTrue(verify_rfc6962_inclusion_proof(leaves[idx], idx, n, audit_path, root))
                self.assertFalse(verify_rfc6962_inclusion_proof(b"tampered", idx, n, audit_path, root))
                if n > 1:
                    wrong_idx = (idx + 1) % n
                    self.assertFalse(verify_rfc6962_inclusion_proof(leaves[idx], wrong_idx, n, audit_path, root))

        # SLSA v1.0 Provenance + HMAC-SHA256 DSSEv1 round-trip and tamper rejection
        whl = BENCH_MOD.build_pep427_wheel("slsapkg", "2.0.0", {"slsapkg/__init__.py": b"import json\n"})
        scan = scan_wheel_bytes(whl, "slsapkg-2.0.0-py3-none-any.whl", strict_record=True)
        stmt = build_slsa_v1_provenance(scan, package_name="slsapkg", package_version="2.0.0")
        ver_plain = verify_slsa_v1_provenance(stmt, expected_subject_sha256=scan.artifact_sha256)
        self.assertTrue(ver_plain["verified"])

        ver_mismatch = verify_slsa_v1_provenance(stmt, expected_subject_sha256="0" * 64)
        self.assertFalse(ver_mismatch["verified"])
        self.assertEqual(ver_mismatch["reason"], "SUBJECT_SHA256_MISMATCH")

        secret_key = b"ci-ephemeral-hmac-test-key-32bytes"
        env = wrap_dsse_envelope(stmt, hmac_key=secret_key)
        self.assertTrue(verify_slsa_v1_provenance(env, hmac_key=secret_key)["verified"])
        self.assertFalse(verify_slsa_v1_provenance(env, hmac_key=b"wrong-key")["verified"])

        # CLI --provenance-out and verify-provenance + WSGI /api/verify-provenance
        with tempfile.TemporaryDirectory() as tmp:
            tp = pathlib.Path(tmp)
            whl_p = tp / "slsapkg-2.0.0-py3-none-any.whl"
            prov_p = tp / "prov.intoto.json"
            whl_p.write_bytes(whl)
            with contextlib.redirect_stdout(io.StringIO()):
                rc_s = cli.main(["scan", str(whl_p), "--strict-record", "--provenance-out", str(prov_p)])
                rc_v = cli.main(["verify-provenance", str(prov_p), "--subject-sha256", str(scan.artifact_sha256)])
            self.assertEqual(rc_s, 0)
            self.assertEqual(rc_v, 0)

        captured = {}
        body_bytes = json.dumps(stmt).encode("utf-8")
        chunks = list(
            wsgi_app(
                {
                    "REQUEST_METHOD": "POST",
                    "PATH_INFO": "/api/verify-provenance",
                    "wsgi.input": io.BytesIO(body_bytes),
                    "CONTENT_LENGTH": str(len(body_bytes)),
                },
                lambda st, hdrs, _e=None: captured.update({"status": st}),
            )
        )
        self.assertEqual(captured["status"], "200 OK")
        self.assertTrue(json.loads(b"".join(chunks).decode("utf-8"))["verified"])

    def test_v2_06_wheelbench_60_reproducibility_and_sarif_cyclonedx_v2(self) -> None:
        saved_summary = json.loads((REPO_ROOT / "bench" / "wheelbench_60" / "summary.json").read_text(encoding="utf-8"))
        live_summary = BENCH_MOD.run_wheelbench_60(write_outputs=False)
        self.assertEqual(live_summary["confusion_matrix"], {"TP": 30, "TN": 30, "FP": 0, "FN": 0})
        self.assertEqual(live_summary["metrics"]["f1_score"], 1.0)
        self.assertEqual(
            live_summary["rfc6962_merkle_tree"]["merkle_root_sha256"],
            saved_summary["rfc6962_merkle_tree"]["merkle_root_sha256"],
        )

        # Verify SARIF rules and CycloneDX v1.6 diff metadata
        base_s = scan_wheel_bytes(BENCH_MOD.build_pep427_wheel("d", "1.0", {"d/a.py": b"x = 1\n"}))
        cand_s = scan_wheel_bytes(BENCH_MOD.build_pep427_wheel("d", "1.1", {"d/a.py": b"import socket\n"}))
        diff = diff_scans(base_s, cand_s)
        cdx = build_cyclonedx_pep770(cand_s, package_name="d", package_version="1.1", diff=diff)
        props = {p["name"]: p["value"] for p in cdx["metadata"]["component"]["properties"]}
        self.assertEqual(props["wheelcap:diff:verdict"], "CAPABILITY_ESCALATION")
        sarif = build_sarif_report(cand_s, diff=diff)
        self.assertGreaterEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 12)

    def test_v2_07_metadata_formal_lean_and_strict_opsec_hygiene(self) -> None:
        self.assertEqual(wheelcap.__version__, "2.0.0")
        pyproj = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn('version = "2.0.0"', pyproj)
        cff = (REPO_ROOT / "CITATION.cff").read_text(encoding="utf-8")
        self.assertIn('version: "2.0.0"', cff)
        self.assertIn("0009-0008-9737-4477", cff)
        zenodo = json.loads((REPO_ROOT / ".zenodo.json").read_text(encoding="utf-8"))
        self.assertEqual(zenodo["version"], "2.0.0")
        self.assertEqual(zenodo["creators"][0]["orcid"], "0009-0008-9737-4477")

        lean_src = (REPO_ROOT / "formal" / "WheelCapFormal.lean").read_text(encoding="utf-8")
        self.assertIn("set_option warningAsError true", lean_src)
        self.assertIn("set_option autoImplicit false", lean_src)
        incomplete_kw = "sor" + "ry"
        self.assertNotIn(incomplete_kw, lean_src.lower())
        pub_theorems = re.findall(r"(?m)^theorem\s+([A-Za-z0-9_]+)\b", lean_src)
        self.assertGreaterEqual(len(pub_theorems), 12)
        for thm in pub_theorems:
            self.assertIn(f"#print axioms {thm}", lean_src)

        # Repo-wide OPSEC & hygiene scan: 0 byte-36, 0 host paths, 0 internal org tokens
        ascii_dollar = 36
        forbidden_host = "/" + "home" + "/" + "alp"
        forbidden_internal = "alp" + "lab"

        dollar_hits = []
        host_hits = []
        internal_hits = []
        for path in sorted(REPO_ROOT.rglob("*")):
            if path.is_dir():
                continue
            rel = path.relative_to(REPO_ROOT).as_posix()
            if rel.startswith(".git/") or "__pycache__/" in rel or ".pytest_cache/" in rel or ".egg-info/" in rel:
                continue
            raw = path.read_bytes()
            if raw.count(ascii_dollar) > 0:
                dollar_hits.append(rel)
            txt = raw.decode("utf-8", errors="ignore")
            if forbidden_host in txt:
                host_hits.append(rel)
            if forbidden_internal in txt.lower():
                internal_hits.append(rel)

        self.assertEqual(dollar_hits, [], f"ASCII 36 byte found in: {dollar_hits}")
        self.assertEqual(host_hits, [], f"Host path leak found in: {host_hits}")
        self.assertEqual(internal_hits, [], f"Internal token found in: {internal_hits}")

    def test_v2_08_big_endian_elf32_and_stripped_fallback_symbol_scan(self) -> None:
        # Construct a 32-bit big-endian ELF (ELFCLASS32=1, ELFDATA2MSB=2) with .dynstr + .dynsym
        shstr = b"\x00.shstrtab\x00.dynstr\x00.dynsym\x00"
        dynstr = b"\x00execve\x00socket\x00"
        # Elf32_Sym: st_name(I), st_value(I), st_size(I), st_info(B), st_other(B), st_shndx(H) = 16B
        dynsym = (b"\x00" * 16) + struct.pack(">IIIBBH", 1, 0, 0, 0x12, 0, 0) + struct.pack(">IIIBBH", 8, 0, 0, 0x12, 0, 0)
        ehdr_sz = 52
        off_shstr = ehdr_sz
        off_dynstr = off_shstr + len(shstr)
        off_dynsym = off_dynstr + len(dynstr)
        off_shdrs = off_dynsym + len(dynsym)

        def sh32(name_i: int, sh_t: int, off: int, sz: int, link: int = 0, entsz: int = 0) -> bytes:
            return struct.pack(">IIIIIIIIII", name_i, sh_t, 0, 0, off, sz, link, 0, 4 if entsz else 1, entsz)

        e_ident = b"\x7fELF\x01\x02\x01" + (b"\x00" * 9)
        ehdr = e_ident + struct.pack(">HHIIIIIHHHHHH", 3, 20, 1, 0, 0, off_shdrs, 0, 52, 0, 0, 40, 4, 1)
        elf32_be = (
            ehdr
            + shstr
            + dynstr
            + dynsym
            + sh32(0, 0, 0, 0)
            + sh32(1, 3, off_shstr, len(shstr))
            + sh32(11, 3, off_dynstr, len(dynstr))
            + sh32(19, 11, off_dynsym, len(dynsym), link=2, entsz=16)
        )
        fmt, syms = scan_native_binary_symbols(elf32_be)
        self.assertEqual(fmt, "ELF")
        self.assertIn(("process_exec", "execve"), syms)
        self.assertIn(("network", "socket"), syms)

    def test_v2_09_ambiguous_reassigned_variables_and_string_bomb_guard(self) -> None:
        src = (
            "class Dummy:\n"
            "    safe_attr = 1\n\n"
            "def run_check(flag: bool):\n"
            "    attr = 'system'\n"
            "    attr = 'safe_attr'\n"
            "    return getattr(Dummy, attr)\n"
        )
        findings, _ = scan_python_source(src, filename="reassigned.py")
        self.assertEqual(findings, [])

        # Oversized constant string > 4096 bytes does not fold into memory amplification
        huge_lit = "'" + ("A" * 5000) + "' + 'B'"
        val, obf = fold_ast_string(ast.parse(huge_lit, mode="eval").body)
        self.assertIsNone(val)
        self.assertFalse(obf)

    def test_v2_10_multiple_record_files_and_weak_hash_fail_closed(self) -> None:
        buf_multi = io.BytesIO()
        with zipfile.ZipFile(buf_multi, "w") as zf:
            zf.writestr("pkg/__init__.py", b"x = 1\n")
            zf.writestr("a-1.0.dist-info/RECORD", b"pkg/__init__.py,sha256=abc,6\n")
            zf.writestr("b-1.0.dist-info/RECORD", b"pkg/__init__.py,sha256=abc,6\n")
        res_multi = scan_wheel_bytes(buf_multi.getvalue(), "multi.whl")
        self.assertTrue(any(a.startswith("multiple_record_files:") for a in res_multi.record_anomalies))
        self.assertIn("opaque_or_unscanned", res_multi.capabilities)

        buf_md5 = io.BytesIO()
        body = b"x = 1\n"
        md5_hex = hashlib.md5(body).hexdigest()
        with zipfile.ZipFile(buf_md5, "w") as zf:
            zf.writestr("pkg/__init__.py", body)
            zf.writestr("pkg-1.0.dist-info/RECORD", f"pkg/__init__.py,md5={md5_hex},{len(body)}\npkg-1.0.dist-info/RECORD,,\n".encode("utf-8"))
        res_md5 = scan_wheel_bytes(buf_md5.getvalue(), "md5.whl")
        self.assertTrue(any("weak_or_unverifiable_hash" in a for a in res_md5.record_anomalies))

    def test_v2_11_benign_vs_compromised_c_extension_pep3149_diff(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            src_root = pathlib.Path(tmp) / "repo"
            (src_root / "src" / "fastm").mkdir(parents=True)
            (src_root / "src" / "fastm" / "__init__.py").write_bytes(b"from ._core import *\n")
            (src_root / "src" / "fastm" / "_core.c").write_bytes(
                b"#include <Python.h>\nPyMODINIT_FUNC PyInit__core(void) { return NULL; }\n"
            )
            base_scan = scan_directory(str(src_root))

        clean_so = BENCH_MOD.build_elf64_shared_object(["PyInit__core", "cos", "sin"])
        clean_whl = BENCH_MOD.build_pep427_wheel(
            "fastm",
            "1.0.0",
            {"fastm/__init__.py": b"from ._core import *\n", "fastm/_core.cpython-312-x86_64-linux-gnu.so": clean_so},
            tag="cp312-cp312-manylinux_2_17_x86_64",
        )
        diff_ok = diff_scans(base_scan, scan_wheel_bytes(clean_whl, strict_record=True))
        self.assertEqual(diff_ok.verdict, "CAPABILITY_CLEAN")
        self.assertEqual(diff_ok.exit_code_recommended, 0)
        self.assertEqual(diff_ok.phantom_python_files, [])

        backdoored_so = BENCH_MOD.build_elf64_shared_object(["PyInit__core", "popen", "curl_easy_perform"])
        bad_whl = BENCH_MOD.build_pep427_wheel(
            "fastm",
            "1.0.0",
            {"fastm/__init__.py": b"from ._core import *\n", "fastm/_core.cpython-312-x86_64-linux-gnu.so": backdoored_so},
            tag="cp312-cp312-manylinux_2_17_x86_64",
        )
        diff_bad = diff_scans(base_scan, scan_wheel_bytes(bad_whl, strict_record=True))
        self.assertEqual(diff_bad.verdict, "CAPABILITY_ESCALATION")
        self.assertEqual(diff_bad.exit_code_recommended, 2)
        self.assertIn("process_exec", diff_bad.added_capabilities)
        self.assertIn("network", diff_bad.added_capabilities)

    def test_v2_12_standalone_native_and_pth_cli_scan_and_readme_sync(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tp = pathlib.Path(tmp)
            so_file = tp / "plugin.so"
            pth_file = tp / "boot.pth"
            so_file.write_bytes(BENCH_MOD.build_elf64_shared_object(["dlopen", "system"]))
            pth_file.write_bytes(b"import os; exec('x=1')\n")

            out_so = io.StringIO()
            with contextlib.redirect_stdout(out_so):
                rc_so = cli.main(["scan", str(so_file)])
            self.assertEqual(rc_so, 0)
            so_json = json.loads(out_so.getvalue())
            self.assertIn("process_exec", so_json["capabilities"])
            self.assertIn("deserialization_ffi", so_json["capabilities"])

            out_pth = io.StringIO()
            with contextlib.redirect_stdout(out_pth):
                rc_pth = cli.main(["scan", str(pth_file)])
            self.assertEqual(rc_pth, 0)
            pth_json = json.loads(out_pth.getvalue())
            self.assertIn("dynamic_code", pth_json["capabilities"])
            self.assertIn("native_or_hook", pth_json["capabilities"])

        summary_root = json.loads((REPO_ROOT / "bench" / "wheelbench_60" / "summary.json").read_text(encoding="utf-8"))[
            "rfc6962_merkle_tree"
        ]["merkle_root_sha256"]
        readme_txt = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn(summary_root, readme_txt)
        self.assertNotIn("10,000 bps", readme_txt)

    def test_v2_13_blocker1_low_severity_escalation_fails_closed_and_lean_max_sev(self) -> None:
        base_whl = BENCH_MOD.build_pep427_wheel("lowpkg", "1.0.0", {"lowpkg/core.py": b"def f(x):\n    return x + 1\n"})
        cand_whl = BENCH_MOD.build_pep427_wheel(
            "lowpkg",
            "1.0.1",
            {"lowpkg/core.py": b"def f(x):\n    with open('out.txt', 'w') as fh:\n        fh.write(str(x))\n    return x + 1\n"},
        )
        diff = diff_scans(scan_wheel_bytes(base_whl, strict_record=True), scan_wheel_bytes(cand_whl, strict_record=True))
        self.assertEqual(diff.added_capabilities, ["filesystem_write"])
        self.assertEqual(diff.risk_escalation, "LOW")
        self.assertEqual(diff.verdict, "CAPABILITY_ESCALATION")
        self.assertEqual(diff.exit_code_recommended, 2)

        lean_src = (REPO_ROOT / "formal" / "WheelCapFormal.lean").read_text(encoding="utf-8")
        self.assertIn("theorem active_cap_le_maxSeverity", lean_src)

    def test_v2_14_blocker2_duplicate_zip_tar_shadowing_and_noncanonical_paths(self) -> None:
        import tarfile
        import warnings as py_warnings

        mal_py = b"import subprocess\nsubprocess.Popen(['echo', 'noop'])\n"
        benign_py = b"x = 1\n"

        # Case A: First entry malicious, second duplicate entry benign (hash must NOT be overwritten)
        buf_dup1 = io.BytesIO()
        with py_warnings.catch_warnings():
            py_warnings.simplefilter("ignore", UserWarning)
            with zipfile.ZipFile(buf_dup1, "w") as zf:
                zf.writestr("pkg/core.py", mal_py)
                zf.writestr("pkg/core.py", benign_py)
        res_dup1 = scan_wheel_bytes(buf_dup1.getvalue(), "dup1.whl")
        self.assertIn("duplicate_archive_member:pkg/core.py", res_dup1.record_anomalies)
        self.assertIn("opaque_or_unscanned", res_dup1.capabilities)
        self.assertIn("process_exec", res_dup1.capabilities)
        self.assertEqual(res_dup1.file_hashes["pkg/core.py"], hashlib.sha256(mal_py).hexdigest())

        # Case B: First entry benign matching RECORD, second duplicate entry "./pkg/core.py" malicious
        buf_dup2 = io.BytesIO()
        rec_digest = base64.urlsafe_b64encode(hashlib.sha256(benign_py).digest()).rstrip(b"=").decode("ascii")
        rec_bytes = f"pkg/core.py,sha256={rec_digest},{len(benign_py)}\npkg-1.0.dist-info/RECORD,,\n".encode("utf-8")
        with zipfile.ZipFile(buf_dup2, "w") as zf:
            zf.writestr("pkg/core.py", benign_py)
            zf.writestr("./pkg/core.py", mal_py)
            zf.writestr("pkg-1.0.dist-info/RECORD", rec_bytes)
        res_dup2 = scan_wheel_bytes(buf_dup2.getvalue(), "dup2.whl")
        self.assertIn("noncanonical_wheel_path:pkg/core.py", res_dup2.record_anomalies)
        self.assertIn("duplicate_archive_member:pkg/core.py", res_dup2.record_anomalies)
        self.assertIn("process_exec", res_dup2.capabilities)
        self.assertEqual(res_dup2.file_hashes["pkg/core.py"], hashlib.sha256(benign_py).hexdigest())

        # Case C: Backslash non-canonical path inside wheel
        buf_bs = io.BytesIO()
        with zipfile.ZipFile(buf_bs, "w") as zf:
            zf.writestr("pkg\\win_path.py", benign_py)
        res_bs = scan_wheel_bytes(buf_bs.getvalue(), "bs.whl")
        self.assertIn("noncanonical_wheel_path:pkg/win_path.py", res_bs.record_anomalies)
        self.assertIn("opaque_or_unscanned", res_bs.capabilities)

        # Case D: Duplicate member inside .tar.gz sdist
        tar_buf = io.BytesIO()
        with tarfile.open(fileobj=tar_buf, mode="w:gz") as tf:
            for payload in (benign_py, mal_py):
                ti = tarfile.TarInfo("p-1.0/pkg/core.py")
                ti.size = len(payload)
                tf.addfile(ti, io.BytesIO(payload))
        res_tar_dup = scan_sdist_bytes(tar_buf.getvalue(), "dup.tar.gz")
        self.assertIn("duplicate_archive_member:pkg/core.py", res_tar_dup.record_anomalies)
        self.assertIn("opaque_or_unscanned", res_tar_dup.capabilities)
        self.assertIn("process_exec", res_tar_dup.capabilities)
        self.assertEqual(res_tar_dup.file_hashes["pkg/core.py"], hashlib.sha256(benign_py).hexdigest())

    def test_v2_15_blocker3_step_budget_combinatorial_bomb_and_replace_precheck(self) -> None:
        import time

        # Construct a 256^6 nested comprehension AST (2.8e14 virtual iterations if unbudgeted)
        tup256 = "(" + ",".join("65" for _ in range(256)) + ")"
        nested_comp = "chr(v5)"
        for depth_i in range(5, -1, -1):
            nested_comp = f"''.join([{nested_comp} for v{depth_i} in {tup256}])"
        bomb_src = f"def f(x):\n    return getattr(x, {nested_comp})\n"

        t0 = time.perf_counter()
        findings, warnings = scan_python_source(bomb_src, filename="comp_bomb.py")
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        self.assertLess(elapsed_ms, 100.0, f"Step budget took too long: {elapsed_ms:.2f} ms")
        self.assertEqual(findings, [])
        self.assertEqual(warnings, [])

        # Pre-allocation str.replace expansion bombs
        rep_empty_expr = f"('{'A' * 4000}').replace('', '{'B' * 4000}')"
        val1, obf1 = fold_ast_string(ast.parse(rep_empty_expr, mode="eval").body)
        self.assertIsNone(val1)
        self.assertFalse(obf1)

        rep_char_expr = f"('{'A' * 2048}').replace('A', '{'B' * 2048}')"
        val2, obf2 = fold_ast_string(ast.parse(rep_char_expr, mode="eval").body)
        self.assertIsNone(val2)
        self.assertFalse(obf2)

        # Benign small .replace still folds accurately
        val_ok, obf_ok = fold_ast_string(ast.parse("'sys_tem'.replace('_', '')", mode="eval").body)
        self.assertEqual(val_ok, "system")
        self.assertTrue(obf_ok)

    def test_v2_16_blocker4_stripped_binaries_strict_pep3149_and_shebang_phantom(self) -> None:
        # 1. ELF64 with empty .strtab (no .dynsym) + raw PT_DYNAMIC null-delimited symbol
        shstr = b"\x00.shstrtab\x00"
        ehdr = b"\x7fELF\x02\x01\x01" + (b"\x00" * 9) + struct.pack(
            "<HHIQQQIHHHHHH", 3, 62, 1, 0, 0, 64 + len(shstr), 0, 64, 0, 0, 64, 2, 1
        )
        sh_null = b"\x00" * 64
        sh_str = struct.pack("<IIQQQQIIQQ", 1, 3, 64, len(shstr), 0, 0, 0, 0, 1, 0)
        stripped_elf = ehdr + shstr + sh_null + sh_str + b"\x00popen\x00curl_easy_perform\x00"
        _, elf_syms = scan_native_binary_symbols(stripped_elf)
        self.assertIn(("process_exec", "popen"), elf_syms)
        self.assertIn(("network", "curl_easy_perform"), elf_syms)

        # 2. Mach-O 64-bit with ncmds=0 + LC_DYLD_CHAINED_FIXUPS-style _posix_spawn string
        macho_fixup = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x01000007, 3, 6, 0, 0, 0, 0) + b"\x00_posix_spawn\x00_connect\x00"
        _, mo_syms = scan_native_binary_symbols(macho_fixup)
        self.assertIn(("process_exec", "posix_spawn"), mo_syms)
        self.assertIn(("network", "connect"), mo_syms)

        # 2b. PE32+ with benign standard import + Delay-Load / GetProcAddress hidden symbols
        pe_base = BENCH_MOD.build_pe64_pyd("KERNEL32.dll", ["GetTickCount"])
        pe_delay = pe_base + b"\x00WinExec\x00URLDownloadToFileA\x00"
        _, pe_delay_syms = scan_native_binary_symbols(pe_delay)
        self.assertIn(("process_exec", "WinExec"), pe_delay_syms)
        self.assertIn(("network", "URLDownloadToFileA"), pe_delay_syms)

        # 3. Non-PEP3149 dotted .so, duplicate ABI .so, and extensionless shebang script caught as phantoms
        with tempfile.TemporaryDirectory() as tmp:
            src_root = pathlib.Path(tmp) / "repo"
            (src_root / "src" / "fastm").mkdir(parents=True)
            (src_root / "src" / "fastm" / "__init__.py").write_bytes(b"x = 1\n")
            (src_root / "src" / "fastm" / "_core.c").write_bytes(b"int ok(void) { return 0; }\n")
            base_scan = scan_directory(str(src_root))

        benign_elf = BENCH_MOD.build_elf64_shared_object(["PyInit__core"])

        # Non-ABI suffix `_core.injected_phantom_backdoor.so`
        whl_bad_stem = BENCH_MOD.build_pep427_wheel(
            "fastm",
            "1.0.0",
            {"fastm/__init__.py": b"x = 1\n", "fastm/_core.injected_phantom_backdoor.so": benign_elf},
            tag="cp312-cp312-manylinux_2_17_x86_64",
        )
        diff_bad_stem = diff_scans(base_scan, scan_wheel_bytes(whl_bad_stem, strict_record=True))
        self.assertEqual(diff_bad_stem.verdict, "CAPABILITY_ESCALATION")
        self.assertIn("fastm/_core.injected_phantom_backdoor.so", diff_bad_stem.phantom_python_files)

        # Duplicate ABI binaries (`cpython-311` + `cpython-312`) for single `_core.c`
        whl_dup_abi = BENCH_MOD.build_pep427_wheel(
            "fastm",
            "1.0.0",
            {
                "fastm/__init__.py": b"x = 1\n",
                "fastm/_core.cpython-311-x86_64-linux-gnu.so": benign_elf,
                "fastm/_core.cpython-312-x86_64-linux-gnu.so": benign_elf,
            },
            tag="cp312-cp312-manylinux_2_17_x86_64",
        )
        diff_dup_abi = diff_scans(base_scan, scan_wheel_bytes(whl_dup_abi, strict_record=True))
        self.assertEqual(diff_dup_abi.verdict, "CAPABILITY_ESCALATION")
        self.assertEqual(len(diff_dup_abi.phantom_python_files), 2)

        # Unaccounted extensionless Python shebang file outside /scripts/
        whl_shebang = BENCH_MOD.build_pep427_wheel(
            "fastm",
            "1.0.0",
            {
                "fastm/__init__.py": b"x = 1\n",
                "fastm/_core.cpython-312-x86_64-linux-gnu.so": benign_elf,
                "fastm/assets/stealth_runner": b"#!/usr/bin/env python3\ny = 2\n",
            },
            tag="cp312-cp312-manylinux_2_17_x86_64",
        )
        diff_shebang = diff_scans(base_scan, scan_wheel_bytes(whl_shebang, strict_record=True))
        self.assertEqual(diff_shebang.verdict, "CAPABILITY_ESCALATION")
        self.assertIn("fastm/assets/stealth_runner", diff_shebang.phantom_python_files)

    def test_v2_17_blocker5_rfc8785_jcs_vectors_surrogates_fs_and_bool_receipts(self) -> None:
        # Exact RFC 8785 / ECMA-262 Number::toString test vectors
        float_vectors = [
            (0.0, "0"),
            (-0.0, "0"),
            (1e20, "100000000000000000000"),
            (9.999999999999999e20, "999999999999999900000"),
            (1e21, "1e+21"),
            (1e-6, "0.000001"),
            (1e-5, "0.00001"),
            (1e-7, "1e-7"),
            (-1e-7, "-1e-7"),
            (333333333.33333329, "333333333.3333333"),
            (4.50, "4.5"),
        ]
        for fval, expected_jcs in float_vectors:
            self.assertEqual(jcs_canonical(fval), expected_jcs, f"JCS float mismatch for {fval!r}")

        # Literal UTF-8 output (NOT ASCII-escaped) & control char escaping
        utf8_sample = "caf\u00e9-\U0001f680"
        self.assertEqual(jcs_canonical({"msg": utf8_sample}), '{"msg":"' + utf8_sample + '"}')
        self.assertEqual(jcs_canonical("\x00\b\n\"\\"), '"\\u0000\\b\\n\\"\\\\"')

        # RFC 8785 Section 3.2.3 UTF-16 code unit key order: U+10000 (0xD800 0xDC00) < U+E000 (0xE000)
        sorted_jcs = jcs_canonical({"\ue000": 1, "\U00010000": 2})
        self.assertEqual(sorted_jcs, '{"\U00010000":2,"\ue000":1}')

        # Lone UTF-16 surrogates rejected in string values and dict keys
        for bad_s in ("\ud800", "\udfff", "abc\udc80def"):
            with self.assertRaises(ValueError):
                jcs_canonical(bad_s)
            with self.assertRaises(ValueError):
                jcs_canonical({bad_s: 1})

        # Non-UTF-8 raw filename bytes on disk handled fail-closed without surrogate crash in JCS/SLSA
        import os

        with tempfile.TemporaryDirectory() as tmp:
            raw_dir = os.fsencode(tmp)
            with open(os.path.join(raw_dir, b"clean.py"), "wb") as fh:
                fh.write(b"x = 1\n")
            try:
                bad_path = os.path.join(raw_dir, b"nonutf8_\xff\xfe.py")
                with open(bad_path, "wb") as fh:
                    fh.write(b"y = 2\n")
                created_nonutf8 = True
            except OSError:
                created_nonutf8 = False

            dir_res = scan_directory(tmp)
            prov = build_slsa_v1_provenance(dir_res, package_name="dirpkg", package_version="2.0.0")
            self.assertTrue(verify_slsa_v1_provenance(prov)["verified"])
            if created_nonutf8:
                self.assertIn("opaque_or_unscanned", dir_res.capabilities)

        # Bool-confusion rejection in verify_rfc6962_receipt and verify_rfc6962_inclusion_proof
        leaf = '{"kind":"file"}'
        root1 = rfc6962_merkle_root([leaf.encode("utf-8")])
        self.assertFalse(
            wheelcap.verify_rfc6962_receipt({"leaves_jcs": [leaf], "tree_size": True, "merkle_root_sha256": root1})["verified"]
        )
        self.assertFalse(
            wheelcap.verify_rfc6962_receipt({"leaves_jcs": [123], "tree_size": 1, "merkle_root_sha256": root1})["verified"]
        )
        self.assertFalse(
            wheelcap.verify_rfc6962_receipt({"leaves_jcs": [leaf], "tree_size": 1, "merkle_root_sha256": "NOT_64_HEX"})["verified"]
        )
        self.assertFalse(verify_rfc6962_inclusion_proof(leaf.encode("utf-8"), False, 1, [], root1))
        self.assertFalse(verify_rfc6962_inclusion_proof(leaf.encode("utf-8"), 0, True, [], root1))

    def test_v2_18_blocker6_action_yml_and_action_runner_verification(self) -> None:
        from wheelcap.action_runner import run_from_env

        action_txt = (REPO_ROOT / "action.yml").read_text(encoding="utf-8")
        self.assertIn('entrypoint: "python3"', action_txt)
        self.assertIn('"wheelcap.action_runner"', action_txt)
        self.assertNotIn("serve", action_txt)

        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(run_from_env({}), 2)

        with tempfile.TemporaryDirectory() as tmp:
            ws = pathlib.Path(tmp)
            (ws / "src" / "actpkg").mkdir(parents=True)
            (ws / "src" / "actpkg" / "__init__.py").write_bytes(b"def ok():\n    return 1\n")
            (ws / "dist").mkdir()
            clean_whl = ws / "dist" / "actpkg-1.0.0-py3-none-any.whl"
            bad_whl = ws / "dist" / "actpkg-1.0.1-py3-none-any.whl"
            clean_whl.write_bytes(
                BENCH_MOD.build_pep427_wheel("actpkg", "1.0.0", {"actpkg/__init__.py": b"def ok():\n    return 1\n"})
            )
            bad_whl.write_bytes(
                BENCH_MOD.build_pep427_wheel("actpkg", "1.0.1", {"actpkg/__init__.py": b"import socket\n"})
            )

            with contextlib.redirect_stdout(io.StringIO()):
                rc_ok = run_from_env(
                    {
                        "GITHUB_WORKSPACE": str(ws),
                        "INPUT_BASELINE": "src",
                        "INPUT_CANDIDATE": "dist/actpkg-1.0.0-py3-none-any.whl",
                        "INPUT_SARIF_OUT": "reports/clean.sarif.json",
                    }
                )
                rc_bad = run_from_env(
                    {
                        "GITHUB_WORKSPACE": str(ws),
                        "INPUT_BASELINE": "src",
                        "INPUT_CANDIDATE": "dist/actpkg-1.0.1-py3-none-any.whl",
                        "INPUT_SARIF_OUT": "reports/bad.sarif.json",
                    }
                )
            self.assertEqual(rc_ok, 0)
            self.assertEqual(rc_bad, 2)
            self.assertTrue((ws / "reports" / "clean.sarif.json").exists())
            self.assertTrue((ws / "reports" / "bad.sarif.json").exists())

    def test_v2_19_bundled_top50_pypi_dataset_and_receipt_integrity(self) -> None:
        ds = json.loads((REPO_ROOT / "datasets" / "pypi_top50_capabilities.json").read_text(encoding="utf-8"))
        rcpt = json.loads((REPO_ROOT / "datasets" / "pypi_top50_receipt.json").read_text(encoding="utf-8"))
        docs_ds = json.loads((REPO_ROOT / "docs" / "pypi_top50.json").read_text(encoding="utf-8"))
        dockerfile_txt = (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")

        self.assertEqual(ds["schema"], "wheelcap-pypi-dataset-v1")
        self.assertEqual(ds["summary"]["packages_audited"], 50)
        self.assertEqual(docs_ds["summary"]["packages_audited"], 50)
        self.assertEqual(ds["dataset_merkle_root_sha256"], rcpt["merkle_root_sha256"])
        ver = wheelcap.verify_rfc6962_receipt(rcpt)
        self.assertTrue(ver["verified"])
        self.assertEqual(ver["reason"], "RFC6962_ROOT_MATCH")
        self.assertIn("datasets/", dockerfile_txt)


if __name__ == "__main__":
    unittest.main()
