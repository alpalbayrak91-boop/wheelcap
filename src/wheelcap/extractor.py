# SPDX-License-Identifier: MIT
"""Safe static AST and archive capability extractor for Python wheels, sdists, and source trees."""

from __future__ import annotations

import ast
import hashlib
import io
import os
import pathlib
import stat
import tarfile
import zipfile
import zlib
from dataclasses import asdict, dataclass, field
from typing import Dict, List, Optional, Set, Tuple, Union

MAX_ARCHIVE_FILES = 4000
MAX_UNCOMPRESSED_BYTES = 32 * 1024 * 1024
MAX_SINGLE_FILE_BYTES = 2 * 1024 * 1024
MAX_MEMBER_NAME_BYTES = 4096
STREAM_CHUNK_BYTES = 64 * 1024

CAPABILITY_SEVERITY: Dict[str, int] = {
    "filesystem_write": 1,
    "env_secrets": 2,
    "network": 2,
    "deserialization_ffi": 3,
    "native_or_hook": 3,
    "opaque_or_unscanned": 4,
    "process_exec": 4,
    "dynamic_code": 4,
    "dunder_escape": 5,
}

MODULE_CAPABILITIES: Dict[str, str] = {
    # Network
    "socket": "network",
    "urllib": "network",
    "http": "network",
    "requests": "network",
    "httpx": "network",
    "aiohttp": "network",
    "ftplib": "network",
    "smtplib": "network",
    "imaplib": "network",
    "poplib": "network",
    "telnetlib": "network",
    "ssl": "network",
    "xmlrpc": "network",
    "websockets": "network",
    "paramiko": "network",
    "asyncio": "network",
    # Process execution
    "subprocess": "process_exec",
    "pty": "process_exec",
    "multiprocessing": "process_exec",
    # Deserialization / FFI
    "pickle": "deserialization_ffi",
    "marshal": "deserialization_ffi",
    "shelve": "deserialization_ffi",
    "ctypes": "deserialization_ffi",
    "cffi": "deserialization_ffi",
    # Dynamic code
    "runpy": "dynamic_code",
    "importlib": "dynamic_code",
    # Secrets / env
    "keyring": "env_secrets",
    "getpass": "env_secrets",
    "netrc": "env_secrets",
    # Filesystem write
    "shutil": "filesystem_write",
}

OS_EXEC_FUNCS: Set[str] = {
    "system",
    "popen",
    "execl",
    "execle",
    "execlp",
    "execlpe",
    "execv",
    "execve",
    "execvp",
    "execvpe",
    "spawnl",
    "spawnle",
    "spawnlp",
    "spawnlpe",
    "spawnv",
    "spawnve",
    "spawnvp",
    "spawnvpe",
    "fork",
    "forkpty",
}

OS_FS_WRITE_FUNCS: Set[str] = {
    "remove",
    "unlink",
    "rmdir",
    "removedirs",
    "rename",
    "replace",
    "chmod",
    "chown",
    "mkdir",
    "makedirs",
    "symlink",
    "link",
}

OS_ENV_ATTRS: Set[str] = {"environ", "getenv", "environb", "getenvb"}
DYNAMIC_BUILTINS: Set[str] = {"eval", "exec", "compile", "__import__"}

DUNDER_ESCAPES: Set[str] = {
    "__subclasses__",
    "__globals__",
    "__builtins__",
    "__mro__",
    "__bases__",
    "__code__",
    "__loader__",
    "__closure__",
    "__dict__",
}

PATH_WRITE_METHODS: Set[str] = {"write_text", "write_bytes", "unlink", "rmdir", "rename", "replace", "chmod", "mkdir"}

SENSITIVE_PATH_FRAGMENTS: Tuple[str, ...] = (
    ".ssh/",
    ".aws/",
    ".kube/",
    ".pypirc",
    ".netrc",
    ".npmrc",
    "/etc/passwd",
    "/etc/shadow",
    "id_rsa",
    "id_ed25519",
)

NATIVE_SUFFIXES: Tuple[str, ...] = (".so", ".pyd", ".dll", ".dylib")
BYTECODE_SUFFIXES: Tuple[str, ...] = (".pyc", ".pyo")
NESTED_ARCHIVE_SUFFIXES: Tuple[str, ...] = (".whl", ".zip", ".egg", ".tar", ".tar.gz", ".tgz")


@dataclass(frozen=True)
class Finding:
    capability: str
    severity: int
    file: str
    line: int
    symbol: str
    detail: str

    def to_dict(self) -> Dict[str, object]:
        return asdict(self)


@dataclass
class ScanResult:
    target: str
    target_kind: str
    files_scanned: int
    python_files: int
    file_hashes: Dict[str, str]
    capabilities: List[str]
    capability_counts: Dict[str, int]
    max_severity: int
    findings: List[Finding] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    artifact_sha256: Optional[str] = None

    def to_dict(self) -> Dict[str, object]:
        return {
            "target": self.target,
            "target_kind": self.target_kind,
            "artifact_sha256": self.artifact_sha256,
            "files_scanned": self.files_scanned,
            "python_files": self.python_files,
            "file_hashes": dict(sorted(self.file_hashes.items())),
            "capabilities": list(self.capabilities),
            "capability_counts": dict(sorted(self.capability_counts.items())),
            "max_severity": self.max_severity,
            "findings": [f.to_dict() for f in self.findings],
            "warnings": list(self.warnings),
        }


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _normalize_relpath(raw: str) -> str:
    if len(raw.encode("utf-8", errors="replace")) > MAX_MEMBER_NAME_BYTES:
        raise ValueError("ARCHIVE_PATH_TOO_LONG")
    cleaned = raw.replace("\\", "/").lstrip("/")
    parts = [p for p in cleaned.split("/") if p not in ("", ".")]
    if any(p == ".." for p in parts):
        raise ValueError(f"UNSAFE_ARCHIVE_PATH:{raw[:120]}")
    return "/".join(parts)


def _const_str(node: Optional[ast.AST]) -> Optional[str]:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _resolve_dotted_name(node: ast.AST, max_depth: int = 128) -> Optional[str]:
    """Iteratively resolve dotted attribute chains without recursion."""
    parts: List[str] = []
    cur: ast.AST = node
    steps = 0
    while isinstance(cur, ast.Attribute):
        steps += 1
        if steps > max_depth:
            return None
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
        parts.reverse()
        return ".".join(parts)
    return None


def _is_data_script(relpath: str) -> bool:
    parts = relpath.split("/")
    for idx in range(len(parts) - 2):
        if parts[idx].endswith(".data") and parts[idx + 1] == "scripts":
            return True
    return False


def _has_python_shebang(data: bytes) -> bool:
    if not data.startswith(b"#!"):
        return False
    first_line = data.split(b"\n", 1)[0][:256].lower()
    return b"python" in first_line


def _is_code_bearing_path(relpath: str) -> bool:
    low = relpath.lower()
    return (
        low.endswith(".py")
        or low.endswith(".pth")
        or low.endswith(BYTECODE_SUFFIXES)
        or low.endswith(NATIVE_SUFFIXES)
        or low.endswith(NESTED_ARCHIVE_SUFFIXES)
        or _is_data_script(relpath)
    )


def scan_python_source(source: Union[str, bytes], filename: str = "<memory>") -> Tuple[List[Finding], List[str]]:
    """Statically parse Python source (str or raw PEP 263 bytes) via AST without executing it."""
    findings: List[Finding] = []
    warnings: List[str] = []

    raw_bytes = source if isinstance(source, bytes) else source.encode("utf-8", errors="replace")
    if len(raw_bytes) > MAX_SINGLE_FILE_BYTES:
        warnings.append(f"SKIP_LARGE_FILE:{filename}")
        findings.append(
            Finding(
                capability="opaque_or_unscanned",
                severity=CAPABILITY_SEVERITY["opaque_or_unscanned"],
                file=filename,
                line=1,
                symbol="oversized_python_source",
                detail="Python source exceeds 2 MiB single-file static inspection limit (fail-closed)",
            )
        )
        return findings, warnings

    try:
        tree = ast.parse(source, filename=filename)
    except (SyntaxError, ValueError) as exc:
        lineno = getattr(exc, "lineno", 1) or 1
        warnings.append(f"SYNTAX_ERROR:{filename}:{lineno}")
        findings.append(
            Finding(
                capability="opaque_or_unscanned",
                severity=CAPABILITY_SEVERITY["opaque_or_unscanned"],
                file=filename,
                line=int(lineno),
                symbol="unparseable_python",
                detail=f"Python source could not be statically parsed ({type(exc).__name__}; fail-closed)",
            )
        )
        return findings, warnings
    except RecursionError:
        warnings.append(f"AST_RECURSION_LIMIT:{filename}")
        findings.append(
            Finding(
                capability="opaque_or_unscanned",
                severity=CAPABILITY_SEVERITY["opaque_or_unscanned"],
                file=filename,
                line=1,
                symbol="ast_depth",
                detail="Deeply nested Python AST exceeded parser recursion guard (fail-closed)",
            )
        )
        return findings, warnings

    aliases: Dict[str, str] = {}
    has_base64_decode = False
    has_dynamic_exec = False

    def add(cap: str, lineno: int, symbol: str, detail: str) -> None:
        findings.append(
            Finding(
                capability=cap,
                severity=CAPABILITY_SEVERITY[cap],
                file=filename,
                line=int(lineno or 1),
                symbol=symbol,
                detail=detail,
            )
        )

    try:
        nodes = list(ast.walk(tree))
    except RecursionError:
        warnings.append(f"AST_RECURSION_LIMIT:{filename}")
        add("opaque_or_unscanned", 1, "ast_depth", "Deeply nested Python AST exceeded walker recursion guard (fail-closed)")
        return findings, warnings

    for node in nodes:
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                local = alias.asname or root
                aliases[local] = alias.name
                if root in MODULE_CAPABILITIES:
                    add(MODULE_CAPABILITIES[root], node.lineno, alias.name, f"import {alias.name}")
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            root = mod.split(".")[0] if mod else ""
            if root in MODULE_CAPABILITIES:
                add(MODULE_CAPABILITIES[root], node.lineno, mod, f"from {mod} import ...")
            for alias in node.names:
                local = alias.asname or alias.name
                full = f"{mod}.{alias.name}" if mod else alias.name
                aliases[local] = full
                if root == "os":
                    if alias.name in OS_EXEC_FUNCS:
                        add("process_exec", node.lineno, full, f"imported os process execution helper {alias.name}")
                    elif alias.name in OS_FS_WRITE_FUNCS:
                        add("filesystem_write", node.lineno, full, f"imported os filesystem mutator {alias.name}")
                    elif alias.name in OS_ENV_ATTRS:
                        add("env_secrets", node.lineno, full, f"imported os environment reader {alias.name}")

    for node in nodes:
        if isinstance(node, ast.Attribute):
            if node.attr in DUNDER_ESCAPES:
                add("dunder_escape", node.lineno, node.attr, f"attribute access to {node.attr}")
            dotted = _resolve_dotted_name(node)
            if dotted:
                parts = dotted.split(".")
                resolved_head = aliases.get(parts[0], parts[0])
                full_resolved = ".".join([resolved_head] + parts[1:])
                if full_resolved in ("os.environ", "os.environb"):
                    add("env_secrets", node.lineno, full_resolved, "reads process environment variables")

        elif isinstance(node, ast.Call):
            dotted = _resolve_dotted_name(node.func)
            resolved = ""
            if dotted:
                parts = dotted.split(".")
                head = aliases.get(parts[0], parts[0])
                resolved = ".".join([head] + parts[1:])

            if resolved in DYNAMIC_BUILTINS or dotted in DYNAMIC_BUILTINS:
                has_dynamic_exec = True
                add("dynamic_code", node.lineno, resolved or str(dotted), f"dynamic code execution call {resolved or dotted}")

            if resolved.startswith("importlib.") and resolved.endswith("import_module"):
                add("dynamic_code", node.lineno, resolved, "dynamic module loading via importlib")

            if resolved.startswith("base64.") and "decode" in resolved:
                has_base64_decode = True

            if resolved.startswith("os."):
                fn = resolved.split(".")[-1]
                if fn in OS_EXEC_FUNCS:
                    add("process_exec", node.lineno, resolved, f"os process execution via {resolved}")
                elif fn in OS_FS_WRITE_FUNCS:
                    add("filesystem_write", node.lineno, resolved, f"os filesystem write via {resolved}")
                elif fn in OS_ENV_ATTRS:
                    add("env_secrets", node.lineno, resolved, f"environment access via {resolved}")

            if resolved in ("subprocess.Popen", "subprocess.run", "subprocess.call", "subprocess.check_output", "subprocess.check_call"):
                add("process_exec", node.lineno, resolved, f"subprocess invocation {resolved}")

            if resolved in ("getattr", "setattr", "delattr"):
                if len(node.args) >= 2:
                    attr_name = _const_str(node.args[1])
                    if attr_name and attr_name.startswith("__") and attr_name.endswith("__"):
                        add("dunder_escape", node.lineno, f"{resolved}({attr_name})", "dynamic dunder attribute reflection")

            if resolved == "open" or dotted == "open":
                mode_val: Optional[str] = None
                if len(node.args) >= 2:
                    mode_val = _const_str(node.args[1])
                for kw in node.keywords:
                    if kw.arg == "mode":
                        mode_val = _const_str(kw.value)
                if mode_val and any(ch in mode_val for ch in ("w", "a", "x", "+")):
                    add("filesystem_write", node.lineno, f"open(mode={mode_val})", "opens file for writing")

            if isinstance(node.func, ast.Attribute) and node.func.attr in PATH_WRITE_METHODS:
                add("filesystem_write", node.lineno, f".{node.func.attr}()", "path/file mutation call")

            if resolved == "yaml.load":
                positional_safe = len(node.args) >= 2 and (_resolve_dotted_name(node.args[1]) or "").endswith("SafeLoader")
                kw_safe = any(
                    kw.arg == "Loader" and (_resolve_dotted_name(kw.value) or "").endswith("SafeLoader")
                    for kw in node.keywords
                )
                if not (positional_safe or kw_safe):
                    add("deserialization_ffi", node.lineno, "yaml.load", "unsafe yaml.load without SafeLoader")

        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            low = node.value.lower()
            for frag in SENSITIVE_PATH_FRAGMENTS:
                if frag in low:
                    add("env_secrets", getattr(node, "lineno", 1), frag, f"references sensitive credential path fragment {frag}")
                    break

    if has_base64_decode and has_dynamic_exec:
        add("dynamic_code", 1, "base64+exec", "combined base64 decoding with dynamic code execution")

    if os.path.basename(filename) == "setup.py":
        for node in nodes:
            if isinstance(node, ast.keyword) and node.arg == "cmdclass":
                add("native_or_hook", getattr(node, "lineno", 1), "setup.py:cmdclass", "custom install/build hook cmdclass in setup.py")

    dedup: Dict[Tuple[str, str, int, str], Finding] = {}
    for f in findings:
        key = (f.capability, f.file, f.line, f.symbol)
        if key not in dedup:
            dedup[key] = f
    ordered = sorted(dedup.values(), key=lambda x: (-x.severity, x.file, x.line, x.symbol))
    return ordered, warnings


def _finalize_scan(
    target: str,
    target_kind: str,
    file_hashes: Dict[str, str],
    python_files: int,
    findings: List[Finding],
    warnings: List[str],
    artifact_sha256: Optional[str] = None,
) -> ScanResult:
    counts: Dict[str, int] = {}
    max_sev = 0
    for f in findings:
        counts[f.capability] = counts.get(f.capability, 0) + 1
        if f.severity > max_sev:
            max_sev = f.severity
    caps = sorted(counts.keys(), key=lambda c: (-CAPABILITY_SEVERITY.get(c, 0), c))
    ordered = sorted(findings, key=lambda x: (-x.severity, x.file, x.line, x.symbol))
    return ScanResult(
        target=target,
        target_kind=target_kind,
        artifact_sha256=artifact_sha256,
        files_scanned=len(file_hashes),
        python_files=python_files,
        file_hashes=file_hashes,
        capabilities=caps,
        capability_counts=counts,
        max_severity=max_sev,
        findings=ordered,
        warnings=sorted(set(warnings)),
    )


def _inspect_member(
    relpath: str,
    data: bytes,
    file_hashes: Dict[str, str],
    findings: List[Finding],
    warnings: List[str],
) -> int:
    file_hashes[relpath] = _sha256_bytes(data)
    low = relpath.lower()
    if low.endswith(".pth"):
        findings.append(
            Finding(
                capability="native_or_hook",
                severity=CAPABILITY_SEVERITY["native_or_hook"],
                file=relpath,
                line=1,
                symbol=".pth",
                detail="startup .pth file executed automatically by Python site module",
            )
        )
        return 0
    if low.endswith(BYTECODE_SUFFIXES):
        findings.append(
            Finding(
                capability="opaque_or_unscanned",
                severity=CAPABILITY_SEVERITY["opaque_or_unscanned"],
                file=relpath,
                line=1,
                symbol=os.path.splitext(low)[1],
                detail="compiled Python bytecode (.pyc/.pyo) bypasses source AST inspection (fail-closed)",
            )
        )
        return 0
    if low.endswith(NATIVE_SUFFIXES):
        findings.append(
            Finding(
                capability="native_or_hook",
                severity=CAPABILITY_SEVERITY["native_or_hook"],
                file=relpath,
                line=1,
                symbol=os.path.splitext(low)[1],
                detail="compiled native binary extension inside package",
            )
        )
        return 0
    if low.endswith(NESTED_ARCHIVE_SUFFIXES):
        findings.append(
            Finding(
                capability="opaque_or_unscanned",
                severity=CAPABILITY_SEVERITY["opaque_or_unscanned"],
                file=relpath,
                line=1,
                symbol="nested_archive",
                detail="nested archive inside package is not recursively trusted (fail-closed)",
            )
        )
        return 0
    if low.endswith(".py") or _has_python_shebang(data):
        f_list, w_list = scan_python_source(data, filename=relpath)
        findings.extend(f_list)
        warnings.extend(w_list)
        return 1
    if _is_data_script(relpath):
        findings.append(
            Finding(
                capability="opaque_or_unscanned",
                severity=CAPABILITY_SEVERITY["opaque_or_unscanned"],
                file=relpath,
                line=1,
                symbol="data_script",
                detail="non-Python executable script installed via .data/scripts (fail-closed)",
            )
        )
        return 0
    return 0


def _stream_hash_oversized(
    stream: io.BufferedIOBase,
    relpath: str,
    prefix: bytes,
    remaining_budget: int,
    file_hashes: Dict[str, str],
    findings: List[Finding],
    warnings: List[str],
) -> int:
    """Hash oversized member by streaming chunks while enforcing global uncompressed cap."""
    hasher = hashlib.sha256()
    hasher.update(prefix)
    consumed = len(prefix)
    while True:
        chunk = stream.read(STREAM_CHUNK_BYTES)
        if not chunk:
            break
        consumed += len(chunk)
        if consumed > remaining_budget:
            raise ValueError("ARCHIVE_SIZE_LIMIT_EXCEEDED")
        hasher.update(chunk)

    file_hashes[relpath] = hasher.hexdigest()
    warnings.append(f"OVERSIZED_MEMBER_FAIL_CLOSED:{relpath}")
    if _is_code_bearing_path(relpath) or _has_python_shebang(prefix):
        findings.append(
            Finding(
                capability="opaque_or_unscanned",
                severity=CAPABILITY_SEVERITY["opaque_or_unscanned"],
                file=relpath,
                line=1,
                symbol="oversized_member",
                detail=f"code-bearing member ({consumed} bytes) exceeds 2 MiB AST cap (hashed & fail-closed)",
            )
        )
    return consumed


class _BoundedDecompressStream(io.RawIOBase):
    """Streaming reader that caps total decompressed bytes to defeat tar/gzip PAX memory bombs."""

    def __init__(self, raw_bytes: bytes, max_out_bytes: int) -> None:
        self._raw = raw_bytes
        self._pos = 0
        self._max_out = max_out_bytes
        self._total_out = 0
        self._buf = bytearray()
        self._is_gzip = len(raw_bytes) >= 2 and raw_bytes[0] == 0x1F and raw_bytes[1] == 0x8B
        self._decomp = zlib.decompressobj(16 + zlib.MAX_WBITS) if self._is_gzip else None

    def readable(self) -> bool:
        return True

    def read(self, size: int = -1) -> bytes:
        if size is None or size < 0:
            size = STREAM_CHUNK_BYTES
        if not self._is_gzip:
            end = min(len(self._raw), self._pos + size)
            chunk = self._raw[self._pos : end]
            self._pos = end
            self._total_out += len(chunk)
            if self._total_out > self._max_out:
                raise ValueError("ARCHIVE_SIZE_LIMIT_EXCEEDED")
            return chunk

        assert self._decomp is not None
        while len(self._buf) < size:
            if self._decomp.unconsumed_tail:
                out = self._decomp.decompress(self._decomp.unconsumed_tail, STREAM_CHUNK_BYTES)
            elif self._pos < len(self._raw):
                in_chunk = self._raw[self._pos : self._pos + STREAM_CHUNK_BYTES]
                self._pos += len(in_chunk)
                out = self._decomp.decompress(in_chunk, STREAM_CHUNK_BYTES)
            else:
                out = self._decomp.flush(STREAM_CHUNK_BYTES)
                if not out:
                    break
            self._total_out += len(out)
            if self._total_out > self._max_out:
                raise ValueError("ARCHIVE_SIZE_LIMIT_EXCEEDED")
            self._buf.extend(out)
            if self._decomp.eof and not self._decomp.unconsumed_tail:
                break

        res = bytes(self._buf[:size])
        del self._buf[:size]
        return res


def scan_wheel_bytes(wheel_bytes: bytes, target_label: str = "package.whl") -> ScanResult:
    """Safely scan a Python .whl (ZIP) archive from bytes with zip-bomb and fail-closed guards."""
    file_hashes: Dict[str, str] = {}
    findings: List[Finding] = []
    warnings: List[str] = []
    py_count = 0
    total_bytes = 0

    with zipfile.ZipFile(io.BytesIO(wheel_bytes), "r") as zf:
        infos = zf.infolist()
        if len(infos) > MAX_ARCHIVE_FILES:
            raise ValueError(f"ARCHIVE_FILE_LIMIT_EXCEEDED:{len(infos)}")
        for info in infos:
            if info.is_dir():
                continue
            rel = _normalize_relpath(info.filename)
            remaining = MAX_UNCOMPRESSED_BYTES - total_bytes
            if remaining < 0:
                raise ValueError("ARCHIVE_SIZE_LIMIT_EXCEEDED")

            mode = (info.external_attr >> 16) & 0xFFFF
            if stat.S_ISLNK(mode):
                link_data = zf.read(info)[:MAX_MEMBER_NAME_BYTES]
                file_hashes[rel] = _sha256_bytes(b"SYMLINK:" + link_data)
                findings.append(
                    Finding(
                        capability="opaque_or_unscanned",
                        severity=CAPABILITY_SEVERITY["opaque_or_unscanned"],
                        file=rel,
                        line=1,
                        symbol="archive_symlink",
                        detail="symlink entry inside wheel archive (fail-closed)",
                    )
                )
                continue

            with zf.open(info, "r") as zstream:
                data = zstream.read(MAX_SINGLE_FILE_BYTES + 1)
                if len(data) > MAX_SINGLE_FILE_BYTES:
                    consumed = _stream_hash_oversized(
                        zstream, rel, data, remaining, file_hashes, findings, warnings
                    )
                    total_bytes += consumed
                    continue
                total_bytes += len(data)
                if total_bytes > MAX_UNCOMPRESSED_BYTES:
                    raise ValueError("ARCHIVE_SIZE_LIMIT_EXCEEDED")
                py_count += _inspect_member(rel, data, file_hashes, findings, warnings)

    return _finalize_scan(
        target_label, "wheel", file_hashes, py_count, findings, warnings, artifact_sha256=_sha256_bytes(wheel_bytes)
    )


def scan_sdist_bytes(sdist_bytes: bytes, target_label: str = "package.tar.gz") -> ScanResult:
    """Safely stream-scan a Python .tar.gz sdist archive with PAX/tar-bomb and symlink guards."""
    file_hashes: Dict[str, str] = {}
    findings: List[Finding] = []
    warnings: List[str] = []
    py_count = 0
    total_bytes = 0
    entry_count = 0
    raw_members: Dict[str, bytes] = {}
    deferred_py_links: List[Tuple[str, str]] = []

    bounded = _BoundedDecompressStream(sdist_bytes, MAX_UNCOMPRESSED_BYTES + 4 * 1024 * 1024)
    stream_mode = "r|" if (len(sdist_bytes) >= 2 and sdist_bytes[0] == 0x1F and sdist_bytes[1] == 0x8B) else "r|*"

    with tarfile.open(fileobj=bounded, mode=stream_mode) as tf:
        for member in tf:
            entry_count += 1
            if entry_count > MAX_ARCHIVE_FILES:
                raise ValueError(f"ARCHIVE_FILE_LIMIT_EXCEEDED:{entry_count}")

            if len(member.name.encode("utf-8", errors="replace")) > MAX_MEMBER_NAME_BYTES:
                raise ValueError("ARCHIVE_PATH_TOO_LONG")
            if member.linkname and len(member.linkname.encode("utf-8", errors="replace")) > MAX_MEMBER_NAME_BYTES:
                raise ValueError("ARCHIVE_PATH_TOO_LONG")
            if member.pax_headers:
                pax_total = sum(len(str(k)) + len(str(v)) for k, v in member.pax_headers.items())
                if pax_total > MAX_MEMBER_NAME_BYTES * 2:
                    raise ValueError("ARCHIVE_PAX_HEADER_LIMIT_EXCEEDED")

            if member.isdir():
                continue

            rel = _normalize_relpath(member.name)
            parts = rel.split("/", 1)
            rel_stripped = parts[1] if len(parts) == 2 else rel

            if member.issym() or member.islnk():
                kind = "symlink" if member.issym() else "hardlink"
                link_target = member.linkname or ""
                file_hashes[rel_stripped] = _sha256_bytes(f"{kind.upper()}:{link_target}".encode("utf-8", errors="replace"))
                findings.append(
                    Finding(
                        capability="opaque_or_unscanned",
                        severity=CAPABILITY_SEVERITY["opaque_or_unscanned"],
                        file=rel_stripped,
                        line=1,
                        symbol=f"archive_{kind}",
                        detail=f"{kind} inside sdist pointing to {link_target[:120]} (fail-closed)",
                    )
                )
                if _is_code_bearing_path(rel_stripped):
                    resolved_target = os.path.normpath(
                        os.path.join(os.path.dirname(rel_stripped), link_target)
                    ).replace("\\", "/")
                    deferred_py_links.append((rel_stripped, resolved_target))
                continue

            if not member.isfile():
                warnings.append(f"SKIP_SPECIAL_MEMBER:{rel_stripped}")
                findings.append(
                    Finding(
                        capability="opaque_or_unscanned",
                        severity=CAPABILITY_SEVERITY["opaque_or_unscanned"],
                        file=rel_stripped,
                        line=1,
                        symbol="special_tar_member",
                        detail="non-regular tar entry (FIFO/device) inside sdist (fail-closed)",
                    )
                )
                continue

            remaining = MAX_UNCOMPRESSED_BYTES - total_bytes
            if remaining < 0:
                raise ValueError("ARCHIVE_SIZE_LIMIT_EXCEEDED")

            extracted = tf.extractfile(member)
            if extracted is None:
                continue
            data = extracted.read(MAX_SINGLE_FILE_BYTES + 1)
            if len(data) > MAX_SINGLE_FILE_BYTES:
                consumed = _stream_hash_oversized(
                    extracted, rel_stripped, data, remaining, file_hashes, findings, warnings
                )
                total_bytes += consumed
                continue

            total_bytes += len(data)
            if total_bytes > MAX_UNCOMPRESSED_BYTES:
                raise ValueError("ARCHIVE_SIZE_LIMIT_EXCEEDED")
            raw_members[rel_stripped] = data
            py_count += _inspect_member(rel_stripped, data, file_hashes, findings, warnings)

    for link_path, target_path in deferred_py_links:
        target_data = raw_members.get(target_path)
        if target_data is not None and link_path.lower().endswith(".py"):
            f_list, w_list = scan_python_source(target_data, filename=link_path)
            findings.extend(f_list)
            warnings.extend(w_list)

    return _finalize_scan(
        target_label, "sdist", file_hashes, py_count, findings, warnings, artifact_sha256=_sha256_bytes(sdist_bytes)
    )


def scan_directory(dir_path: str) -> ScanResult:
    """Safely scan a local Python source directory without executing code or reading FIFOs/devices."""
    root = pathlib.Path(dir_path).resolve()
    file_hashes: Dict[str, str] = {}
    findings: List[Finding] = []
    warnings: List[str] = []
    py_count = 0
    total_bytes = 0
    file_count = 0

    skip_dirs = {".git", "__pycache__", ".venv", "venv", "node_modules", ".mypy_cache", ".pytest_cache"}
    for cur_root, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in skip_dirs)
        for fname in sorted(files):
            fpath = pathlib.Path(cur_root) / fname
            try:
                st = fpath.lstat()
            except OSError:
                warnings.append(f"SKIP_UNSTATTABLE:{fname}")
                continue
            rel = _normalize_relpath(str(fpath.relative_to(root)))
            if stat.S_ISLNK(st.st_mode):
                warnings.append(f"SKIP_SYMLINK:{rel}")
                if _is_code_bearing_path(rel):
                    findings.append(
                        Finding(
                            capability="opaque_or_unscanned",
                            severity=CAPABILITY_SEVERITY["opaque_or_unscanned"],
                            file=rel,
                            line=1,
                            symbol="dir_symlink",
                            detail="symlink to code-bearing path inside source directory (fail-closed)",
                        )
                    )
                continue
            if not stat.S_ISREG(st.st_mode):
                warnings.append(f"SKIP_NON_REGULAR:{rel}")
                continue
            file_count += 1
            if file_count > MAX_ARCHIVE_FILES:
                raise ValueError(f"DIRECTORY_FILE_LIMIT_EXCEEDED:{file_count}")
            remaining = MAX_UNCOMPRESSED_BYTES - total_bytes
            if remaining < 0:
                raise ValueError("DIRECTORY_SIZE_LIMIT_EXCEEDED")
            with open(fpath, "rb") as fh:
                data = fh.read(MAX_SINGLE_FILE_BYTES + 1)
                if len(data) > MAX_SINGLE_FILE_BYTES:
                    consumed = _stream_hash_oversized(
                        fh, rel, data, remaining, file_hashes, findings, warnings
                    )
                    total_bytes += consumed
                    continue
            total_bytes += len(data)
            if total_bytes > MAX_UNCOMPRESSED_BYTES:
                raise ValueError("DIRECTORY_SIZE_LIMIT_EXCEEDED")
            py_count += _inspect_member(rel, data, file_hashes, findings, warnings)

    return _finalize_scan(str(root), "directory", file_hashes, py_count, findings, warnings)


def scan_path(path: str) -> ScanResult:
    """Scan a .whl file, .tar.gz/.tgz sdist, single .py file, or directory."""
    p = pathlib.Path(path)
    if not p.exists():
        raise FileNotFoundError(f"TARGET_NOT_FOUND:{path}")
    if p.is_dir():
        return scan_directory(str(p))
    st = p.lstat()
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"NON_REGULAR_TARGET:{path}")
    low = p.name.lower()
    if low.endswith(".whl") or low.endswith(".zip"):
        return scan_wheel_bytes(p.read_bytes(), target_label=p.name)
    if low.endswith(".tar.gz") or low.endswith(".tgz"):
        return scan_sdist_bytes(p.read_bytes(), target_label=p.name)
    if low.endswith(".py"):
        data = p.read_bytes()
        file_hashes: Dict[str, str] = {}
        findings: List[Finding] = []
        warnings: List[str] = []
        if len(data) > MAX_SINGLE_FILE_BYTES:
            file_hashes[p.name] = _sha256_bytes(data)
            warnings.append(f"OVERSIZED_MEMBER_FAIL_CLOSED:{p.name}")
            findings.append(
                Finding(
                    capability="opaque_or_unscanned",
                    severity=CAPABILITY_SEVERITY["opaque_or_unscanned"],
                    file=p.name,
                    line=1,
                    symbol="oversized_member",
                    detail="Python file exceeds 2 MiB static AST cap (fail-closed)",
                )
            )
            py_count = 1
        else:
            py_count = _inspect_member(p.name, data, file_hashes, findings, warnings)
        return _finalize_scan(
            p.name, "file", file_hashes, py_count, findings, warnings, artifact_sha256=_sha256_bytes(data)
        )
    raise ValueError(f"UNSUPPORTED_TARGET:{path}")
