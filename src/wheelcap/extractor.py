# SPDX-License-Identifier: MIT
"""Safe static AST and archive capability extractor for Python wheels, sdists, and source trees."""

from __future__ import annotations

import ast
import hashlib
import io
import os
import pathlib
import tarfile
import zipfile
from dataclasses import asdict, dataclass, field
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

MAX_ARCHIVE_FILES = 4000
MAX_UNCOMPRESSED_BYTES = 32 * 1024 * 1024
MAX_SINGLE_FILE_BYTES = 2 * 1024 * 1024

CAPABILITY_SEVERITY: Dict[str, int] = {
    "filesystem_write": 1,
    "env_secrets": 2,
    "network": 2,
    "deserialization_ffi": 3,
    "native_or_hook": 3,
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

    def to_dict(self) -> Dict[str, object]:
        return {
            "target": self.target,
            "target_kind": self.target_kind,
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
    cleaned = raw.replace("\\", "/").lstrip("/")
    parts = [p for p in cleaned.split("/") if p not in ("", ".")]
    if any(p == ".." for p in parts):
        raise ValueError(f"UNSAFE_ARCHIVE_PATH:{raw}")
    return "/".join(parts)


def _const_str(node: Optional[ast.AST]) -> Optional[str]:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _resolve_dotted_name(node: ast.AST) -> Optional[str]:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _resolve_dotted_name(node.value)
        if parent:
            return f"{parent}.{node.attr}"
    return None


def scan_python_source(source: str, filename: str = "<memory>") -> Tuple[List[Finding], List[str]]:
    """Statically parse Python source via AST without executing it."""
    findings: List[Finding] = []
    warnings: List[str] = []

    if len(source.encode("utf-8", errors="replace")) > MAX_SINGLE_FILE_BYTES:
        warnings.append(f"SKIP_LARGE_FILE:{filename}")
        return findings, warnings

    try:
        tree = ast.parse(source, filename=filename)
    except SyntaxError as exc:
        warnings.append(f"SYNTAX_ERROR:{filename}:{exc.lineno or 0}")
        return findings, warnings
    except RecursionError:
        warnings.append(f"AST_RECURSION_LIMIT:{filename}")
        findings.append(
            Finding(
                capability="dynamic_code",
                severity=CAPABILITY_SEVERITY["dynamic_code"],
                file=filename,
                line=1,
                symbol="ast_depth",
                detail="Deeply nested Python AST exceeded parser recursion guard",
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

    for node in ast.walk(tree):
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

    for node in ast.walk(tree):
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
        for node in ast.walk(tree):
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
    if low.endswith(".py"):
        text = data.decode("utf-8", errors="replace")
        f_list, w_list = scan_python_source(text, filename=relpath)
        findings.extend(f_list)
        warnings.extend(w_list)
        return 1
    return 0


def scan_wheel_bytes(wheel_bytes: bytes, target_label: str = "package.whl") -> ScanResult:
    """Safely scan a Python .whl (ZIP) archive from bytes with zip-bomb and path-traversal guards."""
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
            total_bytes += max(0, int(info.file_size))
            if total_bytes > MAX_UNCOMPRESSED_BYTES:
                raise ValueError("ARCHIVE_SIZE_LIMIT_EXCEEDED")
            if info.file_size > MAX_SINGLE_FILE_BYTES:
                warnings.append(f"SKIP_LARGE_MEMBER:{rel}")
                continue
            with zf.open(info, "r") as zstream:
                data = zstream.read(MAX_SINGLE_FILE_BYTES + 1)
            if len(data) > MAX_SINGLE_FILE_BYTES:
                warnings.append(f"SKIP_LARGE_MEMBER:{rel}")
                continue
            if len(data) > info.file_size:
                total_bytes += len(data) - max(0, int(info.file_size))
                if total_bytes > MAX_UNCOMPRESSED_BYTES:
                    raise ValueError("ARCHIVE_SIZE_LIMIT_EXCEEDED")
            py_count += _inspect_member(rel, data, file_hashes, findings, warnings)

    return _finalize_scan(target_label, "wheel", file_hashes, py_count, findings, warnings)


def scan_sdist_bytes(sdist_bytes: bytes, target_label: str = "package.tar.gz") -> ScanResult:
    """Safely scan a Python .tar.gz sdist archive with tar-bomb and path-traversal guards."""
    file_hashes: Dict[str, str] = {}
    findings: List[Finding] = []
    warnings: List[str] = []
    py_count = 0
    total_bytes = 0
    file_count = 0

    with tarfile.open(fileobj=io.BytesIO(sdist_bytes), mode="r:*") as tf:
        for member in tf.getmembers():
            if not member.isfile():
                continue
            file_count += 1
            if file_count > MAX_ARCHIVE_FILES:
                raise ValueError(f"ARCHIVE_FILE_LIMIT_EXCEEDED:{file_count}")
            rel = _normalize_relpath(member.name)
            parts = rel.split("/", 1)
            rel_stripped = parts[1] if len(parts) == 2 else rel
            total_bytes += max(0, int(member.size))
            if total_bytes > MAX_UNCOMPRESSED_BYTES:
                raise ValueError("ARCHIVE_SIZE_LIMIT_EXCEEDED")
            if member.size > MAX_SINGLE_FILE_BYTES:
                warnings.append(f"SKIP_LARGE_MEMBER:{rel_stripped}")
                continue
            extracted = tf.extractfile(member)
            if extracted is None:
                continue
            data = extracted.read(MAX_SINGLE_FILE_BYTES + 1)
            if len(data) > MAX_SINGLE_FILE_BYTES:
                warnings.append(f"SKIP_LARGE_MEMBER:{rel_stripped}")
                continue
            py_count += _inspect_member(rel_stripped, data, file_hashes, findings, warnings)

    return _finalize_scan(target_label, "sdist", file_hashes, py_count, findings, warnings)


def scan_directory(dir_path: str) -> ScanResult:
    """Safely scan a local Python source directory without executing code."""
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
            if fpath.is_symlink():
                warnings.append(f"SKIP_SYMLINK:{fpath.name}")
                continue
            file_count += 1
            if file_count > MAX_ARCHIVE_FILES:
                raise ValueError(f"DIRECTORY_FILE_LIMIT_EXCEEDED:{file_count}")
            rel = _normalize_relpath(str(fpath.relative_to(root)))
            size = fpath.stat().st_size
            if size > MAX_SINGLE_FILE_BYTES:
                warnings.append(f"SKIP_LARGE_FILE:{rel}")
                continue
            total_bytes += size
            if total_bytes > MAX_UNCOMPRESSED_BYTES:
                raise ValueError("DIRECTORY_SIZE_LIMIT_EXCEEDED")
            data = fpath.read_bytes()
            py_count += _inspect_member(rel, data, file_hashes, findings, warnings)

    return _finalize_scan(str(root), "directory", file_hashes, py_count, findings, warnings)


def scan_path(path: str) -> ScanResult:
    """Scan a .whl file, .tar.gz/.tgz sdist, single .py file, or directory."""
    p = pathlib.Path(path)
    if not p.exists():
        raise FileNotFoundError(f"TARGET_NOT_FOUND:{path}")
    if p.is_dir():
        return scan_directory(str(p))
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
        py_count = _inspect_member(p.name, data, file_hashes, findings, warnings)
        return _finalize_scan(p.name, "file", file_hashes, py_count, findings, warnings)
    raise ValueError(f"UNSUPPORTED_TARGET:{path}")
