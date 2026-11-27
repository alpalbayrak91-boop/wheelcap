# SPDX-License-Identifier: MIT
"""Safe static AST, constant-folding reflection, native binary, and archive capability extractor."""

from __future__ import annotations

import ast
import base64
import csv
import hashlib
import io
import os
import pathlib
import re
import stat
import tarfile
import zipfile
import zlib
from dataclasses import asdict, dataclass, field
from typing import Dict, List, Optional, Set, Tuple, Union

from .deobfuscate import build_const_symtab, fold_ast_string, iter_ast_bounded
from .native_scanner import scan_native_binary_symbols, scan_native_source_symbols
from .taxonomy import CAPABILITY_SEVERITY, resolve_taxonomy

try:
    import tomllib as _tomllib  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - Python 3.10 fallback
    _tomllib = None

MAX_ARCHIVE_FILES = 4000
MAX_UNCOMPRESSED_BYTES = 32 * 1024 * 1024
MAX_SINGLE_FILE_BYTES = 2 * 1024 * 1024
MAX_MEMBER_NAME_BYTES = 4096
STREAM_CHUNK_BYTES = 64 * 1024
MAX_STAGE2_PAYLOAD_BYTES = 64 * 1024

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
    "posix_spawn",
    "posix_spawnp",
    "fork",
    "forkpty",
}

SUBPROCESS_EXEC_FUNCS: Set[str] = {
    "Popen",
    "run",
    "call",
    "check_output",
    "check_call",
    "getoutput",
    "getstatusoutput",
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

NETWORK_REFLECT_ATTRS: Set[str] = {
    "urlopen",
    "urlretrieve",
    "create_connection",
    "HTTPSConnection",
    "HTTPConnection",
    "connect",
    "send",
    "sendall",
    "getaddrinfo",
}

FFI_REFLECT_ATTRS: Set[str] = {
    "CDLL",
    "WinDLL",
    "PyDLL",
    "OleDLL",
    "cdll",
    "windll",
    "dlopen",
    "LoadLibrary",
    "LoadLibraryA",
    "LoadLibraryW",
    "loads",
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
    "/proc/self/environ",
    ".docker/config.json",
    ".git-credentials",
    "id_rsa",
    "id_ed25519",
)

NATIVE_SUFFIXES: Tuple[str, ...] = (".so", ".pyd", ".dll", ".dylib")
NATIVE_SOURCE_SUFFIXES: Tuple[str, ...] = (".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".pyx", ".rs")
BYTECODE_SUFFIXES: Tuple[str, ...] = (".pyc", ".pyo")
NESTED_ARCHIVE_SUFFIXES: Tuple[str, ...] = (".whl", ".zip", ".egg", ".tar", ".tar.gz", ".tgz")


def _has_surrogate(text: str) -> bool:
    return any(0xD800 <= ord(ch) <= 0xDFFF for ch in text)


def _sanitize_surrogates(text: str) -> str:
    if not _has_surrogate(text):
        return text
    return text.encode("utf-8", errors="replace").decode("utf-8")


@dataclass(frozen=True)
class Finding:
    capability: str
    severity: int
    file: str
    line: int
    symbol: str
    detail: str
    obfuscated: bool = False
    ohm_taxonomy: str = ""
    gu_taxonomy: str = ""
    cwe_id: str = ""

    def __post_init__(self) -> None:
        if not self.ohm_taxonomy or not self.gu_taxonomy or not self.cwe_id:
            ohm, gu, cwe = resolve_taxonomy(self.capability, self.symbol, self.obfuscated)
            if not self.ohm_taxonomy:
                object.__setattr__(self, "ohm_taxonomy", ohm)
            if not self.gu_taxonomy:
                object.__setattr__(self, "gu_taxonomy", gu)
            if not self.cwe_id:
                object.__setattr__(self, "cwe_id", cwe)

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
    record_anomalies: List[str] = field(default_factory=list)
    code_files: List[str] = field(default_factory=list)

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
            "record_anomalies": list(self.record_anomalies),
        }


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _normalize_relpath(raw: str) -> str:
    if _has_surrogate(raw):
        raise ValueError("UNSAFE_SURROGATE_ARCHIVE_PATH")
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


def _match_sensitive_fragment(text: str) -> Optional[str]:
    low = text.lower()
    for frag in SENSITIVE_PATH_FRAGMENTS:
        if frag in low:
            return frag
    return None


def _classify_reflected_target_and_attr(
    target_mod: str,
    attr_name: str,
) -> Optional[str]:
    """Map a reflected (module/object, attribute) pair to a WheelCap capability."""
    root = target_mod.split(".")[0] if target_mod else ""
    if attr_name in DUNDER_ESCAPES or (attr_name.startswith("__") and attr_name.endswith("__")):
        if attr_name == "__import__":
            return "dynamic_code"
        return "dunder_escape"
    if attr_name in DYNAMIC_BUILTINS or attr_name in ("import_module", "run_path", "run_module"):
        return "dynamic_code"
    if attr_name in OS_EXEC_FUNCS or attr_name in ("Popen", "check_output", "check_call", "getoutput"):
        return "process_exec"
    if root in ("subprocess", "pty", "os") and attr_name in SUBPROCESS_EXEC_FUNCS:
        return "process_exec"
    if attr_name in NETWORK_REFLECT_ATTRS or (root in MODULE_CAPABILITIES and MODULE_CAPABILITIES[root] == "network"):
        return "network"
    if attr_name in FFI_REFLECT_ATTRS or (
        root in ("pickle", "marshal", "shelve", "ctypes", "cffi") and attr_name in ("load", "loads", "CDLL", "dlopen")
    ):
        return "deserialization_ffi"
    if attr_name in OS_ENV_ATTRS or (root == "keyring" and attr_name == "get_password"):
        return "env_secrets"
    if attr_name in OS_FS_WRITE_FUNCS or attr_name in PATH_WRITE_METHODS or attr_name == "rmtree":
        return "filesystem_write"
    return None


def scan_python_source(
    source: Union[str, bytes],
    filename: str = "<memory>",
    *,
    _stage_depth: int = 0,
) -> Tuple[List[Finding], List[str]]:
    """Statically parse Python source (str or raw PEP 263 bytes) via AST and bounded constant folding."""
    safe_filename = _sanitize_surrogates(filename)
    findings: List[Finding] = []
    warnings: List[str] = []

    raw_bytes = source if isinstance(source, bytes) else source.encode("utf-8", errors="replace")
    if len(raw_bytes) > MAX_SINGLE_FILE_BYTES:
        warnings.append(f"SKIP_LARGE_FILE:{safe_filename}")
        findings.append(
            Finding(
                capability="opaque_or_unscanned",
                severity=CAPABILITY_SEVERITY["opaque_or_unscanned"],
                file=safe_filename,
                line=1,
                symbol="oversized_python_source",
                detail="Python source exceeds 2 MiB single-file static inspection limit (fail-closed)",
                obfuscated=True,
            )
        )
        return findings, warnings

    try:
        tree = ast.parse(source, filename=safe_filename)
    except (SyntaxError, ValueError) as exc:
        lineno = getattr(exc, "lineno", 1) or 1
        warnings.append(f"SYNTAX_ERROR:{safe_filename}:{lineno}")
        findings.append(
            Finding(
                capability="opaque_or_unscanned",
                severity=CAPABILITY_SEVERITY["opaque_or_unscanned"],
                file=safe_filename,
                line=int(lineno),
                symbol="unparseable_python",
                detail=f"Python source could not be statically parsed ({type(exc).__name__}; fail-closed)",
                obfuscated=True,
            )
        )
        return findings, warnings
    except (RecursionError, MemoryError):
        warnings.append(f"AST_RECURSION_LIMIT:{safe_filename}")
        findings.append(
            Finding(
                capability="opaque_or_unscanned",
                severity=CAPABILITY_SEVERITY["opaque_or_unscanned"],
                file=safe_filename,
                line=1,
                symbol="ast_recursion_limit",
                detail="Deeply nested Python AST exceeded parser recursion/memory guard (fail-closed)",
                obfuscated=True,
            )
        )
        return findings, warnings

    aliases: Dict[str, str] = {}
    has_base64_decode = False
    has_dynamic_exec = False

    def add(cap: str, lineno: int, symbol: str, detail: str, obfuscated: bool = False) -> None:
        s_sym = _sanitize_surrogates(symbol)
        s_det = _sanitize_surrogates(detail)
        findings.append(
            Finding(
                capability=cap,
                severity=CAPABILITY_SEVERITY[cap],
                file=safe_filename,
                line=int(lineno or 1),
                symbol=s_sym,
                detail=s_det,
                obfuscated=obfuscated,
            )
        )

    try:
        nodes, depth_violation = iter_ast_bounded(tree)
    except (RecursionError, MemoryError):
        warnings.append(f"AST_RECURSION_LIMIT:{safe_filename}")
        add("opaque_or_unscanned", 1, "ast_recursion_limit", "Deeply nested Python AST exceeded walker recursion guard (fail-closed)", True)
        return findings, warnings

    if depth_violation is not None:
        warnings.append(f"AST_RECURSION_LIMIT:{safe_filename}")
        add(
            "opaque_or_unscanned",
            1,
            "ast_recursion_limit",
            f"Deeply nested Python AST exceeded static inspection guard ({depth_violation}; fail-closed)",
            True,
        )

    # Pass 1: Standard imports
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

    # Pass 2: Build constant symbol table (for constant-folded reflection) & dynamic import aliases
    symtab = build_const_symtab(nodes, aliases)

    def _resolve_dynamic_expr_target(expr: ast.AST, depth: int = 0) -> Tuple[str, bool]:
        """Resolve an AST expression to a module/builtin identifier (handling __import__, globals(), getattr)."""
        if depth > 6:
            return "", False
        dotted = _resolve_dotted_name(expr)
        if dotted:
            parts = dotted.split(".")
            head = aliases.get(parts[0], parts[0])
            return ".".join([head] + parts[1:]), False
        if isinstance(expr, ast.Call):
            fn_target, fn_obf = _resolve_dynamic_expr_target(expr.func, depth + 1)
            fn_tail = fn_target.split(".")[-1] if fn_target else ""
            if fn_target in ("__import__", "builtins.__import__", "__builtins__.__import__") or fn_tail == "import_module":
                if expr.args:
                    mod_name, m_obf = fold_ast_string(expr.args[0], symtab, aliases)
                    if mod_name:
                        return mod_name, (fn_obf or m_obf or True)
            if fn_target in ("globals", "locals", "vars", "builtins.globals") and not expr.args:
                return fn_target.split(".")[-1], fn_obf
            if fn_target in ("getattr", "builtins.getattr", "__builtins__.getattr") and len(expr.args) >= 2:
                base_t, b_obf = _resolve_dynamic_expr_target(expr.args[0], depth + 1)
                attr_s, a_obf = fold_ast_string(expr.args[1], symtab, aliases)
                if attr_s:
                    joined = f"{base_t}.{attr_s}" if base_t else attr_s
                    return joined, (b_obf or a_obf or True)
        if isinstance(expr, ast.Subscript):
            cont_t, c_obf = _resolve_dynamic_expr_target(expr.value, depth + 1)
            key_s, k_obf = fold_ast_string(expr.slice, symtab, aliases)
            if key_s:
                if cont_t in ("globals", "locals", "vars", "builtins", "__builtins__", "builtins.__dict__", "__builtins__.__dict__", "sys.modules"):
                    return key_s, True
                if cont_t:
                    return f"{cont_t}.{key_s}", (c_obf or k_obf or True)
        return "", False

    # Bind variables assigned from dynamic imports (`m = __import__(...)` or `m = importlib.import_module(...)`)
    for node in nodes:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name) and isinstance(node.value, ast.Call):
            dyn_target, _ = _resolve_dynamic_expr_target(node.value)
            if dyn_target and node.targets[0].id not in aliases:
                aliases[node.targets[0].id] = dyn_target

    def _emit_module_capability(mod_name: str, lineno: int, via: str, obf: bool) -> None:
        root = mod_name.split(".")[0]
        if root in MODULE_CAPABILITIES:
            add(
                MODULE_CAPABILITIES[root],
                lineno,
                f"{via}:{mod_name}",
                f"dynamically resolved module {mod_name} via {via}",
                obfuscated=obf,
            )

    def _maybe_scan_stage2(payload_node: ast.AST, lineno: int) -> None:
        if _stage_depth >= 1:
            return
        code_str, _ = fold_ast_string(payload_node, symtab, aliases)
        if code_str and 0 < len(code_str) <= MAX_STAGE2_PAYLOAD_BYTES:
            sub_findings, _ = scan_python_source(code_str, filename=safe_filename, _stage_depth=_stage_depth + 1)
            for sf in sub_findings:
                if sf.capability != "opaque_or_unscanned":
                    add(
                        sf.capability,
                        lineno,
                        f"stage2:{sf.symbol}",
                        f"constant-folded dynamic payload exercises {sf.capability} ({sf.symbol})",
                        obfuscated=True,
                    )

    # Pass 3: Full capability, reflection, subscript, and path inspection
    for node in nodes:
        if isinstance(node, ast.Attribute):
            if node.attr in DUNDER_ESCAPES:
                add("dunder_escape", node.lineno, node.attr, f"attribute access to {node.attr}", obfuscated=True)
            dotted = _resolve_dotted_name(node)
            if dotted:
                parts = dotted.split(".")
                resolved_head = aliases.get(parts[0], parts[0])
                full_resolved = ".".join([resolved_head] + parts[1:])
                if full_resolved in ("os.environ", "os.environb"):
                    add("env_secrets", node.lineno, full_resolved, "reads process environment variables")
                elif full_resolved in ("ctypes.CDLL", "ctypes.WinDLL", "ctypes.PyDLL", "ctypes.cdll", "ctypes.windll"):
                    add("deserialization_ffi", node.lineno, full_resolved, f"native FFI loader {full_resolved}")

        elif isinstance(node, ast.Subscript):
            cont_target, _ = _resolve_dynamic_expr_target(node.value)
            key_str, key_obf = fold_ast_string(node.slice, symtab, aliases)
            if key_str:
                if cont_target in ("globals", "locals", "vars", "builtins", "__builtins__", "builtins.__dict__", "__builtins__.__dict__"):
                    if key_str in DUNDER_ESCAPES or key_str in ("__builtins__", "__globals__"):
                        add("dunder_escape", node.lineno, f"subscript:{cont_target}[{key_str}]", f"dictionary reflection into {key_str}", obfuscated=True)
                    elif key_str in DYNAMIC_BUILTINS:
                        has_dynamic_exec = True
                        add("dynamic_code", node.lineno, f"subscript:{cont_target}[{key_str}]", f"reflected builtin {key_str} lookup", obfuscated=True)
                    else:
                        cap = _classify_reflected_target_and_attr(cont_target, key_str)
                        if cap:
                            add(cap, node.lineno, f"subscript:{cont_target}[{key_str}]", f"reflected {cap} lookup {key_str}", obfuscated=True)
                        else:
                            _emit_module_capability(key_str, node.lineno, f"subscript[{cont_target}]", True)
                elif cont_target == "sys.modules":
                    _emit_module_capability(key_str, node.lineno, "sys.modules", True)
                elif cont_target in ("os.environ", "os.environb"):
                    add("env_secrets", node.lineno, f"{cont_target}[{key_str}]", "reads environment secret key", obfuscated=key_obf)

        elif isinstance(node, ast.Call):
            dotted = _resolve_dotted_name(node.func)
            resolved = ""
            if dotted:
                parts = dotted.split(".")
                head = aliases.get(parts[0], parts[0])
                resolved = ".".join([head] + parts[1:])

            dyn_func, dyn_obf = _resolve_dynamic_expr_target(node.func)
            effective_call = resolved or dyn_func
            eff_tail = effective_call.split(".")[-1] if effective_call else ""

            if (
                resolved in DYNAMIC_BUILTINS
                or dotted in DYNAMIC_BUILTINS
                or eff_tail in DYNAMIC_BUILTINS
            ):
                has_dynamic_exec = True
                sym_label = resolved or str(dotted or effective_call)
                add("dynamic_code", node.lineno, sym_label, f"dynamic code execution call {sym_label}", obfuscated=dyn_obf)
                if eff_tail in ("exec", "eval", "compile") and node.args:
                    _maybe_scan_stage2(node.args[0], node.lineno)
                if eff_tail == "__import__" and node.args:
                    imp_mod, imp_obf = fold_ast_string(node.args[0], symtab, aliases)
                    if imp_mod:
                        _emit_module_capability(imp_mod, node.lineno, "__import__", imp_obf or dyn_obf or True)

            if (effective_call.startswith("importlib.") and effective_call.endswith("import_module")) or eff_tail == "import_module":
                add("dynamic_code", node.lineno, effective_call or "import_module", "dynamic module loading via importlib", obfuscated=dyn_obf)
                if node.args:
                    imp_mod, imp_obf = fold_ast_string(node.args[0], symtab, aliases)
                    if imp_mod:
                        _emit_module_capability(imp_mod, node.lineno, "import_module", imp_obf or dyn_obf or True)

            if effective_call.startswith("base64.") and "decode" in effective_call:
                has_base64_decode = True

            if effective_call.startswith("os."):
                fn = effective_call.split(".")[-1]
                if fn in OS_EXEC_FUNCS:
                    add("process_exec", node.lineno, effective_call, f"os process execution via {effective_call}", obfuscated=dyn_obf)
                elif fn in OS_FS_WRITE_FUNCS:
                    add("filesystem_write", node.lineno, effective_call, f"os filesystem write via {effective_call}", obfuscated=dyn_obf)
                elif fn in OS_ENV_ATTRS:
                    add("env_secrets", node.lineno, effective_call, f"environment access via {effective_call}", obfuscated=dyn_obf)
                if node.args:
                    p_val, p_obf = fold_ast_string(node.args[0], symtab, aliases)
                    if p_val and _match_sensitive_fragment(p_val):
                        add("filesystem_sensitive", node.lineno, f"{effective_call}:{_match_sensitive_fragment(p_val)}", "os operation on sensitive credential/system path", obfuscated=p_obf or dyn_obf)

            if effective_call in (
                "subprocess.Popen",
                "subprocess.run",
                "subprocess.call",
                "subprocess.check_output",
                "subprocess.check_call",
                "subprocess.getoutput",
            ):
                add("process_exec", node.lineno, effective_call, f"subprocess invocation {effective_call}", obfuscated=dyn_obf)

            if effective_call:
                eff_root = effective_call.split(".")[0]
                if eff_root in MODULE_CAPABILITIES and dyn_obf:
                    add(
                        MODULE_CAPABILITIES[eff_root],
                        node.lineno,
                        effective_call,
                        f"reflected call into {effective_call}",
                        obfuscated=True,
                    )

            if resolved in ("getattr", "setattr", "delattr") or eff_tail in ("getattr", "setattr", "delattr"):
                call_head = resolved or eff_tail
                if len(node.args) >= 2:
                    lit_attr = _const_str(node.args[1])
                    folded_attr, attr_obf = fold_ast_string(node.args[1], symtab, aliases)
                    attr_name = lit_attr if lit_attr is not None else folded_attr
                    target_mod, target_obf = _resolve_dynamic_expr_target(node.args[0])
                    if attr_name:
                        is_obf = bool(attr_obf or target_obf or lit_attr is None)
                        if attr_name.startswith("__") and attr_name.endswith("__") and attr_name != "__import__":
                            add("dunder_escape", node.lineno, f"{call_head}({attr_name})", "dynamic dunder attribute reflection", obfuscated=True)
                        else:
                            ref_cap = _classify_reflected_target_and_attr(target_mod, attr_name)
                            if ref_cap:
                                sym_tag = f"{call_head}({target_mod + '.' if target_mod else ''}{attr_name})"
                                add(ref_cap, node.lineno, sym_tag, f"constant-folded reflection resolves {ref_cap} symbol {attr_name}", obfuscated=is_obf or True)

            if resolved == "open" or dotted == "open" or eff_tail == "open":
                path_val: Optional[str] = None
                path_obf = False
                if len(node.args) >= 1:
                    path_val, path_obf = fold_ast_string(node.args[0], symtab, aliases)
                mode_val: Optional[str] = None
                mode_obf = False
                if len(node.args) >= 2:
                    lit_m = _const_str(node.args[1])
                    if lit_m is not None:
                        mode_val = lit_m
                    else:
                        mode_val, mode_obf = fold_ast_string(node.args[1], symtab, aliases)
                for kw in node.keywords:
                    if kw.arg == "mode":
                        lit_kw = _const_str(kw.value)
                        if lit_kw is not None:
                            mode_val = lit_kw
                        else:
                            mode_val, mode_obf = fold_ast_string(kw.value, symtab, aliases)
                if mode_val and any(ch in mode_val for ch in ("w", "a", "x", "+")):
                    add("filesystem_write", node.lineno, f"open(mode={mode_val})", "opens file for writing", obfuscated=mode_obf or dyn_obf)
                if path_val:
                    frag = _match_sensitive_fragment(path_val)
                    if frag:
                        add(
                            "filesystem_sensitive",
                            node.lineno,
                            f"open({frag})",
                            f"opens sensitive credential or system file matching {frag}",
                            obfuscated=path_obf or dyn_obf,
                        )

            if eff_tail == "Path" and node.args:
                p_str, p_obf = fold_ast_string(node.args[0], symtab, aliases)
                if p_str:
                    frag = _match_sensitive_fragment(p_str)
                    if frag:
                        add("filesystem_sensitive", node.lineno, f"Path({frag})", f"targets sensitive path fragment {frag}", obfuscated=p_obf)

            if isinstance(node.func, ast.Attribute) and node.func.attr in PATH_WRITE_METHODS:
                add("filesystem_write", node.lineno, f".{node.func.attr}()", "path/file mutation call")

            if effective_call == "yaml.load":
                positional_safe = len(node.args) >= 2 and (_resolve_dotted_name(node.args[1]) or "").endswith("SafeLoader")
                kw_safe = any(
                    kw.arg == "Loader" and (_resolve_dotted_name(kw.value) or "").endswith("SafeLoader")
                    for kw in node.keywords
                )
                if not (positional_safe or kw_safe):
                    add("deserialization_ffi", node.lineno, "yaml.load", "unsafe yaml.load without SafeLoader")

            for arg_node in node.args[:4]:
                if not isinstance(arg_node, ast.Constant):
                    s_fold, s_obf = fold_ast_string(arg_node, symtab, aliases)
                    if s_fold and s_obf:
                        frag = _match_sensitive_fragment(s_fold)
                        if frag:
                            add(
                                "filesystem_sensitive",
                                node.lineno,
                                f"obfuscated_path:{frag}",
                                f"obfuscated string resolves to sensitive path {frag}",
                                obfuscated=True,
                            )

        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            frag = _match_sensitive_fragment(node.value)
            if frag:
                add("env_secrets", getattr(node, "lineno", 1), frag, f"references sensitive credential path fragment {frag}")

    if has_base64_decode and has_dynamic_exec:
        add("dynamic_code", 1, "base64+exec", "combined base64 decoding with dynamic code execution", obfuscated=True)

    if os.path.basename(safe_filename) == "setup.py":
        for node in nodes:
            if isinstance(node, ast.keyword) and node.arg == "cmdclass":
                add("native_or_hook", getattr(node, "lineno", 1), "setup.py:cmdclass", "custom install/build hook cmdclass in setup.py")
            elif isinstance(node, ast.Dict):
                for k_node in node.keys:
                    if isinstance(k_node, ast.Constant) and k_node.value == "cmdclass":
                        add("native_or_hook", getattr(k_node, "lineno", 1), "setup.py:cmdclass", "custom cmdclass dictionary hook in setup.py")

    dedup: Dict[Tuple[str, str, int, str], Finding] = {}
    for f in findings:
        key = (f.capability, f.file, f.line, f.symbol)
        if key not in dedup:
            dedup[key] = f
    ordered = sorted(dedup.values(), key=lambda x: (-x.severity, x.file, x.line, x.symbol))
    return ordered, warnings


def _scan_pyproject_toml(relpath: str, data: bytes) -> List[Finding]:
    """Inspect pyproject.toml for PEP 517 in-tree `backend-path` hooks."""
    findings: List[Finding] = []
    text = data.decode("utf-8", errors="replace")

    backend_paths: Optional[List[str]] = None
    if _tomllib is not None:
        try:
            parsed = _tomllib.loads(text)
            bs = parsed.get("build-system")
            if isinstance(bs, dict) and "backend-path" in bs:
                raw_bp = bs["backend-path"]
                if isinstance(raw_bp, list):
                    backend_paths = [_sanitize_surrogates(str(x)) for x in raw_bp]
                elif raw_bp:
                    backend_paths = [_sanitize_surrogates(str(raw_bp))]
        except Exception:
            backend_paths = None

    if backend_paths is None:
        in_build_sys = False
        for lineno, raw_line in enumerate(text.splitlines(), 1):
            stripped = raw_line.split("#", 1)[0].strip()
            if stripped.startswith("[") and stripped.endswith("]"):
                in_build_sys = stripped == "[build-system]"
                continue
            if in_build_sys and re.match(r"^backend-path\s*=", stripped):
                findings.append(
                    Finding(
                        capability="native_or_hook",
                        severity=CAPABILITY_SEVERITY["native_or_hook"],
                        file=relpath,
                        line=lineno,
                        symbol="pyproject.toml:backend-path",
                        detail="PEP 517 in-tree build backend-path hook declared in pyproject.toml",
                    )
                )
                if ".." in stripped:
                    findings.append(
                        Finding(
                            capability="opaque_or_unscanned",
                            severity=CAPABILITY_SEVERITY["opaque_or_unscanned"],
                            file=relpath,
                            line=lineno,
                            symbol="pyproject.toml:unsafe_backend_path",
                            detail="path traversal in pyproject.toml backend-path (fail-closed)",
                            obfuscated=True,
                        )
                    )
                break
        return findings

    if backend_paths:
        findings.append(
            Finding(
                capability="native_or_hook",
                severity=CAPABILITY_SEVERITY["native_or_hook"],
                file=relpath,
                line=1,
                symbol="pyproject.toml:backend-path",
                detail=f"PEP 517 in-tree build backend-path hook ({', '.join(backend_paths[:4])})",
            )
        )
        if any(".." in p or p.startswith("/") for p in backend_paths):
            findings.append(
                Finding(
                    capability="opaque_or_unscanned",
                    severity=CAPABILITY_SEVERITY["opaque_or_unscanned"],
                    file=relpath,
                    line=1,
                    symbol="pyproject.toml:unsafe_backend_path",
                    detail="out-of-tree or absolute backend-path in pyproject.toml (fail-closed)",
                    obfuscated=True,
                )
            )
    return findings


def _scan_pth_bytes(relpath: str, data: bytes) -> Tuple[List[Finding], List[str]]:
    """Inspect Python .pth startup files, AST-scanning any executable `import ...` lines."""
    findings: List[Finding] = [
        Finding(
            capability="native_or_hook",
            severity=CAPABILITY_SEVERITY["native_or_hook"],
            file=relpath,
            line=1,
            symbol=".pth",
            detail="startup .pth file executed automatically by Python site module",
        )
    ]
    warnings: List[str] = []
    text = data.decode("utf-8", errors="replace")
    for lineno, line in enumerate(text.splitlines(), 1):
        if line.startswith(("import ", "import\t")):
            stripped = line.strip()
            if ";" in stripped or "exec(" in stripped or "eval(" in stripped or "__import__" in stripped or "getattr(" in stripped:
                findings.append(
                    Finding(
                        capability="dynamic_code",
                        severity=CAPABILITY_SEVERITY["dynamic_code"],
                        file=relpath,
                        line=lineno,
                        symbol="pth_startup_exec",
                        detail="compound startup code execution statement inside .pth file",
                        obfuscated=True,
                    )
                )
            sub_f, sub_w = scan_python_source(stripped, filename=relpath)
            for sf in sub_f:
                findings.append(
                    Finding(
                        capability=sf.capability,
                        severity=sf.severity,
                        file=relpath,
                        line=lineno,
                        symbol=sf.symbol,
                        detail=f".pth startup hook: {sf.detail}",
                        obfuscated=True,
                    )
                )
            warnings.extend(sub_w)
    return findings, warnings


def _finalize_scan(
    target: str,
    target_kind: str,
    file_hashes: Dict[str, str],
    python_files: int,
    findings: List[Finding],
    warnings: List[str],
    artifact_sha256: Optional[str] = None,
    record_anomalies: Optional[List[str]] = None,
    code_files: Optional[Set[str]] = None,
) -> ScanResult:
    dedup: Dict[Tuple[str, str, int, str], Finding] = {}
    for f in findings:
        key = (f.capability, f.file, f.line, f.symbol)
        if key not in dedup:
            dedup[key] = f
    unique_findings = list(dedup.values())

    counts: Dict[str, int] = {}
    max_sev = 0
    for f in unique_findings:
        counts[f.capability] = counts.get(f.capability, 0) + 1
        if f.severity > max_sev:
            max_sev = f.severity
    caps = sorted(counts.keys(), key=lambda c: (-CAPABILITY_SEVERITY.get(c, 0), c))
    ordered = sorted(unique_findings, key=lambda x: (-x.severity, x.file, x.line, x.symbol))
    return ScanResult(
        target=_sanitize_surrogates(target),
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
        record_anomalies=sorted(set(record_anomalies or [])),
        code_files=sorted(code_files or set()),
    )


def _inspect_member(
    relpath: str,
    data: bytes,
    file_hashes: Dict[str, str],
    findings: List[Finding],
    warnings: List[str],
    code_files: Optional[Set[str]] = None,
) -> int:
    file_hashes[relpath] = _sha256_bytes(data)
    low = relpath.lower()
    base = os.path.basename(low)

    if base == "pyproject.toml":
        findings.extend(_scan_pyproject_toml(relpath, data))
        return 0
    if low.endswith(".pth"):
        if code_files is not None:
            code_files.add(relpath)
        pth_f, pth_w = _scan_pth_bytes(relpath, data)
        findings.extend(pth_f)
        warnings.extend(pth_w)
        return 0
    if low.endswith(BYTECODE_SUFFIXES):
        if code_files is not None:
            code_files.add(relpath)
        findings.append(
            Finding(
                capability="opaque_or_unscanned",
                severity=CAPABILITY_SEVERITY["opaque_or_unscanned"],
                file=relpath,
                line=1,
                symbol=os.path.splitext(low)[1],
                detail="compiled Python bytecode (.pyc/.pyo) bypasses source AST inspection (fail-closed)",
                obfuscated=True,
            )
        )
        return 0
    if low.endswith(NATIVE_SUFFIXES):
        if code_files is not None:
            code_files.add(relpath)
        ext = os.path.splitext(low)[1]
        fmt, sym_pairs = scan_native_binary_symbols(data)
        findings.append(
            Finding(
                capability="native_or_hook",
                severity=CAPABILITY_SEVERITY["native_or_hook"],
                file=relpath,
                line=1,
                symbol=ext,
                detail=f"compiled native binary extension ({fmt}) inside package",
            )
        )
        for cap, sym in sym_pairs:
            findings.append(
                Finding(
                    capability=cap,
                    severity=CAPABILITY_SEVERITY[cap],
                    file=relpath,
                    line=1,
                    symbol=f"native_symbol:{fmt}:{sym}",
                    detail=f"native {fmt} binary imports/exports {cap} symbol {sym}",
                    obfuscated=True,
                )
            )
        return 0
    if low.endswith(NATIVE_SOURCE_SUFFIXES):
        ext = os.path.splitext(low)[1]
        findings.append(
            Finding(
                capability="native_or_hook",
                severity=CAPABILITY_SEVERITY["native_or_hook"],
                file=relpath,
                line=1,
                symbol=ext,
                detail="native C/C++/Cython/Rust extension source file",
            )
        )
        for cap, sym in scan_native_source_symbols(data):
            findings.append(
                Finding(
                    capability=cap,
                    severity=CAPABILITY_SEVERITY[cap],
                    file=relpath,
                    line=1,
                    symbol=f"native_src_symbol:{sym}",
                    detail=f"native extension source invokes {cap} symbol {sym}",
                )
            )
        return 0
    if low.endswith(NESTED_ARCHIVE_SUFFIXES):
        if code_files is not None:
            code_files.add(relpath)
        findings.append(
            Finding(
                capability="opaque_or_unscanned",
                severity=CAPABILITY_SEVERITY["opaque_or_unscanned"],
                file=relpath,
                line=1,
                symbol="nested_archive",
                detail="nested archive inside package is not recursively trusted (fail-closed)",
                obfuscated=True,
            )
        )
        return 0
    if low.endswith(".py") or _has_python_shebang(data):
        if code_files is not None:
            code_files.add(relpath)
        f_list, w_list = scan_python_source(data, filename=relpath)
        findings.extend(f_list)
        warnings.extend(w_list)
        return 1
    if _is_data_script(relpath):
        if code_files is not None:
            code_files.add(relpath)
        findings.append(
            Finding(
                capability="opaque_or_unscanned",
                severity=CAPABILITY_SEVERITY["opaque_or_unscanned"],
                file=relpath,
                line=1,
                symbol="data_script",
                detail="non-Python executable script installed via .data/scripts (fail-closed)",
                obfuscated=True,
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
    code_files: Optional[Set[str]] = None,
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
        if code_files is not None:
            code_files.add(relpath)
        findings.append(
            Finding(
                capability="opaque_or_unscanned",
                severity=CAPABILITY_SEVERITY["opaque_or_unscanned"],
                file=relpath,
                line=1,
                symbol="oversized_member",
                detail=f"code-bearing member ({consumed} bytes) exceeds 2 MiB AST cap (hashed & fail-closed)",
                obfuscated=True,
            )
        )
    return consumed


def _verify_wheel_record(
    target_label: str,
    record_blobs: Dict[str, bytes],
    file_hashes: Dict[str, str],
    member_sizes: Dict[str, int],
    member_raw_bytes: Dict[str, bytes],
    findings: List[Finding],
    strict_record: bool,
) -> List[str]:
    """Verify PEP 427 `.dist-info/RECORD` completeness, byte sizes, and SHA-256/384/512 digests."""
    anomalies: List[str] = []

    def flag_record(file_ref: str, lineno: int, sym: str, anomaly_tag: str, detail: str) -> None:
        anomalies.append(anomaly_tag)
        findings.append(
            Finding(
                capability="opaque_or_unscanned",
                severity=CAPABILITY_SEVERITY["opaque_or_unscanned"],
                file=file_ref,
                line=lineno,
                symbol=sym,
                detail=detail,
                obfuscated=True,
            )
        )

    rec_paths = sorted(record_blobs.keys())
    if len(rec_paths) > 1:
        flag_record(
            rec_paths[1],
            1,
            "multiple_record_files",
            f"multiple_record_files:{','.join(rec_paths)}",
            "multiple .dist-info/RECORD manifests inside single wheel (fail-closed)",
        )
        return anomalies

    if not rec_paths:
        if strict_record:
            flag_record(
                target_label,
                1,
                "record_missing",
                "missing_record_file",
                "wheel archive lacks a .dist-info/RECORD manifest under strict mode (fail-closed)",
            )
        return anomalies

    rec_path = rec_paths[0]
    raw_rec = record_blobs[rec_path]
    if not raw_rec.strip():
        if strict_record:
            flag_record(
                rec_path,
                1,
                "record_empty",
                f"empty_record_file:{rec_path}",
                ".dist-info/RECORD manifest is empty under strict mode (fail-closed)",
            )
        return anomalies

    recorded: Dict[str, Tuple[str, str, int]] = {}
    reader = csv.reader(io.StringIO(raw_rec.decode("utf-8", errors="replace")))
    for row_idx, row in enumerate(reader, 1):
        if not row or all(not c.strip() for c in row):
            continue
        if len(row) != 3:
            flag_record(
                rec_path,
                row_idx,
                "record_malformed_row",
                f"malformed_record_row:{row_idx}",
                f"malformed CSV row {row_idx} in {rec_path} (expected 3 columns)",
            )
            continue
        raw_entry_col = row[0].strip()
        try:
            norm_entry = _normalize_relpath(raw_entry_col)
        except ValueError:
            flag_record(
                rec_path,
                row_idx,
                "record_unsafe_path",
                f"unsafe_record_entry:{row_idx}",
                f"unsafe path inside {rec_path} row {row_idx}",
            )
            continue
        if norm_entry in recorded:
            flag_record(
                rec_path,
                row_idx,
                "record_duplicate_entry",
                f"duplicate_record_entry:{norm_entry}",
                f"duplicate RECORD entry for {norm_entry} (fail-closed)",
            )
            continue
        recorded[norm_entry] = (row[1].strip(), row[2].strip(), row_idx)

    exempt_members = {rec_path, f"{rec_path}.jws", f"{rec_path}.p7s"}
    for member_path in sorted(file_hashes.keys()):
        if member_path in exempt_members:
            continue
        if member_path not in recorded:
            flag_record(
                member_path,
                1,
                "record_unlisted_member",
                f"unlisted_in_record:{member_path}",
                f"wheel archive member {member_path} is unlisted in {rec_path} (smuggled file; fail-closed)",
            )

    for entry_path, (hash_spec, size_spec, row_idx) in sorted(recorded.items()):
        if entry_path in exempt_members:
            continue
        if entry_path not in file_hashes:
            flag_record(
                rec_path,
                row_idx,
                "record_missing_member",
                f"missing_recorded_file:{entry_path}",
                f"file {entry_path} listed in {rec_path} is absent from wheel archive (fail-closed)",
            )
            continue

        actual_size = member_sizes.get(entry_path, -1)
        if size_spec:
            try:
                expected_size = int(size_spec)
            except ValueError:
                expected_size = -2
            if expected_size != actual_size:
                flag_record(
                    entry_path,
                    1,
                    "record_size_mismatch",
                    f"size_mismatch:{entry_path}",
                    f"RECORD size mismatch for {entry_path}: declared {size_spec}, actual {actual_size}",
                )
        elif _is_code_bearing_path(entry_path):
            flag_record(
                entry_path,
                1,
                "record_missing_size",
                f"missing_size:{entry_path}",
                f"code-bearing member {entry_path} omits byte size in {rec_path}",
            )

        if not hash_spec:
            flag_record(
                entry_path,
                1,
                "record_missing_digest",
                f"missing_digest:{entry_path}",
                f"wheel member {entry_path} omits hash digest in {rec_path} (fail-closed)",
            )
            continue

        if "=" not in hash_spec:
            flag_record(
                entry_path,
                1,
                "record_malformed_digest",
                f"malformed_digest:{entry_path}",
                f"invalid hash specification for {entry_path} in {rec_path}",
            )
            continue

        alg, declared_val = hash_spec.split("=", 1)
        alg_low = alg.lower()
        if alg_low == "sha256":
            hex_digest = file_hashes[entry_path]
            raw_digest = bytes.fromhex(hex_digest)
            b64_nopad = base64.urlsafe_b64encode(raw_digest).rstrip(b"=").decode("ascii")
            if declared_val not in (b64_nopad, hex_digest, hex_digest.upper()):
                flag_record(
                    entry_path,
                    1,
                    "record_digest_mismatch",
                    f"digest_mismatch:{entry_path}",
                    f"SHA-256 mismatch against {rec_path} for {entry_path} (tampered wheel member)",
                )
        elif alg_low in ("sha384", "sha512") and entry_path in member_raw_bytes:
            h_obj = hashlib.new(alg_low, member_raw_bytes[entry_path])
            b64_nopad = base64.urlsafe_b64encode(h_obj.digest()).rstrip(b"=").decode("ascii")
            hex_d = h_obj.hexdigest()
            if declared_val not in (b64_nopad, hex_d, hex_d.upper()):
                flag_record(
                    entry_path,
                    1,
                    "record_digest_mismatch",
                    f"digest_mismatch:{entry_path}",
                    f"{alg_low.upper()} mismatch against {rec_path} for {entry_path}",
                )
        else:
            flag_record(
                entry_path,
                1,
                "record_weak_or_unverifiable_hash",
                f"weak_or_unverifiable_hash:{entry_path}:{alg_low}",
                f"unsupported or weak RECORD hash algorithm {alg_low} for {entry_path} (fail-closed)",
            )

    return anomalies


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


def scan_wheel_bytes(
    wheel_bytes: bytes,
    target_label: str = "package.whl",
    *,
    strict_record: bool = False,
) -> ScanResult:
    """Safely scan a Python .whl (ZIP) archive from bytes with zip-bomb, duplicate-shadow, and RECORD guards."""
    file_hashes: Dict[str, str] = {}
    member_sizes: Dict[str, int] = {}
    member_raw_bytes: Dict[str, bytes] = {}
    record_blobs: Dict[str, bytes] = {}
    findings: List[Finding] = []
    warnings: List[str] = []
    pre_anomalies: List[str] = []
    code_files: Set[str] = set()
    seen_raw_names: Set[str] = set()
    seen_norm_paths: Set[str] = set()
    dup_counts: Dict[str, int] = {}
    py_count = 0
    total_bytes = 0

    with zipfile.ZipFile(io.BytesIO(wheel_bytes), "r") as zf:
        infos = zf.infolist()
        if len(infos) > MAX_ARCHIVE_FILES:
            raise ValueError(f"ARCHIVE_FILE_LIMIT_EXCEEDED:{len(infos)}")
        for info in infos:
            rel = _normalize_relpath(info.filename)
            if info.is_dir():
                continue
            if not rel:
                pre_anomalies.append("empty_wheel_member_name")
                findings.append(
                    Finding(
                        capability="opaque_or_unscanned",
                        severity=CAPABILITY_SEVERITY["opaque_or_unscanned"],
                        file=target_label,
                        line=1,
                        symbol="noncanonical_wheel_path",
                        detail="empty or root-only member name inside wheel archive (fail-closed)",
                        obfuscated=True,
                    )
                )
                continue

            # Detect non-canonical paths (`\`, leading `/` or `./`, `//`, `/./`)
            if "\\" in info.filename or info.filename.startswith(("/", "./")) or info.filename != rel:
                pre_anomalies.append(f"noncanonical_wheel_path:{rel}")
                findings.append(
                    Finding(
                        capability="opaque_or_unscanned",
                        severity=CAPABILITY_SEVERITY["opaque_or_unscanned"],
                        file=rel,
                        line=1,
                        symbol="noncanonical_wheel_path",
                        detail=f"non-canonical member path {info.filename!r} in wheel archive (fail-closed)",
                        obfuscated=True,
                    )
                )

            is_dup = (info.filename in seen_raw_names) or (rel in seen_norm_paths)
            seen_raw_names.add(info.filename)
            seen_norm_paths.add(rel)

            remaining = MAX_UNCOMPRESSED_BYTES - total_bytes
            if remaining < 0:
                raise ValueError("ARCHIVE_SIZE_LIMIT_EXCEEDED")

            if is_dup:
                dup_idx = dup_counts.get(rel, 0) + 1
                dup_counts[rel] = dup_idx
                shadow_rel = f"__dup{dup_idx}__/{rel}"
                pre_anomalies.append(f"duplicate_archive_member:{rel}")
                warnings.append(f"DUPLICATE_MEMBER:{rel}")
                findings.append(
                    Finding(
                        capability="opaque_or_unscanned",
                        severity=CAPABILITY_SEVERITY["opaque_or_unscanned"],
                        file=rel,
                        line=1,
                        symbol="duplicate_archive_member",
                        detail=f"duplicate wheel archive entry for {rel} (shadowing attack; fail-closed)",
                        obfuscated=True,
                    )
                )
                # Scan duplicate entry for hidden capabilities WITHOUT overwriting primary hashes/RECORD!
                mode_dup = (info.external_attr >> 16) & 0xFFFF
                if stat.S_ISLNK(mode_dup):
                    _ = zf.read(info)[:MAX_MEMBER_NAME_BYTES]
                    continue
                dup_hashes: Dict[str, str] = {}
                with zf.open(info, "r") as zstream:
                    data_dup = zstream.read(MAX_SINGLE_FILE_BYTES + 1)
                    if len(data_dup) > MAX_SINGLE_FILE_BYTES:
                        consumed_dup = _stream_hash_oversized(
                            zstream, shadow_rel, data_dup, remaining, dup_hashes, findings, warnings, code_files
                        )
                        total_bytes += consumed_dup
                        continue
                    total_bytes += len(data_dup)
                    if total_bytes > MAX_UNCOMPRESSED_BYTES:
                        raise ValueError("ARCHIVE_SIZE_LIMIT_EXCEEDED")
                    if rel.endswith(".dist-info/RECORD"):
                        record_blobs[shadow_rel] = data_dup
                    py_count += _inspect_member(shadow_rel, data_dup, dup_hashes, findings, warnings, code_files)
                continue

            mode = (info.external_attr >> 16) & 0xFFFF
            if stat.S_ISLNK(mode):
                link_data = zf.read(info)[:MAX_MEMBER_NAME_BYTES]
                file_hashes[rel] = _sha256_bytes(b"SYMLINK:" + link_data)
                member_sizes[rel] = len(link_data)
                findings.append(
                    Finding(
                        capability="opaque_or_unscanned",
                        severity=CAPABILITY_SEVERITY["opaque_or_unscanned"],
                        file=rel,
                        line=1,
                        symbol="archive_symlink",
                        detail="symlink entry inside wheel archive (fail-closed)",
                        obfuscated=True,
                    )
                )
                continue

            with zf.open(info, "r") as zstream:
                data = zstream.read(MAX_SINGLE_FILE_BYTES + 1)
                if len(data) > MAX_SINGLE_FILE_BYTES:
                    consumed = _stream_hash_oversized(
                        zstream, rel, data, remaining, file_hashes, findings, warnings, code_files
                    )
                    member_sizes[rel] = consumed
                    total_bytes += consumed
                    continue
                total_bytes += len(data)
                if total_bytes > MAX_UNCOMPRESSED_BYTES:
                    raise ValueError("ARCHIVE_SIZE_LIMIT_EXCEEDED")
                member_sizes[rel] = len(data)
                member_raw_bytes[rel] = data
                if rel.endswith(".dist-info/RECORD"):
                    record_blobs[rel] = data
                py_count += _inspect_member(rel, data, file_hashes, findings, warnings, code_files)

    record_anomalies = pre_anomalies + _verify_wheel_record(
        target_label=target_label,
        record_blobs=record_blobs,
        file_hashes=file_hashes,
        member_sizes=member_sizes,
        member_raw_bytes=member_raw_bytes,
        findings=findings,
        strict_record=strict_record,
    )

    return _finalize_scan(
        target_label,
        "wheel",
        file_hashes,
        py_count,
        findings,
        warnings,
        artifact_sha256=_sha256_bytes(wheel_bytes),
        record_anomalies=record_anomalies,
        code_files=code_files,
    )


def scan_sdist_bytes(sdist_bytes: bytes, target_label: str = "package.tar.gz") -> ScanResult:
    """Safely stream-scan a Python .tar.gz sdist archive with PAX/tar-bomb, duplicate, and symlink guards."""
    file_hashes: Dict[str, str] = {}
    findings: List[Finding] = []
    warnings: List[str] = []
    sdist_anomalies: List[str] = []
    code_files: Set[str] = set()
    seen_raw_names: Set[str] = set()
    seen_norm_paths: Set[str] = set()
    dup_counts: Dict[str, int] = {}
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

            rel = _normalize_relpath(member.name)
            if member.isdir():
                continue

            parts = rel.split("/", 1)
            rel_stripped = parts[1] if len(parts) == 2 else rel
            if not rel_stripped:
                continue

            if "\\" in member.name:
                sdist_anomalies.append(f"noncanonical_sdist_path:{rel_stripped}")
                findings.append(
                    Finding(
                        capability="opaque_or_unscanned",
                        severity=CAPABILITY_SEVERITY["opaque_or_unscanned"],
                        file=rel_stripped,
                        line=1,
                        symbol="noncanonical_archive_path",
                        detail=f"backslash path syntax {member.name!r} inside sdist archive (fail-closed)",
                        obfuscated=True,
                    )
                )

            is_dup = (member.name in seen_raw_names) or (rel_stripped in seen_norm_paths)
            seen_raw_names.add(member.name)
            seen_norm_paths.add(rel_stripped)

            if is_dup:
                dup_idx = dup_counts.get(rel_stripped, 0) + 1
                dup_counts[rel_stripped] = dup_idx
                shadow_rel = f"__dup{dup_idx}__/{rel_stripped}"
                sdist_anomalies.append(f"duplicate_archive_member:{rel_stripped}")
                warnings.append(f"DUPLICATE_MEMBER:{rel_stripped}")
                findings.append(
                    Finding(
                        capability="opaque_or_unscanned",
                        severity=CAPABILITY_SEVERITY["opaque_or_unscanned"],
                        file=rel_stripped,
                        line=1,
                        symbol="duplicate_archive_member",
                        detail=f"duplicate sdist tar entry for {rel_stripped} (shadowing attack; fail-closed)",
                        obfuscated=True,
                    )
                )
                if member.isfile():
                    remaining_dup = MAX_UNCOMPRESSED_BYTES - total_bytes
                    if remaining_dup < 0:
                        raise ValueError("ARCHIVE_SIZE_LIMIT_EXCEEDED")
                    extracted_dup = tf.extractfile(member)
                    if extracted_dup is not None:
                        dup_hashes: Dict[str, str] = {}
                        data_dup = extracted_dup.read(MAX_SINGLE_FILE_BYTES + 1)
                        if len(data_dup) > MAX_SINGLE_FILE_BYTES:
                            consumed_dup = _stream_hash_oversized(
                                extracted_dup, shadow_rel, data_dup, remaining_dup, dup_hashes, findings, warnings, code_files
                            )
                            total_bytes += consumed_dup
                        else:
                            total_bytes += len(data_dup)
                            if total_bytes > MAX_UNCOMPRESSED_BYTES:
                                raise ValueError("ARCHIVE_SIZE_LIMIT_EXCEEDED")
                            py_count += _inspect_member(shadow_rel, data_dup, dup_hashes, findings, warnings, code_files)
                continue

            if member.issym() or member.islnk():
                kind = "symlink" if member.issym() else "hardlink"
                link_target = _sanitize_surrogates(member.linkname or "")
                file_hashes[rel_stripped] = _sha256_bytes(f"{kind.upper()}:{link_target}".encode("utf-8", errors="replace"))
                findings.append(
                    Finding(
                        capability="opaque_or_unscanned",
                        severity=CAPABILITY_SEVERITY["opaque_or_unscanned"],
                        file=rel_stripped,
                        line=1,
                        symbol=f"archive_{kind}",
                        detail=f"{kind} inside sdist pointing to {link_target[:120]} (fail-closed)",
                        obfuscated=True,
                    )
                )
                if _is_code_bearing_path(rel_stripped):
                    code_files.add(rel_stripped)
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
                        obfuscated=True,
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
                    extracted, rel_stripped, data, remaining, file_hashes, findings, warnings, code_files
                )
                total_bytes += consumed
                continue

            total_bytes += len(data)
            if total_bytes > MAX_UNCOMPRESSED_BYTES:
                raise ValueError("ARCHIVE_SIZE_LIMIT_EXCEEDED")
            raw_members[rel_stripped] = data
            py_count += _inspect_member(rel_stripped, data, file_hashes, findings, warnings, code_files)

    for link_path, target_path in deferred_py_links:
        target_data = raw_members.get(target_path)
        if target_data is not None and link_path.lower().endswith(".py"):
            f_list, w_list = scan_python_source(target_data, filename=link_path)
            findings.extend(f_list)
            warnings.extend(w_list)

    return _finalize_scan(
        target_label,
        "sdist",
        file_hashes,
        py_count,
        findings,
        warnings,
        artifact_sha256=_sha256_bytes(sdist_bytes),
        record_anomalies=sdist_anomalies,
        code_files=code_files,
    )


def scan_directory(dir_path: str) -> ScanResult:
    """Safely scan a local Python source directory without executing code or emitting lone UTF-16 surrogates."""
    root = pathlib.Path(dir_path).resolve()
    file_hashes: Dict[str, str] = {}
    findings: List[Finding] = []
    warnings: List[str] = []
    code_files: Set[str] = set()
    py_count = 0
    total_bytes = 0
    file_count = 0

    skip_dirs = {b".git", b"__pycache__", b".venv", b"venv", b"node_modules", b".mypy_cache", b".pytest_cache"}
    root_bytes = os.fsencode(root)
    dir_digest_hasher = hashlib.sha256()

    for cur_root_b, dirs_b, files_b in os.walk(root_bytes):
        dirs_b[:] = sorted(d for d in dirs_b if d not in skip_dirs)
        for fname_b in sorted(files_b):
            fpath_b = os.path.join(cur_root_b, fname_b)
            try:
                st = os.lstat(fpath_b)
            except OSError:
                warnings.append(f"SKIP_UNSTATTABLE:{fname_b.decode('utf-8', errors='replace')}")
                continue

            raw_rel_b = os.path.relpath(fpath_b, root_bytes).replace(b"\\", b"/")
            had_invalid_utf8 = False
            try:
                decoded_rel = raw_rel_b.decode("utf-8")
            except UnicodeDecodeError:
                had_invalid_utf8 = True
                decoded_rel = raw_rel_b.decode("utf-8", errors="replace")

            rel = _normalize_relpath(decoded_rel)
            if rel in file_hashes:
                rel = f"__nonutf8_{file_count}__/{rel}"
            if had_invalid_utf8:
                warnings.append(f"NON_UTF8_FILENAME:{rel}")
                findings.append(
                    Finding(
                        capability="opaque_or_unscanned",
                        severity=CAPABILITY_SEVERITY["opaque_or_unscanned"],
                        file=rel,
                        line=1,
                        symbol="non_utf8_filename",
                        detail="source directory contains filename with non-UTF-8 byte sequence (fail-closed)",
                        obfuscated=True,
                    )
                )

            if stat.S_ISLNK(st.st_mode):
                warnings.append(f"SKIP_SYMLINK:{rel}")
                if _is_code_bearing_path(rel):
                    code_files.add(rel)
                    findings.append(
                        Finding(
                            capability="opaque_or_unscanned",
                            severity=CAPABILITY_SEVERITY["opaque_or_unscanned"],
                            file=rel,
                            line=1,
                            symbol="dir_symlink",
                            detail="symlink to code-bearing path inside source directory (fail-closed)",
                            obfuscated=True,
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
            with open(fpath_b, "rb") as fh:
                data = fh.read(MAX_SINGLE_FILE_BYTES + 1)
                if len(data) > MAX_SINGLE_FILE_BYTES:
                    consumed = _stream_hash_oversized(
                        fh, rel, data, remaining, file_hashes, findings, warnings, code_files
                    )
                    total_bytes += consumed
                    dir_digest_hasher.update(f"{rel}:{file_hashes[rel]}\n".encode("utf-8"))
                    continue
            total_bytes += len(data)
            if total_bytes > MAX_UNCOMPRESSED_BYTES:
                raise ValueError("DIRECTORY_SIZE_LIMIT_EXCEEDED")
            py_count += _inspect_member(rel, data, file_hashes, findings, warnings, code_files)
            dir_digest_hasher.update(f"{rel}:{file_hashes[rel]}\n".encode("utf-8"))

    safe_root_label = root_bytes.decode("utf-8", errors="replace")
    return _finalize_scan(
        safe_root_label,
        "directory",
        file_hashes,
        py_count,
        findings,
        warnings,
        artifact_sha256=dir_digest_hasher.hexdigest(),
        code_files=code_files,
    )


def scan_path(path: str, *, strict_record: bool = False) -> ScanResult:
    """Scan a .whl file, .tar.gz/.tgz sdist, single .py file, native binary, or directory."""
    p = pathlib.Path(path)
    if not p.exists():
        raise FileNotFoundError(f"TARGET_NOT_FOUND:{_sanitize_surrogates(path)}")
    if p.is_dir():
        return scan_directory(str(p))
    st = p.lstat()
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"NON_REGULAR_TARGET:{_sanitize_surrogates(path)}")
    safe_name = _sanitize_surrogates(p.name)
    low = safe_name.lower()
    if low.endswith(".whl") or low.endswith(".zip"):
        return scan_wheel_bytes(p.read_bytes(), target_label=safe_name, strict_record=strict_record)
    if low.endswith(".tar.gz") or low.endswith(".tgz"):
        return scan_sdist_bytes(p.read_bytes(), target_label=safe_name)
    if low.endswith(".py") or low.endswith(NATIVE_SUFFIXES) or low.endswith(".pth"):
        data = p.read_bytes()
        file_hashes: Dict[str, str] = {}
        findings: List[Finding] = []
        warnings: List[str] = []
        code_files: Set[str] = set()
        if len(data) > MAX_SINGLE_FILE_BYTES:
            file_hashes[safe_name] = _sha256_bytes(data)
            code_files.add(safe_name)
            warnings.append(f"OVERSIZED_MEMBER_FAIL_CLOSED:{safe_name}")
            findings.append(
                Finding(
                    capability="opaque_or_unscanned",
                    severity=CAPABILITY_SEVERITY["opaque_or_unscanned"],
                    file=safe_name,
                    line=1,
                    symbol="oversized_member",
                    detail="Target file exceeds 2 MiB static inspection cap (fail-closed)",
                    obfuscated=True,
                )
            )
            py_count = 1 if low.endswith(".py") else 0
        else:
            py_count = _inspect_member(safe_name, data, file_hashes, findings, warnings, code_files)
        return _finalize_scan(
            safe_name,
            "file",
            file_hashes,
            py_count,
            findings,
            warnings,
            artifact_sha256=_sha256_bytes(data),
            code_files=code_files,
        )
    raise ValueError(f"UNSUPPORTED_TARGET:{_sanitize_surrogates(path)}")
