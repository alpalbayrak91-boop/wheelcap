# SPDX-License-Identifier: MIT
"""Bounded static AST constant-folding and de-obfuscation resolver (zero eval).

Resolves up to MAX_FOLD_DEPTH (12) nested layers and MAX_FOLD_STEPS (2048) total AST steps:
- String/bytes concatenation (a + b, f-strings)
- "".join([...]), tuple joins, constant comprehensions, and map(chr, [...])
- chr(...) over integer literals and bounded integer bit-ops (+, -, ^, |, &, <<, >>)
- bytes.fromhex(...), bytearray.fromhex(...), binascii.unhexlify(...)
- base64.b64decode(...), urlsafe_b64decode(...), b32decode(...), a85decode(...), binascii.a2b_base64(...)
- Constant slice reversals [::-1] and bounded slices [start:stop:step]
- codecs.decode(..., "rot_13") / codecs.encode(..., "rot_13")
- String/bytes methods (.decode, .encode, .lower, .upper, .strip, .replace) with pre-allocation bounds
- Unambiguous single-assignment constant variable bindings
"""

from __future__ import annotations

import ast
import base64
import binascii
import codecs
from typing import Dict, List, Optional, Tuple

MAX_FOLD_DEPTH = 12
MAX_FOLD_STEPS = 2048
MAX_SYMTAB_STEPS = 8192
MAX_FOLDED_STR_LEN = 4096
MAX_JOIN_ELEMENTS = 256
MAX_INT_MAGNITUDE = 1 << 24
MAX_AST_DEPTH = 256
MAX_ATTR_CHAIN_DEPTH = 128
MAX_AST_NODES = 250_000


def iter_ast_bounded(
    root: ast.AST,
    max_ast_depth: int = MAX_AST_DEPTH,
    max_attr_chain: int = MAX_ATTR_CHAIN_DEPTH,
    max_nodes: int = MAX_AST_NODES,
) -> Tuple[List[ast.AST], Optional[str]]:
    """Iteratively traverse an AST on an explicit stack without Python call-stack recursion.

    Returns (visited_nodes, violation_reason) where violation_reason is None when
    structural AST depth, attribute-chain depth, and node count remain within bounds.
    Linear if/elif chains do not inflate structural nesting depth.
    """
    nodes: List[ast.AST] = []
    violation: Optional[str] = None
    init_attr = 1 if isinstance(root, ast.Attribute) else 0
    stack: List[Tuple[ast.AST, int, int]] = [(root, 1, init_attr)]

    while stack:
        node, struct_depth, attr_depth = stack.pop()
        if attr_depth > max_attr_chain:
            if violation is None:
                violation = "attr_chain_depth"
            continue
        if struct_depth > max_ast_depth:
            if violation is None:
                violation = "ast_depth"
            continue
        nodes.append(node)
        if len(nodes) >= max_nodes:
            if violation is None:
                violation = "ast_node_budget"
            break

        elif_child: Optional[ast.AST] = None
        if isinstance(node, ast.If) and len(node.orelse) == 1 and isinstance(node.orelse[0], ast.If):
            elif_child = node.orelse[0]

        children = list(ast.iter_child_nodes(node))
        for child in reversed(children):
            next_struct = struct_depth if (child is elif_child) else (struct_depth + 1)
            if isinstance(child, ast.Attribute):
                next_attr = (attr_depth + 1) if isinstance(node, ast.Attribute) else 1
            else:
                next_attr = 0
            stack.append((child, next_struct, next_attr))

    return nodes, violation


def _resolve_call_name(func: ast.AST, aliases: Optional[Dict[str, str]] = None) -> str:
    """Iteratively resolve a call target AST node to a dotted string respecting import aliases."""
    parts: List[str] = []
    cur: ast.AST = func
    steps = 0
    while isinstance(cur, ast.Attribute):
        steps += 1
        if steps > 32:
            return ""
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
        parts.reverse()
        if aliases and parts[0] in aliases:
            mapped = aliases[parts[0]]
            return ".".join([mapped] + parts[1:]) if len(parts) > 1 else mapped
        return ".".join(parts)
    return ""


def fold_ast_int(
    node: Optional[ast.AST],
    int_env: Optional[Dict[str, int]] = None,
    depth: int = 0,
    budget: Optional[List[int]] = None,
) -> Optional[int]:
    """Safely evaluate constant integer expressions iteratively on an explicit stack without eval."""
    if budget is None:
        budget = [MAX_FOLD_STEPS]
    if node is None:
        budget[0] -= 1
        return None

    work: List[Tuple[ast.AST, int, bool]] = [(node, depth, False)]
    vals: List[Optional[int]] = []

    while work:
        cur, cur_d, expanded = work.pop()
        if not expanded:
            budget[0] -= 1
            if cur_d > MAX_FOLD_DEPTH or budget[0] <= 0:
                vals.append(None)
                continue
            if isinstance(cur, ast.Constant) and isinstance(cur.value, int) and not isinstance(cur.value, bool):
                vals.append(int(cur.value) if abs(cur.value) <= MAX_INT_MAGNITUDE else None)
                continue
            if isinstance(cur, ast.Name) and int_env and cur.id in int_env:
                vals.append(int_env[cur.id])
                continue
            if (
                isinstance(cur, ast.Call)
                and isinstance(cur.func, ast.Name)
                and cur.func.id == "ord"
                and len(cur.args) == 1
                and isinstance(cur.args[0], ast.Constant)
                and isinstance(cur.args[0].value, str)
                and len(cur.args[0].value) == 1
            ):
                vals.append(ord(cur.args[0].value))
                continue
            if isinstance(cur, ast.UnaryOp) and isinstance(cur.op, (ast.USub, ast.UAdd, ast.Invert)):
                work.append((cur, cur_d, True))
                work.append((cur.operand, cur_d + 1, False))
                continue
            if isinstance(cur, ast.BinOp):
                work.append((cur, cur_d, True))
                work.append((cur.right, cur_d + 1, False))
                work.append((cur.left, cur_d + 1, False))
                continue
            vals.append(None)
        else:
            if isinstance(cur, ast.UnaryOp):
                operand = vals.pop()
                if operand is None:
                    vals.append(None)
                elif isinstance(cur.op, ast.USub):
                    out_u = -operand
                    vals.append(out_u if abs(out_u) <= MAX_INT_MAGNITUDE else None)
                elif isinstance(cur.op, ast.UAdd):
                    vals.append(operand)
                elif isinstance(cur.op, ast.Invert):
                    out_i = ~operand
                    vals.append(out_i if abs(out_i) <= MAX_INT_MAGNITUDE else None)
                else:
                    vals.append(None)
            elif isinstance(cur, ast.BinOp):
                right = vals.pop()
                left = vals.pop()
                if left is None or right is None:
                    vals.append(None)
                    continue
                val: Optional[int] = None
                if isinstance(cur.op, ast.Add):
                    val = left + right
                elif isinstance(cur.op, ast.Sub):
                    val = left - right
                elif isinstance(cur.op, ast.Mult) and abs(left) <= 4096 and abs(right) <= 4096:
                    val = left * right
                elif isinstance(cur.op, ast.BitXor):
                    val = left ^ right
                elif isinstance(cur.op, ast.BitOr):
                    val = left | right
                elif isinstance(cur.op, ast.BitAnd):
                    val = left & right
                elif isinstance(cur.op, ast.LShift) and 0 <= right <= 16:
                    val = left << right
                elif isinstance(cur.op, ast.RShift) and 0 <= right <= 16:
                    val = left >> right
                elif isinstance(cur.op, ast.FloorDiv) and right != 0:
                    val = left // right
                elif isinstance(cur.op, ast.Mod) and right != 0:
                    val = left % right
                vals.append(val if (val is not None and abs(val) <= MAX_INT_MAGNITUDE) else None)

    return vals[-1] if vals else None


def _cap_str(val: Optional[str]) -> Optional[str]:
    if val is None or len(val) > MAX_FOLDED_STR_LEN:
        return None
    return val


def fold_ast_string(
    node: Optional[ast.AST],
    symtab: Optional[Dict[str, Tuple[str, bool]]] = None,
    aliases: Optional[Dict[str, str]] = None,
    int_env: Optional[Dict[str, int]] = None,
    depth: int = 0,
    budget: Optional[List[int]] = None,
) -> Tuple[Optional[str], bool]:
    """Bounded static constant-folder returning (resolved_string, is_obfuscated)."""
    if budget is None:
        budget = [MAX_FOLD_STEPS]
    budget[0] -= 1
    if node is None or depth > MAX_FOLD_DEPTH or budget[0] <= 0:
        return None, False

    if isinstance(node, ast.Constant):
        if isinstance(node.value, str):
            return _cap_str(node.value), False
        if isinstance(node.value, bytes):
            if len(node.value) > MAX_FOLDED_STR_LEN * 4:
                return None, False
            decoded = node.value.decode("utf-8", errors="ignore")
            return _cap_str(decoded), False
        return None, False

    if isinstance(node, ast.Name):
        if symtab and node.id in symtab:
            resolved, _ = symtab[node.id]
            return _cap_str(resolved), True
        return None, False

    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, _ = fold_ast_string(node.left, symtab, aliases, int_env, depth + 1, budget)
        if left is None or budget[0] <= 0:
            return None, False
        right, _ = fold_ast_string(node.right, symtab, aliases, int_env, depth + 1, budget)
        if right is not None and len(left) + len(right) <= MAX_FOLDED_STR_LEN:
            return left + right, True
        return None, False

    if isinstance(node, ast.JoinedStr):
        if len(node.values) > MAX_JOIN_ELEMENTS:
            return None, False
        pieces: List[str] = []
        total_len = 0
        obf = False
        for val_node in node.values:
            budget[0] -= 1
            if budget[0] <= 0:
                return None, False
            if isinstance(val_node, ast.Constant) and isinstance(val_node.value, str):
                part = val_node.value
            elif isinstance(val_node, ast.FormattedValue) and val_node.format_spec is None:
                part_opt, _ = fold_ast_string(val_node.value, symtab, aliases, int_env, depth + 1, budget)
                if part_opt is None:
                    return None, False
                part = part_opt
                obf = True
            else:
                return None, False
            total_len += len(part)
            if total_len > MAX_FOLDED_STR_LEN:
                return None, False
            pieces.append(part)
        joined = "".join(pieces)
        return _cap_str(joined), (obf or len(node.values) > 1)

    if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Slice):
        base, _ = fold_ast_string(node.value, symtab, aliases, int_env, depth + 1, budget)
        if base is None or budget[0] <= 0:
            return None, False
        sl = node.slice
        lower = fold_ast_int(sl.lower, int_env, depth + 1, budget) if sl.lower is not None else None
        upper = fold_ast_int(sl.upper, int_env, depth + 1, budget) if sl.upper is not None else None
        step = fold_ast_int(sl.step, int_env, depth + 1, budget) if sl.step is not None else None
        if (sl.lower is not None and lower is None) or (sl.upper is not None and upper is None) or (sl.step is not None and step is None):
            return None, False
        if step == 0:
            return None, False
        return _cap_str(base[slice(lower, upper, step)]), True

    if isinstance(node, ast.Call):
        call_name = _resolve_call_name(node.func, aliases)

        # chr(int_expr)
        if call_name in ("chr", "builtins.chr") and len(node.args) == 1 and not node.keywords:
            code_pt = fold_ast_int(node.args[0], int_env, depth + 1, budget)
            if code_pt is not None and 0 <= code_pt <= 0x10FFFF:
                try:
                    return chr(code_pt), True
                except ValueError:
                    return None, False
            return None, False

        # bytes([...]) or bytearray([...])
        if call_name in ("bytes", "bytearray", "builtins.bytes", "builtins.bytearray") and len(node.args) == 1:
            seq_arg = node.args[0]
            if isinstance(seq_arg, (ast.List, ast.Tuple)) and len(seq_arg.elts) <= MAX_JOIN_ELEMENTS:
                byte_vals: List[int] = []
                for elt in seq_arg.elts:
                    if budget[0] <= 0:
                        return None, False
                    iv = fold_ast_int(elt, int_env, depth + 1, budget)
                    if iv is None or not (0 <= iv <= 255):
                        return None, False
                    byte_vals.append(iv)
                return _cap_str(bytes(byte_vals).decode("utf-8", errors="ignore")), True

        # bytes.fromhex / bytearray.fromhex / binascii.unhexlify
        if (
            call_name in ("bytes.fromhex", "bytearray.fromhex", "binascii.unhexlify", "binascii.a2b_hex")
            or (isinstance(node.func, ast.Attribute) and node.func.attr in ("fromhex", "unhexlify", "a2b_hex"))
        ) and len(node.args) == 1:
            hex_str, _ = fold_ast_string(node.args[0], symtab, aliases, int_env, depth + 1, budget)
            if hex_str is not None:
                try:
                    raw = bytes.fromhex(hex_str.strip())
                    return _cap_str(raw.decode("utf-8", errors="ignore")), True
                except ValueError:
                    return None, False

        # base64 family decodes
        is_b64_attr = isinstance(node.func, ast.Attribute) and node.func.attr in (
            "b64decode",
            "urlsafe_b64decode",
            "standard_b64decode",
            "b32decode",
            "a85decode",
            "b85decode",
            "a2b_base64",
        )
        if (
            call_name.startswith("base64.")
            or call_name in ("b64decode", "urlsafe_b64decode", "b32decode", "a85decode", "b85decode", "binascii.a2b_base64")
            or is_b64_attr
        ) and len(node.args) >= 1:
            fn_tail = call_name.split(".")[-1] if call_name else (node.func.attr if isinstance(node.func, ast.Attribute) else "")
            b64_in, _ = fold_ast_string(node.args[0], symtab, aliases, int_env, depth + 1, budget)
            if b64_in is not None:
                try:
                    raw_in = b64_in.encode("ascii", errors="ignore")
                    if fn_tail == "urlsafe_b64decode":
                        pad = (-len(raw_in)) % 4
                        out_b = base64.urlsafe_b64decode(raw_in + (b"=" * pad))
                    elif fn_tail == "b32decode":
                        out_b = base64.b32decode(raw_in)
                    elif fn_tail == "a85decode":
                        out_b = base64.a85decode(raw_in)
                    elif fn_tail == "b85decode":
                        out_b = base64.b85decode(raw_in)
                    else:
                        pad = (-len(raw_in)) % 4
                        out_b = base64.b64decode(raw_in + (b"=" * pad))
                    return _cap_str(out_b.decode("utf-8", errors="ignore")), True
                except (ValueError, binascii.Error):
                    return None, False

        # codecs.decode / codecs.encode (rot_13 / rot13)
        if (
            call_name in ("codecs.decode", "codecs.encode", "decode", "encode")
            or (isinstance(node.func, ast.Attribute) and node.func.attr in ("decode", "encode"))
        ) and len(node.args) >= 2:
            s_arg, _ = fold_ast_string(node.args[0], symtab, aliases, int_env, depth + 1, budget)
            if s_arg is None or budget[0] <= 0:
                return None, False
            enc_arg, _ = fold_ast_string(node.args[1], symtab, aliases, int_env, depth + 1, budget)
            if enc_arg is not None:
                norm_enc = enc_arg.strip().lower().replace("-", "_")
                if norm_enc in ("rot_13", "rot13"):
                    return _cap_str(codecs.decode(s_arg, "rot_13")), True

        # Method calls on foldable string/bytes receivers: .join, .decode, .encode, .lower, .upper, .strip, .replace
        if isinstance(node.func, ast.Attribute):
            attr = node.func.attr

            if attr == "join" and len(node.args) == 1 and not node.keywords:
                sep, _ = fold_ast_string(node.func.value, symtab, aliases, int_env, depth + 1, budget)
                if sep is None or budget[0] <= 0:
                    return None, False
                parts = _fold_join_iterable(node.args[0], symtab, aliases, int_env, depth + 1, budget)
                if parts is not None:
                    est_join = sum(len(p) for p in parts) + (len(sep) * max(0, len(parts) - 1))
                    if est_join > MAX_FOLDED_STR_LEN:
                        return None, False
                    return _cap_str(sep.join(parts)), True
                return None, False

            recv, recv_obf = fold_ast_string(node.func.value, symtab, aliases, int_env, depth + 1, budget)
            if recv is not None and budget[0] > 0:
                if attr in ("decode", "encode") and len(node.args) <= 2:
                    if len(node.args) >= 1:
                        enc_name, _ = fold_ast_string(node.args[0], symtab, aliases, int_env, depth + 1, budget)
                        if enc_name and enc_name.strip().lower().replace("-", "_") in ("rot_13", "rot13"):
                            return _cap_str(codecs.decode(recv, "rot_13")), True
                    return _cap_str(recv), recv_obf
                if attr == "lower" and not node.args:
                    return _cap_str(recv.lower()), True
                if attr == "upper" and not node.args:
                    return _cap_str(recv.upper()), True
                if attr in ("strip", "lstrip", "rstrip") and len(node.args) <= 1:
                    chars: Optional[str] = None
                    if len(node.args) == 1:
                        chars, _ = fold_ast_string(node.args[0], symtab, aliases, int_env, depth + 1, budget)
                        if chars is None:
                            return None, False
                    fn = getattr(recv, attr)
                    return _cap_str(fn(chars) if chars is not None else fn()), True
                if attr == "replace" and len(node.args) in (2, 3):
                    old_s, _ = fold_ast_string(node.args[0], symtab, aliases, int_env, depth + 1, budget)
                    if old_s is None or budget[0] <= 0:
                        return None, False
                    new_s, _ = fold_ast_string(node.args[1], symtab, aliases, int_env, depth + 1, budget)
                    if new_s is None:
                        return None, False
                    cnt: Optional[int] = None
                    if len(node.args) == 3:
                        cnt = fold_ast_int(node.args[2], int_env, depth + 1, budget)
                        if cnt is None:
                            return None, False
                    # Pre-allocation exact output bound check (prevents O(N^2) / 16 MiB expansion bombs)
                    if cnt is not None and cnt <= 0:
                        return _cap_str(recv), True
                    if old_s == "":
                        reps = (len(recv) + 1) if cnt is None else min(cnt, len(recv) + 1)
                        est_len = len(recv) + reps * len(new_s)
                    else:
                        occ = recv.count(old_s)
                        reps = occ if cnt is None else min(cnt, occ)
                        est_len = len(recv) + reps * (len(new_s) - len(old_s))
                    if est_len > MAX_FOLDED_STR_LEN:
                        return None, False
                    if cnt is not None:
                        return _cap_str(recv.replace(old_s, new_s, cnt)), True
                    return _cap_str(recv.replace(old_s, new_s)), True

    return None, False


def _fold_join_iterable(
    arg: ast.AST,
    symtab: Optional[Dict[str, Tuple[str, bool]]],
    aliases: Optional[Dict[str, str]],
    int_env: Optional[Dict[str, int]],
    depth: int,
    budget: List[int],
) -> Optional[List[str]]:
    """Resolve list/tuple literals, simple chr comprehensions, and map(chr, [...]) inside str.join."""
    budget[0] -= 1
    if depth > MAX_FOLD_DEPTH or budget[0] <= 0:
        return None

    if isinstance(arg, (ast.List, ast.Tuple)):
        if len(arg.elts) > MAX_JOIN_ELEMENTS:
            return None
        out: List[str] = []
        running_chars = 0
        for el in arg.elts:
            if budget[0] <= 0:
                return None
            s, _ = fold_ast_string(el, symtab, aliases, int_env, depth + 1, budget)
            if s is None:
                return None
            running_chars += len(s)
            if running_chars > MAX_FOLDED_STR_LEN:
                return None
            out.append(s)
        return out

    # map(chr, [115, 121, ...])
    if (
        isinstance(arg, ast.Call)
        and isinstance(arg.func, ast.Name)
        and arg.func.id == "map"
        and len(arg.args) == 2
        and isinstance(arg.args[0], ast.Name)
        and arg.args[0].id == "chr"
        and isinstance(arg.args[1], (ast.List, ast.Tuple))
        and len(arg.args[1].elts) <= MAX_JOIN_ELEMENTS
    ):
        mapped: List[str] = []
        for el in arg.args[1].elts:
            if budget[0] <= 0:
                return None
            iv = fold_ast_int(el, int_env, depth + 1, budget)
            if iv is None or not (0 <= iv <= 0x10FFFF):
                return None
            mapped.append(chr(iv))
        return mapped

    # [expr for x in (...)] or (expr for x in [...])
    if isinstance(arg, (ast.ListComp, ast.GeneratorExp)) and len(arg.generators) == 1:
        gen = arg.generators[0]
        if gen.is_async or gen.ifs or not isinstance(gen.target, ast.Name):
            return None
        var_name = gen.target.id
        if isinstance(gen.iter, (ast.List, ast.Tuple)) and len(gen.iter.elts) <= MAX_JOIN_ELEMENTS:
            comp_out: List[str] = []
            running_chars = 0
            base_int_env = dict(int_env) if int_env else {}
            base_symtab = dict(symtab) if symtab else {}
            for item_node in gen.iter.elts:
                budget[0] -= 1
                if budget[0] <= 0:
                    return None
                iv = fold_ast_int(item_node, base_int_env, depth + 1, budget)
                if iv is not None:
                    local_ints = dict(base_int_env)
                    local_ints[var_name] = iv
                    s, _ = fold_ast_string(arg.elt, base_symtab, aliases, local_ints, depth + 1, budget)
                else:
                    sv, _ = fold_ast_string(item_node, base_symtab, aliases, base_int_env, depth + 1, budget)
                    if sv is None:
                        return None
                    local_syms = dict(base_symtab)
                    local_syms[var_name] = (sv, True)
                    s, _ = fold_ast_string(arg.elt, local_syms, aliases, base_int_env, depth + 1, budget)
                if s is None:
                    return None
                running_chars += len(s)
                if running_chars > MAX_FOLDED_STR_LEN:
                    return None
                comp_out.append(s)
            return comp_out

    return None


def build_const_symtab(
    nodes: List[ast.AST],
    aliases: Dict[str, str],
) -> Dict[str, Tuple[str, bool]]:
    """Collect unambiguous constant string assignments across AST nodes without executing code."""
    raw_assigns: Dict[str, Optional[ast.AST]] = {}
    ambiguous: set[str] = set()

    for node in nodes:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            name = node.targets[0].id
            if name in ambiguous:
                continue
            if name in raw_assigns:
                ambiguous.add(name)
                raw_assigns.pop(name, None)
            else:
                raw_assigns[name] = node.value
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
            name = node.target.id
            if name in ambiguous:
                continue
            if name in raw_assigns:
                ambiguous.add(name)
                raw_assigns.pop(name, None)
            else:
                raw_assigns[name] = node.value
        elif isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name):
            name = node.target.id
            ambiguous.add(name)
            raw_assigns.pop(name, None)

    resolved: Dict[str, Tuple[str, bool]] = {}
    file_budget = [MAX_SYMTAB_STEPS]
    for _ in range(2):
        changed = False
        for name, val_node in list(raw_assigns.items()):
            if file_budget[0] <= 0:
                return resolved
            if name in resolved or val_node is None:
                continue
            step_budget = [min(MAX_FOLD_STEPS, file_budget[0])]
            before = step_budget[0]
            s, obf = fold_ast_string(val_node, symtab=resolved, aliases=aliases, depth=1, budget=step_budget)
            file_budget[0] -= (before - step_budget[0])
            if s is not None:
                resolved[name] = (s, obf)
                changed = True
        if not changed:
            break

    return resolved
