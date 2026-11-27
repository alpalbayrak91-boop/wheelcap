# SPDX-License-Identifier: MIT
"""Zero-dependency cross-platform native binary symbol scanner (ELF, PE/COFF, Mach-O).

Parses symbol and string tables using Python's standard `struct` module without invoking
external disassemblers (`nm`, `objdump`, `readelf`) or third-party C libraries, and unions
structured table extraction with bounded null-delimited symbol scanning so stripped ELF
`PT_DYNAMIC`, PE Delay-Load (`DataDirectory[13]`), and Mach-O `LC_DYLD_CHAINED_FIXUPS`
binaries cannot evade native capability detection.
"""

from __future__ import annotations

import re
import struct
from typing import Dict, List, Optional, Set, Tuple

MAX_BINARY_SECTIONS = 1024
MAX_BINARY_SYMBOLS = 16384
MAX_FAT_ARCHES = 8
MAX_SCAN_STRING_BYTES = 2 * 1024 * 1024

# Exact dangerous native symbols mapped to WheelCap capability categories
NATIVE_SYMBOL_CAPABILITIES: Dict[str, str] = {
    # Process execution (POSIX & Win32)
    "system": "process_exec",
    "popen": "process_exec",
    "_popen": "process_exec",
    "_wpopen": "process_exec",
    "execve": "process_exec",
    "execv": "process_exec",
    "execvp": "process_exec",
    "execvpe": "process_exec",
    "execl": "process_exec",
    "execlp": "process_exec",
    "execle": "process_exec",
    "fexecve": "process_exec",
    "posix_spawn": "process_exec",
    "posix_spawnp": "process_exec",
    "WinExec": "process_exec",
    "CreateProcessA": "process_exec",
    "CreateProcessW": "process_exec",
    "CreateProcessAsUserA": "process_exec",
    "CreateProcessAsUserW": "process_exec",
    "ShellExecuteA": "process_exec",
    "ShellExecuteW": "process_exec",
    "ShellExecuteExA": "process_exec",
    "ShellExecuteExW": "process_exec",
    # Network sockets & HTTP transfer (POSIX, libcurl, WinSock, WinInet/URLMon)
    "socket": "network",
    "connect": "network",
    "getaddrinfo": "network",
    "gethostbyname": "network",
    "curl_easy_perform": "network",
    "curl_multi_perform": "network",
    "URLDownloadToFileA": "network",
    "URLDownloadToFileW": "network",
    "WSAStartup": "network",
    "WSAConnect": "network",
    "InternetOpenA": "network",
    "InternetOpenW": "network",
    "InternetOpenUrlA": "network",
    "InternetOpenUrlW": "network",
    "WinHttpOpen": "network",
    "WinHttpConnect": "network",
    # Dynamic loader / FFI symbol resolution
    "dlopen": "deserialization_ffi",
    "dlmopen": "deserialization_ffi",
    "dlsym": "deserialization_ffi",
    "dlvsym": "deserialization_ffi",
    "LoadLibraryA": "deserialization_ffi",
    "LoadLibraryW": "deserialization_ffi",
    "LoadLibraryExA": "deserialization_ffi",
    "LoadLibraryExW": "deserialization_ffi",
    "GetProcAddress": "deserialization_ffi",
}

_IDENT_TOKEN_RE = re.compile(rb"(?<![A-Za-z0-9_])([A-Za-z_][A-Za-z0-9_]{2,63})(?:@[A-Za-z0-9_.]+)?(?![A-Za-z0-9_])")
_C_COMMENT_RE = re.compile(rb"//[^\n]*|/\*[\s\S]*?\*/")
_C_STRING_RE = re.compile(rb'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'')


def detect_binary_format(data: bytes) -> str:
    """Identify ELF, PE, or Mach-O binary format from magic header bytes."""
    if len(data) >= 4:
        if data[:4] == b"\x7fELF":
            return "ELF"
        magic4 = data[:4]
        if magic4 in (
            b"\xfe\xed\xfa\xce",
            b"\xce\xfa\xed\xfe",
            b"\xfe\xed\xfa\xcf",
            b"\xcf\xfa\xed\xfe",
            b"\xca\xfe\xba\xbe",
            b"\xbe\xba\xfe\xca",
        ):
            return "MACHO"
    if len(data) >= 2 and data[:2] == b"MZ":
        return "PE"
    return "BINARY"


def _read_cstring(buf: bytes, offset: int, max_len: int = 128) -> str:
    if offset < 0 or offset >= len(buf):
        return ""
    end = buf.find(b"\x00", offset, min(len(buf), offset + max_len))
    if end == -1:
        end = min(len(buf), offset + max_len)
    raw = buf[offset:end]
    try:
        return raw.decode("ascii")
    except UnicodeDecodeError:
        return ""


def _normalize_sym_name(raw_name: str, is_macho: bool = False) -> str:
    """Normalize versioned ELF symbols (`popen@@GLIBC_2.2.5`) and Mach-O leading underscores (`_popen`)."""
    sym = raw_name.strip()
    if "@" in sym:
        sym = sym.split("@", 1)[0]
    if sym in NATIVE_SYMBOL_CAPABILITIES:
        return sym
    if is_macho and sym.startswith("_") and sym[1:] in NATIVE_SYMBOL_CAPABILITIES:
        return sym[1:]
    return sym


def _parse_elf_symbols(data: bytes) -> Tuple[Set[str], bool]:
    """Extract dynamic and static symbols from 32-bit/64-bit ELF binaries."""
    found: Set[str] = set()
    if len(data) < 52 or data[:4] != b"\x7fELF":
        return found, False

    ei_class = data[4]
    ei_data = data[5]
    if ei_class not in (1, 2) or ei_data not in (1, 2):
        return found, False
    endian = "<" if ei_data == 1 else ">"

    try:
        if ei_class == 2:
            if len(data) < 64:
                return found, False
            e_shoff = struct.unpack_from(endian + "Q", data, 40)[0]
            e_shentsize, e_shnum = struct.unpack_from(endian + "HH", data, 58)
            shdr_min = 64
        else:
            e_shoff = struct.unpack_from(endian + "I", data, 32)[0]
            e_shentsize, e_shnum = struct.unpack_from(endian + "HH", data, 46)
            shdr_min = 40
    except struct.error:
        return found, False

    if (
        e_shoff == 0
        or e_shnum == 0
        or e_shnum > MAX_BINARY_SECTIONS
        or e_shentsize < shdr_min
        or e_shoff + e_shnum * e_shentsize > len(data)
    ):
        return found, False

    sections: List[Tuple[int, int, int, int, int]] = []
    try:
        for i in range(e_shnum):
            base = e_shoff + i * e_shentsize
            if ei_class == 2:
                sh_type = struct.unpack_from(endian + "I", data, base + 4)[0]
                sh_offset, sh_size = struct.unpack_from(endian + "QQ", data, base + 24)
                sh_link = struct.unpack_from(endian + "I", data, base + 40)[0]
                sh_entsize = struct.unpack_from(endian + "Q", data, base + 56)[0]
            else:
                sh_type = struct.unpack_from(endian + "I", data, base + 4)[0]
                sh_offset, sh_size, sh_link = struct.unpack_from(endian + "III", data, base + 16)
                sh_entsize = struct.unpack_from(endian + "I", data, base + 36)[0]
            sections.append((sh_type, sh_offset, sh_size, sh_link, sh_entsize))
    except struct.error:
        return found, False

    parsed_any_symtab = False
    # SHT_SYMTAB = 2, SHT_DYNSYM = 11 (only count actual symbol tables with >= 1 non-null symbol entry)
    for sh_type, sh_offset, sh_size, sh_link, sh_entsize in sections:
        if sh_type in (2, 11) and 0 <= sh_link < len(sections):
            str_type, str_off, str_sz, _, _ = sections[sh_link]
            min_ent = 24 if ei_class == 2 else 16
            step = sh_entsize if sh_entsize >= min_ent else min_ent
            if (
                str_type != 3
                or sh_offset + sh_size > len(data)
                or str_off + str_sz > len(data)
                or step <= 0
            ):
                continue
            strtab = data[str_off : str_off + min(str_sz, MAX_SCAN_STRING_BYTES)]
            count = min(sh_size // step, MAX_BINARY_SYMBOLS)
            if count > 1:
                parsed_any_symtab = True
            for idx in range(count):
                sym_off = sh_offset + idx * step
                if sym_off + 4 > len(data):
                    break
                st_name = struct.unpack_from(endian + "I", data, sym_off)[0]
                if st_name > 0:
                    raw_sym = _read_cstring(strtab, st_name)
                    norm = _normalize_sym_name(raw_sym)
                    if norm in NATIVE_SYMBOL_CAPABILITIES:
                        found.add(norm)

    return found, parsed_any_symtab


def _rva_to_file_offset(rva: int, sections: List[Tuple[int, int, int, int]], data_len: int) -> Optional[int]:
    for va, vsize, raw_ptr, raw_size in sections:
        span = max(vsize, raw_size)
        if va <= rva < va + span:
            off = raw_ptr + (rva - va)
            if 0 <= off < data_len:
                return off
    return None


def _walk_pe_thunk_array(
    data: bytes,
    thunk_rva: int,
    sections: List[Tuple[int, int, int, int]],
    is_pe64: bool,
    found: Set[str],
) -> int:
    thunk_off = _rva_to_file_offset(thunk_rva, sections, len(data)) if thunk_rva > 0 else None
    if thunk_off is None:
        return 0
    ptr_size = 8 if is_pe64 else 4
    ord_flag = (1 << 63) if is_pe64 else (1 << 31)
    fmt = "<Q" if is_pe64 else "<I"
    walked = 0
    for t_idx in range(MAX_BINARY_SYMBOLS):
        toff = thunk_off + t_idx * ptr_size
        if toff + ptr_size > len(data):
            break
        entry = struct.unpack_from(fmt, data, toff)[0]
        if entry == 0:
            break
        walked += 1
        if entry & ord_flag:
            continue
        hint_name_off = _rva_to_file_offset(int(entry & 0x7FFFFFFF), sections, len(data))
        if hint_name_off is not None and hint_name_off + 2 < len(data):
            sym = _read_cstring(data, hint_name_off + 2)
            norm = _normalize_sym_name(sym)
            if norm in NATIVE_SYMBOL_CAPABILITIES:
                found.add(norm)
    return walked


def _parse_pe_symbols(data: bytes) -> Tuple[Set[str], bool]:
    """Extract imported, delay-loaded, and exported symbols from PE32 / PE32+ (.pyd / .dll) binaries."""
    found: Set[str] = set()
    if len(data) < 0x40 or data[:2] != b"MZ":
        return found, False

    try:
        e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    except struct.error:
        return found, False
    if e_lfanew < 0 or e_lfanew + 24 > len(data) or data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        return found, False

    coff_off = e_lfanew + 4
    num_sections = struct.unpack_from("<H", data, coff_off + 2)[0]
    size_opt = struct.unpack_from("<H", data, coff_off + 16)[0]
    if num_sections == 0 or num_sections > MAX_BINARY_SECTIONS:
        return found, False

    opt_off = coff_off + 20
    sec_table_off = opt_off + size_opt
    if opt_off + 2 > len(data) or sec_table_off + num_sections * 40 > len(data):
        return found, False

    opt_magic = struct.unpack_from("<H", data, opt_off)[0]
    if opt_magic == 0x10B:  # PE32
        is_pe64 = False
        dd_count_off = opt_off + 92
        dd_off = opt_off + 96
    elif opt_magic == 0x20B:  # PE32+
        is_pe64 = True
        dd_count_off = opt_off + 108
        dd_off = opt_off + 112
    else:
        return found, False

    sections: List[Tuple[int, int, int, int]] = []
    for i in range(num_sections):
        sb = sec_table_off + i * 40
        vsize, va, raw_size, raw_ptr = struct.unpack_from("<IIII", data, sb + 8)
        sections.append((va, vsize, raw_ptr, raw_size))

    if dd_count_off + 4 > sec_table_off:
        return found, False
    num_rva = min(struct.unpack_from("<I", data, dd_count_off)[0], 16)

    non_null_descriptors = 0
    # Directory 1: Standard Import Table
    if num_rva >= 2 and dd_off + 16 <= sec_table_off:
        imp_rva, _ = struct.unpack_from("<II", data, dd_off + 8)
        imp_off = _rva_to_file_offset(imp_rva, sections, len(data)) if imp_rva > 0 else None
        if imp_off is not None:
            for desc_idx in range(256):
                cur = imp_off + desc_idx * 20
                if cur + 20 > len(data):
                    break
                orig_thunk, _, _, name_rva, first_thunk = struct.unpack_from("<IIIII", data, cur)
                if orig_thunk == 0 and name_rva == 0 and first_thunk == 0:
                    break
                non_null_descriptors += 1
                _walk_pe_thunk_array(data, orig_thunk or first_thunk, sections, is_pe64, found)

    # Directory 13: Delay-Load Import Table (ImgDelayDescr = 32 bytes, rvaINT at +16)
    if num_rva >= 14 and dd_off + 14 * 8 <= sec_table_off:
        del_rva, _ = struct.unpack_from("<II", data, dd_off + 13 * 8)
        del_off = _rva_to_file_offset(del_rva, sections, len(data)) if del_rva > 0 else None
        if del_off is not None:
            for desc_idx in range(256):
                cur = del_off + desc_idx * 32
                if cur + 32 > len(data):
                    break
                attrs, dll_rva, _, iat_rva, int_rva, _, _, _ = struct.unpack_from("<IIIIIIII", data, cur)
                if attrs == 0 and dll_rva == 0 and int_rva == 0 and iat_rva == 0:
                    break
                non_null_descriptors += 1
                _walk_pe_thunk_array(data, int_rva or iat_rva, sections, is_pe64, found)

    # Directory 0: Export Table
    if num_rva >= 1 and dd_off + 8 <= sec_table_off:
        exp_rva, _ = struct.unpack_from("<II", data, dd_off)
        exp_off = _rva_to_file_offset(exp_rva, sections, len(data)) if exp_rva > 0 else None
        if exp_off is not None and exp_off + 40 <= len(data):
            num_names = min(struct.unpack_from("<I", data, exp_off + 24)[0], MAX_BINARY_SYMBOLS)
            names_rva = struct.unpack_from("<I", data, exp_off + 32)[0]
            names_off = _rva_to_file_offset(names_rva, sections, len(data))
            if names_off is not None and num_names > 0:
                non_null_descriptors += 1
                for n_idx in range(num_names):
                    noff = names_off + n_idx * 4
                    if noff + 4 > len(data):
                        break
                    fn_rva = struct.unpack_from("<I", data, noff)[0]
                    fn_off = _rva_to_file_offset(fn_rva, sections, len(data))
                    if fn_off is not None:
                        sym = _read_cstring(data, fn_off)
                        norm = _normalize_sym_name(sym)
                        if norm in NATIVE_SYMBOL_CAPABILITIES:
                            found.add(norm)

    return found, (non_null_descriptors > 0)


def _parse_single_macho(data: bytes) -> Tuple[Set[str], bool]:
    found: Set[str] = set()
    if len(data) < 28:
        return found, False
    magic = data[:4]
    if magic == b"\xfe\xed\xfa\xce":
        endian, hdr_sz = ">", 28
    elif magic == b"\xce\xfa\xed\xfe":
        endian, hdr_sz = "<", 28
    elif magic == b"\xfe\xed\xfa\xcf":
        endian, hdr_sz = ">", 32
    elif magic == b"\xcf\xfa\xed\xfe":
        endian, hdr_sz = "<", 32
    else:
        return found, False

    if len(data) < hdr_sz:
        return found, False
    ncmds, sizeofcmds = struct.unpack_from(endian + "II", data, 16)
    if ncmds > MAX_BINARY_SECTIONS or hdr_sz + sizeofcmds > len(data):
        return found, False

    parsed_symtab = False
    cmd_off = hdr_sz
    for _ in range(ncmds):
        if cmd_off + 8 > len(data):
            break
        cmd, cmdsize = struct.unpack_from(endian + "II", data, cmd_off)
        if cmdsize < 8 or cmd_off + cmdsize > len(data):
            break
        # LC_SYMTAB = 0x2
        if cmd == 0x2 and cmdsize >= 24:
            _, nsyms, stroff, strsize = struct.unpack_from(endian + "IIII", data, cmd_off + 8)
            if 0 < strsize <= MAX_SCAN_STRING_BYTES and stroff + strsize <= len(data):
                if nsyms > 0:
                    parsed_symtab = True
                str_blob = data[stroff : stroff + strsize]
                for raw_item in str_blob.split(b"\x00")[:MAX_BINARY_SYMBOLS]:
                    if 3 <= len(raw_item) <= 96:
                        try:
                            norm = _normalize_sym_name(raw_item.decode("ascii"), is_macho=True)
                        except UnicodeDecodeError:
                            continue
                        if norm in NATIVE_SYMBOL_CAPABILITIES:
                            found.add(norm)
        cmd_off += cmdsize
    return found, parsed_symtab


def _parse_macho_symbols(data: bytes) -> Tuple[Set[str], bool]:
    """Extract LC_SYMTAB symbols from 32/64-bit and Universal Fat Mach-O (.dylib) binaries."""
    if len(data) >= 8 and data[:4] in (b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca"):
        endian = ">" if data[:4] == b"\xca\xfe\xba\xbe" else "<"
        nfat = struct.unpack_from(endian + "I", data, 4)[0]
        if nfat == 0 or nfat > MAX_FAT_ARCHES or 8 + nfat * 20 > len(data):
            return set(), False
        total_found: Set[str] = set()
        any_ok = False
        for i in range(nfat):
            off, size = struct.unpack_from(endian + "II", data, 8 + i * 20 + 8)
            if off + size <= len(data):
                sub_syms, sub_ok = _parse_single_macho(data[off : off + size])
                total_found.update(sub_syms)
                any_ok = any_ok or sub_ok
        return total_found, any_ok
    return _parse_single_macho(data)


def _fallback_null_delimited_symbol_scan(data: bytes, is_macho: bool = False) -> Set[str]:
    """Bounded identifier scan over binary segments to catch stripped PT_DYNAMIC, Delay-Load, and Chained Fixups."""
    found: Set[str] = set()
    window = data[:MAX_SCAN_STRING_BYTES]
    for match in _IDENT_TOKEN_RE.finditer(window):
        raw_tok = match.group(1).decode("ascii", errors="ignore")
        norm = _normalize_sym_name(raw_tok, is_macho=is_macho)
        if norm in NATIVE_SYMBOL_CAPABILITIES:
            found.add(norm)
    return found


def scan_native_binary_symbols(data: bytes) -> Tuple[str, List[Tuple[str, str]]]:
    """Scan an ELF, PE, or Mach-O binary and return (format_name, sorted[(capability, symbol)])."""
    fmt = detect_binary_format(data)
    syms: Set[str] = set()

    if fmt == "ELF":
        s_elf, _ = _parse_elf_symbols(data)
        syms.update(s_elf)
    elif fmt == "PE":
        s_pe, _ = _parse_pe_symbols(data)
        syms.update(s_pe)
    elif fmt == "MACHO":
        s_mo, _ = _parse_macho_symbols(data)
        syms.update(s_mo)

    # Always union with bounded null-delimited identifier scan so stripped section headers,
    # PT_DYNAMIC-only ELF, Delay-Load PE, dlsym/GetProcAddress string literals, and
    # LC_DYLD_CHAINED_FIXUPS Mach-O binaries never evade symbol triage.
    syms.update(_fallback_null_delimited_symbol_scan(data, is_macho=(fmt == "MACHO")))

    pairs = sorted(
        {(NATIVE_SYMBOL_CAPABILITIES[s], s) for s in syms if s in NATIVE_SYMBOL_CAPABILITIES},
        key=lambda item: (item[0], item[1]),
    )
    return fmt, pairs


def scan_native_source_symbols(data: bytes) -> List[Tuple[str, str]]:
    """Scan C/C++/Cython/Rust source code (excluding comments and string literals) for native API calls."""
    window = data[:MAX_SCAN_STRING_BYTES]
    stripped = _C_COMMENT_RE.sub(b" ", window)
    stripped = _C_STRING_RE.sub(b'""', stripped)
    found: Set[str] = set()
    for match in _IDENT_TOKEN_RE.finditer(stripped):
        tok = match.group(1).decode("ascii", errors="ignore")
        if tok in NATIVE_SYMBOL_CAPABILITIES:
            found.add(tok)
    return sorted((NATIVE_SYMBOL_CAPABILITIES[s], s) for s in found)
