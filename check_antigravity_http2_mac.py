#!/usr/bin/env python3
"""
Antigravity 一键协议与超时检查脚本 (macOS 版)
默认执行（约 1 秒）：纯标准库静态解析当前安装的 Antigravity.app 内 language_server (Mach-O)，
检查 CloudCode/CCPA 客户端是否启用 HTTP/2、streamIdleTimeout 与 ResponseHeaderTimeout 等配置
（零第三方依赖，不依赖硬编码地址，跨版本通用）。
附加参数 `--network`：额外运行实测空闲连接探针（约 75 秒），验证当前代理节点是否存在 31s 静默断流。
附加参数 `--network-only`：仅运行实测空闲连接探针（无需本地安装 Antigravity）。
"""

import argparse
import array
import bisect
import os
import plistlib
import re
import socket
import ssl
import struct
import subprocess
import threading
import time
from pathlib import Path

AGY_BUNDLE_ID = "com.google.antigravity"
CPU_TYPE_ARM64 = 0x0100000C
CPU_TYPE_X86_64 = 0x01000007
LC_SEGMENT_64 = 0x19
MH_MAGIC_64 = 0xFEEDFACF
FAT_MAGIC = 0xCAFEBABE
FAT_CIGAM = 0xBEBAFECA


def find_antigravity_app() -> Path | None:
    env_app = os.environ.get("ANTIGRAVITY_APP", "").strip()
    if env_app:
        p = Path(env_app)
        if (p / "Contents" / "Resources" / "bin" / "language_server").is_file():
            return p

    for cand in [
        Path("/Applications/Antigravity.app"),
        Path.home() / "Applications" / "Antigravity.app",
    ]:
        if (cand / "Contents" / "Resources" / "bin" / "language_server").is_file():
            return cand

    try:
        out = subprocess.check_output(
            ["/usr/bin/mdfind", f'kMDItemCFBundleIdentifier == "{AGY_BUNDLE_ID}"'],
            text=True,
            timeout=4,
            stderr=subprocess.DEVNULL,
        )
        for line in out.splitlines():
            p = Path(line.strip())
            if (p / "Contents" / "Resources" / "bin" / "language_server").is_file():
                return p
    except Exception:
        pass

    return None


def resolve_binary(exe_arg: Path | None) -> Path | None:
    if exe_arg is not None:
        if exe_arg.is_dir() and exe_arg.suffix == ".app":
            return exe_arg / "Contents" / "Resources" / "bin" / "language_server"
        return exe_arg
    app = find_antigravity_app()
    if app is None:
        return None
    return app / "Contents" / "Resources" / "bin" / "language_server"


def detect_version(bin_path: Path) -> str:
    # 1. 从 *.app/Contents/Info.plist 读取
    for parent in bin_path.parents:
        if parent.name.endswith(".app"):
            plist_path = parent / "Contents" / "Info.plist"
            if plist_path.is_file():
                try:
                    with plist_path.open("rb") as f:
                        info = plistlib.load(f)
                    ver = info.get("CFBundleShortVersionString") or info.get("CFBundleVersion")
                    if ver:
                        return str(ver)
                except Exception:
                    pass
            break

    # 2. 回退从 main.log 提取
    main_log = Path.home() / "Library" / "Application Support" / "Antigravity" / "logs" / "main.log"
    if main_log.is_file():
        try:
            lines = main_log.read_text(encoding="utf-8", errors="replace").splitlines()
            for line in reversed(lines):
                m = re.search(r"--override_ide_version\s+([0-9]+\.[0-9]+\.[0-9]+[^\s]*)", line)
                if m:
                    return m.group(1)
        except Exception:
            pass

    return "unknown"


def decode_bitmask_imm(n_bit: int, immr: int, imms: int, is_64: bool = True) -> int | None:
    """Decode ARMv8 logical immediate bitmask encoding."""
    reg_size = 64 if is_64 else 32
    len_val = (n_bit << 6) | (~imms & 0x3F)
    highest = len_val.bit_length() - 1
    if highest < 1:
        return None
    esize = 1 << highest
    if esize > reg_size:
        return None
    levels = esize - 1
    s = imms & levels
    r = immr & levels
    if s == levels:
        return None
    welem = (1 << (s + 1)) - 1
    if r:
        welem = ((welem >> r) | (welem << (esize - r))) & ((1 << esize) - 1)
    result = 0
    for shift in range(0, reg_size, esize):
        result |= welem << shift
    return result


class GoMachOAnalyzer:
    def __init__(self, bin_path: Path):
        self.bin_path = bin_path
        raw = bin_path.read_bytes()
        self.data, self.slice_offset = self._select_macho_slice(raw)
        magic, cputype, _, _, ncmds, _, _, _ = struct.unpack_from("<IIIIIIII", self.data, 0)
        if magic != MH_MAGIC_64:
            raise RuntimeError(f"Unsupported Mach-O magic: {hex(magic)}")
        self.cputype = cputype
        self.arch = (
            "arm64"
            if cputype == CPU_TYPE_ARM64
            else ("x86_64" if cputype == CPU_TYPE_X86_64 else hex(cputype))
        )

        self.segments = []  # (segname, vmaddr, vmsize, fileoff, filesize)
        self.sections = []  # (segname, sectname, addr, size, fileoff)
        self._parse_load_commands(ncmds)

        text_sec = self._get_sec("__text")
        if not text_sec:
            raise RuntimeError("Section __text not found in Mach-O")
        _, _, self.text_addr, self.text_size, self.text_off = text_sec

        self.funcs = self._parse_gopclntab()
        self.func_addrs = [f[0] for f in self.funcs]

    @staticmethod
    def _select_macho_slice(raw: bytes) -> tuple[bytes, int]:
        if len(raw) < 32:
            raise RuntimeError("File too small to be a Mach-O binary")
        be_magic = struct.unpack_from(">I", raw, 0)[0]
        le_magic = struct.unpack_from("<I", raw, 0)[0]
        if le_magic == MH_MAGIC_64:
            return raw, 0
        if be_magic == FAT_MAGIC:
            nfat = struct.unpack_from(">I", raw, 4)[0]
            slices = []
            for i in range(nfat):
                cputype, _, offset, size, _ = struct.unpack_from(">IIIII", raw, 8 + i * 20)
                slices.append((cputype, offset, size))
            for pref in (CPU_TYPE_ARM64, CPU_TYPE_X86_64):
                for cputype, offset, size in slices:
                    if cputype == pref:
                        return raw[offset : offset + size], offset
            if slices:
                _, offset, size = slices[0]
                return raw[offset : offset + size], offset
        raise RuntimeError(f"Not a 64-bit Mach-O binary (magic={hex(le_magic)})")

    def _parse_load_commands(self, ncmds: int):
        off = 32
        for _ in range(ncmds):
            cmd, cmdsize = struct.unpack_from("<II", self.data, off)
            if cmd == LC_SEGMENT_64:
                segname_b, vmaddr, vmsize, fileoff, filesize, _, _, nsects, _ = struct.unpack_from(
                    "<16sQQQQIIII", self.data, off + 8
                )
                segname = segname_b.split(b"\x00", 1)[0].decode("utf-8", errors="replace")
                self.segments.append((segname, vmaddr, vmsize, fileoff, filesize))
                soff = off + 72
                for _ in range(nsects):
                    sect_b, sseg_b, addr, size, foff = struct.unpack_from("<16s16sQQI", self.data, soff)
                    sectname = sect_b.split(b"\x00", 1)[0].decode("utf-8", errors="replace")
                    ssegname = sseg_b.split(b"\x00", 1)[0].decode("utf-8", errors="replace")
                    self.sections.append((ssegname, sectname, addr, size, foff))
                    soff += 80
            off += cmdsize

    def _get_sec(self, sectname: str):
        for s in self.sections:
            if s[1] == sectname:
                return s
        return None

    def _find_pclntab_offset(self) -> int:
        candidates = [s for s in self.sections if "pcln" in s[1]]
        if not candidates:
            candidates = [s for s in self.sections if s[1] in ("__rodata", "__const", "__data")]
        search_ranges = [(s[4], s[4] + s[3]) for s in candidates]
        if not search_ranges:
            search_ranges = [(0, len(self.data))]

        for start, end in search_ranges:
            p = start
            while True:
                p = self.data.find(b"\xf1\xff\xff\xff", p, end)
                if p == -1:
                    break
                if p + 8 <= len(self.data) and self.data[p + 4 : p + 6] == b"\x00\x00":
                    min_lc = self.data[p + 6]
                    ptr_size = self.data[p + 7]
                    if min_lc in (1, 4) and ptr_size == 8:
                        return p
                p += 4
        raise RuntimeError("Could not locate Go .gopclntab in Mach-O")

    def _parse_gopclntab(self):
        pos = self._find_pclntab_offset()
        _, _, _, _, _, nfunc, _, text_start, fn_off, _, _, _, pcln_off = struct.unpack_from(
            "<IBBBBQQQQQQQQ", self.data, pos
        )
        base_text = text_start if text_start else self.text_addr
        ftab_base = pos + pcln_off
        fn_base = pos + fn_off
        funcs = []
        for i in range(nfunc):
            entry_off, func_off = struct.unpack_from("<II", self.data, ftab_base + i * 8)
            name_off = struct.unpack_from("<i", self.data, ftab_base + func_off + 4)[0]
            name_end = self.data.find(b"\x00", fn_base + name_off)
            fname = self.data[fn_base + name_off : name_end].decode("utf-8", errors="replace")
            funcs.append((base_text + entry_off, fname))
        funcs.sort(key=lambda x: x[0])
        return funcs

    def va_to_off(self, va: int) -> int | None:
        for _, vmaddr, _, fileoff, filesize in self.segments:
            if vmaddr <= va < vmaddr + filesize:
                return fileoff + (va - vmaddr)
        return None

    def read_va(self, va: int, size: int) -> bytes:
        off = self.va_to_off(va)
        return b"" if off is None else self.data[off : off + size]

    def read_u64_va(self, va: int) -> int | None:
        raw = self.read_va(va, 8)
        if len(raw) != 8:
            return None
        return struct.unpack_from("<q", raw, 0)[0]

    def func_by_addr(self, va: int):
        idx = bisect.bisect_right(self.func_addrs, va) - 1
        if idx >= 0:
            return self.funcs[idx]
        return None

    def find_funcs(self, pred):
        res = []
        for i, (addr, fname) in enumerate(self.funcs):
            if pred(fname):
                next_addr = self.funcs[i + 1][0] if i + 1 < len(self.funcs) else addr + 0x200
                res.append((addr, next_addr - addr, fname))
        return res

    def read_func_words_arm64(self, addr: int, sz: int) -> list[tuple[int, int]]:
        code = self.read_va(addr, min(sz, 0x2000))
        n = len(code) // 4
        words = array.array("I")
        words.frombytes(code[: n * 4])
        return [(addr + i * 4, words[i]) for i in range(n)]

    def find_callers_arm64(self, target_addrs: set[int]):
        callers = []
        if not target_addrs:
            return callers
        words = array.array("I")
        n_words = self.text_size // 4
        words.frombytes(self.data[self.text_off : self.text_off + n_words * 4])
        base = self.text_addr
        for idx, w in enumerate(words):
            if (w & 0xFC000000) == 0x94000000:  # BL
                imm26 = w & 0x03FFFFFF
                if imm26 & 0x02000000:
                    imm26 -= 0x04000000
                va = base + idx * 4
                dest = va + imm26 * 4
                if dest in target_addrs:
                    caller = self.func_by_addr(va)
                    callee = self.func_by_addr(dest)
                    callers.append((va, caller[1] if caller else "?", callee[1] if callee else "?"))
        return callers

    def objdump_x86_64(self, addr: int, sz: int) -> list[tuple[int, str, str]]:
        """Fallback disassembler for Intel Mac slices using system objdump."""
        if self.slice_offset != 0:
            return []
        end_addr = addr + min(sz, 0x2000)
        try:
            out = subprocess.check_output(
                [
                    "/usr/bin/objdump",
                    "-d",
                    f"--start-address={hex(addr)}",
                    f"--stop-address={hex(end_addr)}",
                    str(self.bin_path),
                ],
                text=True,
                stderr=subprocess.DEVNULL,
                timeout=10,
            )
        except Exception:
            return []
        insns = []
        for line in out.splitlines():
            m = re.match(r"^\s*([0-9a-fA-F]+):\s+(?:[0-9a-fA-F]{2}\s)+\s*(\S+)\s*(.*)$", line)
            if m:
                insns.append((int(m.group(1), 16), m.group(2), m.group(3).strip()))
        return insns


def _track_arm64_step(va: int, w: int, regs: dict[int, int]):
    """Update lightweight constant/address register state for one ARM64 instruction."""
    # ADRP Xd, label
    if (w & 0x9F000000) == 0x90000000:
        immlo = (w >> 29) & 0x3
        immhi = (w >> 5) & 0x7FFFF
        imm21 = (immhi << 2) | immlo
        if imm21 & (1 << 20):
            imm21 -= 1 << 21
        rd = w & 0x1F
        if rd != 31:
            regs[rd] = (va & ~0xFFF) + (imm21 << 12)
        return ("adrp", rd)

    # ADD Xd, Xn, #imm12{, lsl #12}
    if (w & 0xFF800000) == 0x91000000:
        shift = (w >> 22) & 1
        imm12 = ((w >> 10) & 0xFFF) << (12 if shift else 0)
        rn = (w >> 5) & 0x1F
        rd = w & 0x1F
        if rd != 31:
            if rn != 31 and rn in regs:
                regs[rd] = regs[rn] + imm12
            else:
                regs.pop(rd, None)
        return ("add", rd)

    # MOVZ Xd/Wd, #imm16, lsl #hw*16
    if (w & 0xFF800000) in (0xD2800000, 0x52800000):
        hw = (w >> 21) & 0x3
        imm16 = (w >> 5) & 0xFFFF
        rd = w & 0x1F
        if rd != 31:
            regs[rd] = imm16 << (hw * 16)
        return ("movz", rd)

    # MOVK Xd/Wd, #imm16, lsl #hw*16
    if (w & 0xFF800000) in (0xF2800000, 0x72800000):
        hw = (w >> 21) & 0x3
        imm16 = (w >> 5) & 0xFFFF
        rd = w & 0x1F
        if rd != 31:
            cur = regs.get(rd, 0)
            mask = ~(0xFFFF << (hw * 16))
            regs[rd] = (cur & mask) | (imm16 << (hw * 16))
        return ("movk", rd)

    # ORR Xd, XZR, #imm  / ORR Wd, WZR, #imm
    if (w & 0xFF8003E0) == 0xB20003E0 or (w & 0xFFC003E0) == 0x320003E0:
        is_64 = bool(w & 0x80000000)
        n_bit = (w >> 22) & 1
        immr = (w >> 16) & 0x3F
        imms = (w >> 10) & 0x3F
        rd = w & 0x1F
        val = decode_bitmask_imm(n_bit, immr, imms, is_64=is_64)
        if rd != 31:
            if val is not None:
                regs[rd] = val
            else:
                regs.pop(rd, None)
        return ("orr_imm", rd)

    # MOV Xd, Xn  (ORR Xd, XZR, Xm)
    if (w & 0xFFE0FFE0) == 0xAA0003E0:
        rm = (w >> 16) & 0x1F
        rd = w & 0x1F
        if rd != 31:
            if rm == 31:
                regs[rd] = 0
            elif rm in regs:
                regs[rd] = regs[rm]
            else:
                regs.pop(rd, None)
        return ("mov_reg", rd)

    # LDR Xt, [Xn, #uimm12*8]
    if (w & 0xFFC00000) == 0xF9400000:
        off = ((w >> 10) & 0xFFF) * 8
        rn = (w >> 5) & 0x1F
        rt = w & 0x1F
        target_va = (regs[rn] + off) if (rn != 31 and rn in regs) else None
        if rt != 31:
            regs.pop(rt, None)
        return ("ldr64", rt, rn, off, target_va)

    # STR Xt, [Xn, #uimm12*8]
    if (w & 0xFFC00000) == 0xF9000000:
        off = ((w >> 10) & 0xFFF) * 8
        rn = (w >> 5) & 0x1F
        rt = w & 0x1F
        return ("str64", rt, rn, off)

    # STRB Wt, [Xn, #uimm12]
    if (w & 0xFFC00000) == 0x39000000:
        off = (w >> 10) & 0xFFF
        rn = (w >> 5) & 0x1F
        rt = w & 0x1F
        return ("strb", rt, rn, off)

    # BL label
    if (w & 0xFC000000) == 0x94000000:
        imm26 = w & 0x03FFFFFF
        if imm26 & 0x02000000:
            imm26 -= 0x04000000
        regs.clear()
        return ("bl", va + imm26 * 4)

    return None


def _inspect_arm64(ga: GoMachOAnalyzer, version: str) -> dict:
    strip_funcs = ga.find_funcs(lambda f: f.endswith("codeassistclient.stripHTTP2NextProto"))
    is_h2_funcs = ga.find_funcs(lambda f: f.endswith("codeassistclient.isHTTP2NextProto"))
    new_tr_funcs = ga.find_funcs(lambda f: f.endswith("codeassistclient.newCloudCodeTransport"))
    create_client_funcs = ga.find_funcs(lambda f: f.endswith("codeassistclient.CreateCloudCodeHTTPClient"))
    shared_tr_funcs = ga.find_funcs(lambda f: f.endswith("codeassistclient.sharedCloudCodeTransport"))

    tr_details = {
        "has_stripHTTP2NextProto": bool(strip_funcs),
        "has_isHTTP2NextProto": bool(is_h2_funcs),
        "calls_stripHTTP2NextProto": False,
        "sets_empty_TLSNextProto": False,
        "clears_ResponseHeaderTimeout": False,
        "protocols_byte_forced": None,
        "newCloudCodeTransport_addr": hex(new_tr_funcs[0][0]) if new_tr_funcs else None,
    }

    if new_tr_funcs:
        addr, sz, _ = new_tr_funcs[0]
        words = ga.read_func_words_arm64(addr, sz)
        regs: dict[int, int] = {}
        events = []
        for va, w in words:
            ev = _track_arm64_step(va, w, regs)
            events.append((va, w, ev, dict(regs)))

        for i, (va, w, ev, snap) in enumerate(events):
            if not ev:
                continue
            if ev[0] == "bl":
                callee = ga.func_by_addr(ev[1])
                if callee:
                    if callee[1].endswith("stripHTTP2NextProto"):
                        tr_details["calls_stripHTTP2NextProto"] = True
                    elif callee[1] == "runtime.makemap_small":
                        for j in range(i + 1, min(len(events), i + 16)):
                            ej = events[j][2]
                            if ej and ej[0] == "str64" and ej[3] == 0xC0:
                                tr_details["sets_empty_TLSNextProto"] = True
                                break
            elif ev[0] == "strb" and ev[3] == 0:
                rt = ev[1]
                val = 0 if rt == 31 else snap.get(rt)
                if val is not None:
                    for j in range(i + 1, min(len(events), i + 16)):
                        ej = events[j][2]
                        if ej and ej[0] == "str64" and ej[3] == 0x148:
                            tr_details["protocols_byte_forced"] = val
                            break
            elif ev[0] == "str64" and ev[3] == 0xB0 and ev[1] == 31:
                tr_details["clears_ResponseHeaderTimeout"] = True

    ccpahttp_funcs = ga.find_funcs(
        lambda f: ("ccpahttp." in f or "ccpahttp.(*" in f or "modelapiccpa." in f or "modelapiccpa.(*" in f)
        and ".func" not in f
        and "deferwrap" not in f
        and "-range" not in f
        and len(f) < 160
    )

    transport_callers = ga.find_callers_arm64(
        {a for a, _, _ in (new_tr_funcs + create_client_funcs + shared_tr_funcs)}
    )

    ccpa_uses_http2 = []
    http2_keywords = (
        "SetHTTP2",
        "http2",
        "HTTP2",
        "newCloudCodeTransport",
        "CreateCloudCodeHTTPClient",
        "NewHTTPTransportWithOptions",
        "Transport).Clone",
    )
    for addr, sz, fname in ccpahttp_funcs:
        for va, w in ga.read_func_words_arm64(addr, sz):
            if (w & 0xFC000000) == 0x94000000:
                imm26 = w & 0x03FFFFFF
                if imm26 & 0x02000000:
                    imm26 -= 0x04000000
                callee = ga.func_by_addr(va + imm26 * 4)
                if callee and any(k in callee[1] for k in http2_keywords):
                    ccpa_uses_http2.append((fname.rsplit("/", 1)[-1], callee[1]))

    # 3. Check streamIdleTimeout in streaming functions
    idle_globals = set()
    stream_entries = ga.find_funcs(
        lambda f: any(
            f.endswith(s)
            for s in [
                "StreamGenerateContentFromAICode",
                "StreamGenerateContentFromBusinessAICode",
                "streamGenerateContentFromCCPA",
                "StreamGenerateContentFromGateway",
                "StreamGenerateContentFromVertexAI",
                "ccpahttp.(*Client).StreamGenerateContent",
                "ccpahttp.(*Client).GenerateContent",
                "ccpahttp.(*Transport).Stream",
                "codeassistclient.(*CodeAssistClient).openSSEStreamLeg",
            ]
        )
        and ".func" not in f
        and "deferwrap" not in f
    )
    for addr, sz, fname in stream_entries:
        regs: dict[int, int] = {}
        for va, w in ga.read_func_words_arm64(addr, sz):
            ev = _track_arm64_step(va, w, regs)
            if ev and ev[0] == "ldr64" and ev[4] is not None:
                val = ga.read_u64_va(ev[4])
                if val is not None and 1_000_000_000 <= val <= 3_600_000_000_000 and val % 1_000_000_000 == 0:
                    idle_globals.add((fname.rsplit(".", 1)[-1], hex(ev[4]), val / 1e9))

    idle_wrappers = ga.find_funcs(
        lambda f: "sendStreamRequestWithIdleTimeout" in f and "deferwrap" not in f and ".func" not in f
    )
    idle_callers = ga.find_callers_arm64({a for a, _, _ in idle_wrappers})
    caller_timeouts = []
    for c_va, caller_name, _ in idle_callers:
        c_funcs = [x for x in ga.funcs if x[1] == caller_name]
        if not c_funcs:
            continue
        f_addr = c_funcs[0][0]
        idx = bisect.bisect_left(ga.func_addrs, f_addr)
        f_sz = (ga.funcs[idx + 1][0] - f_addr) if idx + 1 < len(ga.funcs) else 0x800
        regs: dict[int, int] = {}
        short_caller = caller_name.rsplit("/", 1)[-1]
        for va, w in ga.read_func_words_arm64(f_addr, f_sz):
            ev = _track_arm64_step(va, w, regs)
            if abs(va - c_va) <= 0x80 and ev:
                if ev[0] in ("movz", "movk") and ev[1] in regs:
                    imm = regs[ev[1]]
                    if 1_000_000_000 <= imm <= 3_600_000_000_000 and imm % 1_000_000_000 == 0:
                        caller_timeouts.append((short_caller, imm / 1e9, "imm"))
                elif ev[0] == "ldr64" and ev[4] is not None:
                    val = ga.read_u64_va(ev[4])
                    if val is not None and 1_000_000_000 <= val <= 3_600_000_000_000 and val % 1_000_000_000 == 0:
                        caller_timeouts.append((short_caller, val / 1e9, f"global@{hex(ev[4])}"))

    # 4. gateway.NewHTTPTransportWithOptions default ResponseHeaderTimeout
    gw_funcs = ga.find_funcs(lambda f: f.endswith("gateway.NewHTTPTransportWithOptions"))
    gw_resp_hdr_s = None
    if gw_funcs:
        addr, sz, _ = gw_funcs[0]
        regs: dict[int, int] = {}
        for va, w in ga.read_func_words_arm64(addr, sz):
            ev = _track_arm64_step(va, w, regs)
            if ev and ev[0] == "str64" and ev[3] == 0xB0 and ev[1] in regs:
                val = regs[ev[1]]
                if 1_000_000_000 <= val <= 600_000_000_000:
                    gw_resp_hdr_s = val / 1e9

    forced_http1 = (
        tr_details["calls_stripHTTP2NextProto"]
        or tr_details["sets_empty_TLSNextProto"]
        or tr_details["protocols_byte_forced"] == 1
    )

    return {
        "version": version,
        "arch": ga.arch,
        "exe_size": ga.bin_path.stat().st_size,
        "total_go_funcs": len(ga.funcs),
        "forced_http1": forced_http1,
        "transport_details": tr_details,
        "transport_callers": [(hex(a), c.rsplit("/", 1)[-1], t.rsplit("/", 1)[-1]) for a, c, t in transport_callers],
        "ccpa_http2_hints": ccpa_uses_http2,
        "ccpahttp_funcs": [f.rsplit("/", 1)[-1] for _, _, f in ccpahttp_funcs],
        "stream_idle_globals": sorted(idle_globals),
        "idle_caller_timeouts": sorted(set(caller_timeouts)),
        "gateway_default_ResponseHeaderTimeout_s": gw_resp_hdr_s,
    }


def _inspect_x86_64(ga: GoMachOAnalyzer, version: str) -> dict:
    """Intel Mac fallback using system /usr/bin/objdump on target Go functions."""
    strip_funcs = ga.find_funcs(lambda f: f.endswith("codeassistclient.stripHTTP2NextProto"))
    is_h2_funcs = ga.find_funcs(lambda f: f.endswith("codeassistclient.isHTTP2NextProto"))
    new_tr_funcs = ga.find_funcs(lambda f: f.endswith("codeassistclient.newCloudCodeTransport"))

    tr_details = {
        "has_stripHTTP2NextProto": bool(strip_funcs),
        "has_isHTTP2NextProto": bool(is_h2_funcs),
        "calls_stripHTTP2NextProto": False,
        "sets_empty_TLSNextProto": False,
        "clears_ResponseHeaderTimeout": False,
        "protocols_byte_forced": None,
        "newCloudCodeTransport_addr": hex(new_tr_funcs[0][0]) if new_tr_funcs else None,
    }

    if new_tr_funcs:
        addr, sz, _ = new_tr_funcs[0]
        insns = ga.objdump_x86_64(addr, sz)
        for i, (_, mnem, ops) in enumerate(insns):
            if mnem.startswith("call") and "0x" in ops:
                m = re.search(r"(0x[0-9a-fA-F]+)", ops)
                if m:
                    callee = ga.func_by_addr(int(m.group(1), 16))
                    if callee:
                        if callee[1].endswith("stripHTTP2NextProto"):
                            tr_details["calls_stripHTTP2NextProto"] = True
                        elif callee[1] == "runtime.makemap_small":
                            win = insns[i : min(len(insns), i + 15)]
                            if any("0xc0" in w_ops for _, _, w_ops in win):
                                tr_details["sets_empty_TLSNextProto"] = True
            elif mnem.startswith("mov") and "0x1" in ops:
                win = insns[i : min(len(insns), i + 10)]
                if any("0x148" in w_ops for _, _, w_ops in win):
                    tr_details["protocols_byte_forced"] = 1
            elif "0xb0" in ops and "xmm15" in ops:
                tr_details["clears_ResponseHeaderTimeout"] = True

    gw_funcs = ga.find_funcs(lambda f: f.endswith("gateway.NewHTTPTransportWithOptions"))
    gw_resp_hdr_s = None
    if gw_funcs:
        addr, sz, _ = gw_funcs[0]
        insns = ga.objdump_x86_64(addr, sz)
        for i, (_, mnem, ops) in enumerate(insns):
            if mnem.startswith("movabs"):
                m = re.search(r"\$(0x[0-9a-fA-F]+|[0-9]+)", ops)
                if m:
                    imm = int(m.group(1), 0)
                    if 1_000_000_000 <= imm <= 600_000_000_000:
                        win = insns[i : min(len(insns), i + 5)]
                        if any("0xb0" in w_ops for _, _, w_ops in win):
                            gw_resp_hdr_s = imm / 1e9

    forced_http1 = (
        tr_details["calls_stripHTTP2NextProto"]
        or tr_details["sets_empty_TLSNextProto"]
        or tr_details["protocols_byte_forced"] == 1
    )
    return {
        "version": version,
        "arch": ga.arch,
        "exe_size": ga.bin_path.stat().st_size,
        "total_go_funcs": len(ga.funcs),
        "forced_http1": forced_http1,
        "transport_details": tr_details,
        "transport_callers": [],
        "ccpa_http2_hints": [],
        "ccpahttp_funcs": [],
        "stream_idle_globals": [],
        "idle_caller_timeouts": [],
        "gateway_default_ResponseHeaderTimeout_s": gw_resp_hdr_s,
    }


def inspect_binary(bin_path: Path, version: str) -> dict:
    ga = GoMachOAnalyzer(bin_path)
    if ga.cputype == CPU_TYPE_ARM64:
        return _inspect_arm64(ga, version)
    if ga.cputype == CPU_TYPE_X86_64:
        return _inspect_x86_64(ga, version)
    raise RuntimeError(f"Unsupported Mach-O architecture: {ga.arch}")


def probe_idle(host: str, path: str, max_wait: int = 75):
    ctx = ssl.create_default_context()
    ctx.set_alpn_protocols(["http/1.1"])
    t0 = time.monotonic()
    try:
        raw = socket.create_connection((host, 443), timeout=15)
        tls = ctx.wrap_socket(raw, server_hostname=host)
        req = f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: agy-check/1.0\r\nConnection: keep-alive\r\n\r\n".encode()
        tls.sendall(req)
        tls.settimeout(15)
        resp = tls.recv(4096)
        t_last = time.monotonic()
        first = resp.split(b"\r\n", 1)[0].decode(errors="replace")
        tls.settimeout(0.5)
        while True:
            try:
                more = tls.recv(4096)
                if not more:
                    print(f"  [{host}] 连接立即关闭 ({first})")
                    return
                t_last = time.monotonic()
            except TimeoutError:
                break
        tls.settimeout(max_wait)
        chunk = tls.recv(4096)
        dt = time.monotonic() - t_last
        if chunk == b"":
            print(f"  [{host}] 空闲 {dt:.2f}s 后收到 CLEAN EOF (总计 {time.monotonic()-t0:.2f}s)")
        else:
            print(f"  [{host}] 在 +{dt:.2f}s 收到额外数据 {len(chunk)}B")
        tls.close()
    except TimeoutError:
        print(f"  [{host}] STILL ALIVE（空闲 {max_wait}s 未断开！）")
    except Exception as e:
        print(f"  [{host}] 异常: {type(e).__name__}: {e}")


def run_network_probe(wait_sec: int):
    print(f"\n[4] 实时网络空闲断流探针（等待最多 {wait_sec}s）...")
    ts = [
        threading.Thread(target=probe_idle, args=("daily-cloudcode-pa.googleapis.com", "/", wait_sec)),
        threading.Thread(target=probe_idle, args=("www.google.com", "/generate_204", wait_sec)),
    ]
    for t in ts:
        t.start()
    for t in ts:
        t.join()


def main():
    ap = argparse.ArgumentParser(description="一键检查 Antigravity CloudCode HTTP/2 与流超时状态 (macOS 版)")
    ap.add_argument("--exe", type=Path, default=None, help="language_server 二进制或 Antigravity.app 路径（默认自动查找）")
    ap.add_argument("--network", action="store_true", help="同时运行 75 秒空闲连接断流探针")
    ap.add_argument("--network-only", action="store_true", help="仅运行 75 秒空闲连接断流探针（不检查本地二进制）")
    ap.add_argument("--wait", type=int, default=75, help="--network 探针最大等待秒数 (默认 75)")
    args = ap.parse_args()

    if args.network_only:
        run_network_probe(args.wait)
        return

    bin_path = resolve_binary(args.exe)
    if bin_path is None or not bin_path.is_file():
        raise SystemExit(
            "未能定位 Antigravity language_server。请确认已安装 /Applications/Antigravity.app，"
            "或通过 --exe 指定路径，或使用 --network-only 仅运行网络探针。"
        )

    ver = detect_version(bin_path)
    res = inspect_binary(bin_path, ver)
    td = res["transport_details"]

    print(f"=== Antigravity 协议与超时一键检查 (macOS / {res['arch']} / 版本: {ver}) ===")
    print(f"目标文件: {bin_path} ({res['exe_size']:,} bytes, Go 函数: {res['total_go_funcs']:,})")

    print("\n[1] CloudCode HTTP 协议检查 (codeassistclient.newCloudCodeTransport)")
    if res["forced_http1"]:
        print("  结论: ❌ 仍然强制使用 HTTP/1.1（未改成 HTTP/2）")
    else:
        print("  结论: ✅ 未检测到 HTTP/1.1 强制降级（可能已允许 HTTP/2）")

    print(f"  - newCloudCodeTransport 地址: {td['newCloudCodeTransport_addr']}")
    print(f"  - 保留 stripHTTP2NextProto / isHTTP2NextProto: {td['has_stripHTTP2NextProto']} / {td['has_isHTTP2NextProto']}")
    print(f"  - 调用 stripHTTP2NextProto 删除 ALPN 'h2': {td['calls_stripHTTP2NextProto']}")
    print(f"  - 设置 TLSNextProto 为空 map (禁用 HTTP/2): {td['sets_empty_TLSNextProto']}")
    print(f"  - Transport.Protocols (+0x148) 位掩码: {td['protocols_byte_forced']} (注: bit0=1 仅HTTP/1.1, bit1=2 含HTTP/2)")
    print(f"  - 清零 ResponseHeaderTimeout (+0xb0=0): {td['clears_ResponseHeaderTimeout']}")

    print("\n[2] 关联调用链 & 新增传输模块 (ccpahttp / modelapiccpa)")
    if res["transport_callers"]:
        for va, caller, target in res["transport_callers"]:
            print(f"  - {va} {caller} -> {target}")
    if res["ccpa_http2_hints"]:
        print("  - ccpahttp/modelapiccpa 中的传输调用:")
        for fn, hint in res["ccpa_http2_hints"]:
            print(f"    * {fn} -> {hint}")
    else:
        print("  - ccpahttp/modelapiccpa 中未发现独立启用 HTTP/2 的传输配置")

    print("\n[3] 超时参数检查")
    if res["stream_idle_globals"]:
        for fn, ga_hex, sec in res["stream_idle_globals"]:
            print(f"  - {fn}: streamIdleTimeout = {sec:.0f}s (全局 {ga_hex})")
    if res["idle_caller_timeouts"]:
        for fn, sec, src in res["idle_caller_timeouts"]:
            print(f"  - {fn} -> sendStreamRequestWithIdleTimeout: {sec:.0f}s ({src})")
    print(f"  - gateway.NewHTTPTransportWithOptions 默认 ResponseHeaderTimeout: {res['gateway_default_ResponseHeaderTimeout_s']}s")

    if args.network:
        run_network_probe(args.wait)
    else:
        print("\n提示: 如需顺便实测当前代理节点是否仍有空闲 EOF 断流，可运行:")
        print(f"  python3 -u {Path(__file__)} --network")


if __name__ == "__main__":
    main()
