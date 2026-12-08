#!/usr/bin/env python3
"""
Antigravity 一键协议与超时检查脚本
默认执行（约 3 秒）：静态解析当前安装的 language_server.exe，检查 CloudCode/CCPA 客户端是否启用 HTTP/2、
streamIdleTimeout 与 ResponseHeaderTimeout 等配置（不依赖硬编码地址，跨版本通用）。
附加参数 `--network`：额外运行实测空闲连接探针（约 75 秒），验证当前代理节点是否存在 31s 静默断流。
"""

import argparse
import bisect
import json
import re
import socket
import ssl
import struct
import threading
import time
from pathlib import Path

try:
    import pefile
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64
except ImportError as e:
    raise SystemExit(f"缺少依赖 ({e})，请先执行: pip install pefile capstone")


DEFAULT_EXE = Path(r"D:\Antigravity\resources\bin\language_server.exe")
DEFAULT_MAIN_LOG = Path(r"C:\Users\Administrator\AppData\Roaming\Antigravity\logs\main.log")
DEFAULT_PKG_JSON = Path(r"D:\Antigravity\resources\app\package.json")


def detect_version(exe_path: Path, main_log: Path, pkg_json: Path) -> str:
    if pkg_json.exists():
        try:
            ver = json.loads(pkg_json.read_text(encoding="utf-8", errors="replace")).get("version")
            if ver:
                return str(ver)
        except Exception:
            pass
    if main_log.exists():
        try:
            lines = main_log.read_text(encoding="utf-8", errors="replace").splitlines()
            for line in reversed(lines):
                m = re.search(r"--override_ide_version\s+([0-9]+\.[0-9]+\.[0-9]+[^\s]*)", line)
                if m:
                    return m.group(1)
        except Exception:
            pass
    return "unknown"


class GoPEAnalyzer:
    def __init__(self, exe_path: Path):
        self.exe_path = exe_path
        self.data = exe_path.read_bytes()
        self.pe = pefile.PE(str(exe_path), fast_load=True)
        self.image_base = self.pe.OPTIONAL_HEADER.ImageBase
        self.text_sec = self._get_sec(".text")
        self.rdata_sec = self._get_sec(".rdata")
        self.data_sec = self._get_sec(".data")
        self.base_text = self.image_base + self.text_sec.VirtualAddress
        self.funcs = self._parse_gopclntab()
        self.func_addrs = [f[0] for f in self.funcs]
        self.md = Cs(CS_ARCH_X86, CS_MODE_64)

    def _get_sec(self, name: str):
        for s in self.pe.sections:
            if s.Name.rstrip(b"\x00").decode(errors="replace") == name:
                return s
        raise RuntimeError(f"Section {name} not found")

    def _parse_gopclntab(self):
        start = self.rdata_sec.PointerToRawData
        end = start + self.rdata_sec.SizeOfRawData
        p = start
        pos = -1
        while True:
            p = self.data.find(b"\xf1\xff\xff\xff", p, end)
            if p == -1:
                raise RuntimeError("Could not locate .gopclntab in .rdata")
            if self.data[p + 4 : p + 8] == b"\x00\x00\x01\x08":
                pos = p
                break
            p += 4

        _, _, _, _, _, nfunc, _, _, fn_off, _, _, _, pcln_off = struct.unpack_from(
            "<IBBBBQQQQQQQQ", self.data, pos
        )
        ftab_base = pos + pcln_off
        fn_base = pos + fn_off
        funcs = []
        for i in range(nfunc):
            entry_off, func_off = struct.unpack_from("<II", self.data, ftab_base + i * 8)
            name_off = struct.unpack_from("<i", self.data, ftab_base + func_off + 4)[0]
            name_end = self.data.find(b"\x00", fn_base + name_off)
            fname = self.data[fn_base + name_off : name_end].decode("utf-8", errors="replace")
            funcs.append((self.base_text + entry_off, fname))
        funcs.sort(key=lambda x: x[0])
        return funcs

    def rva_to_off(self, va: int):
        rva = va - self.image_base
        for s in self.pe.sections:
            vsize = max(s.Misc_VirtualSize, s.SizeOfRawData)
            if s.VirtualAddress <= rva < s.VirtualAddress + vsize:
                return s.PointerToRawData + (rva - s.VirtualAddress)
        return None

    def read_va(self, va: int, size: int) -> bytes:
        off = self.rva_to_off(va)
        return b"" if off is None else self.data[off : off + size]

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

    def disasm_func(self, addr: int, sz: int):
        code = self.read_va(addr, min(sz, 0x2000))
        return list(self.md.disasm(code, addr))

    def find_callers(self, target_addrs: set[int]):
        callers = []
        t_off = self.text_sec.PointerToRawData
        t_end = t_off + self.text_sec.SizeOfRawData
        d = self.data
        bt = self.base_text
        for pos in range(t_off, t_end - 5):
            if d[pos] == 0xE8:
                rel = struct.unpack_from("<i", d, pos + 1)[0]
                va = bt + (pos - t_off)
                dest = va + 5 + rel
                if dest in target_addrs:
                    caller = self.func_by_addr(va)
                    callee = self.func_by_addr(dest)
                    callers.append((va, caller[1] if caller else "?", callee[1] if callee else "?"))
        return callers


def inspect_binary(exe_path: Path, version: str) -> dict:
    ga = GoPEAnalyzer(exe_path)

    # 1. Check codeassistclient HTTP transport
    strip_funcs = ga.find_funcs(lambda f: f.endswith("codeassistclient.stripHTTP2NextProto"))
    is_h2_funcs = ga.find_funcs(lambda f: f.endswith("codeassistclient.isHTTP2NextProto"))
    new_tr_funcs = ga.find_funcs(lambda f: f.endswith("codeassistclient.newCloudCodeTransport"))
    create_client_funcs = ga.find_funcs(lambda f: f.endswith("codeassistclient.CreateCloudCodeHTTPClient"))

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
        insns = ga.disasm_func(addr, sz)
        for i, ins in enumerate(insns):
            if ins.mnemonic == "call" and ins.op_str.startswith("0x"):
                callee = ga.func_by_addr(int(ins.op_str, 16))
                if callee:
                    if callee[1].endswith("stripHTTP2NextProto"):
                        tr_details["calls_stripHTTP2NextProto"] = True
                    elif callee[1] == "runtime.makemap_small":
                        # Check nearby stores to [rdx + 0xc0]
                        window = insns[i : min(len(insns), i + 15)]
                        if any("0xc0" in w.op_str for w in window):
                            tr_details["sets_empty_TLSNextProto"] = True
            elif ins.mnemonic == "mov" and ins.op_str.startswith("byte ptr [rax], "):
                val = int(ins.op_str.split(",")[-1].strip(), 0)
                window = insns[i : min(len(insns), i + 8)]
                if any("0x148" in w.op_str for w in window):
                    tr_details["protocols_byte_forced"] = val
            elif ins.mnemonic == "movq" and "0xb0" in ins.op_str and "xmm15" in ins.op_str:
                tr_details["clears_ResponseHeaderTimeout"] = True

    # 2. Check ccpahttp & modelapiccpa (did 2.36+ create another HTTP transport or reuse CloudCode one?)
    ccpahttp_funcs = ga.find_funcs(
        lambda f: ("ccpahttp." in f or "ccpahttp.(*" in f or "modelapiccpa." in f or "modelapiccpa.(*" in f)
        and ".func" not in f
        and "deferwrap" not in f
        and "-range" not in f
        and len(f) < 160
    )

    transport_callers = ga.find_callers(
        {a for a, _, _ in (new_tr_funcs + create_client_funcs)}
        | {a for a, _, _ in ga.find_funcs(lambda f: f.endswith("codeassistclient.sharedCloudCodeTransport"))}
    )

    # Check if any ccpahttp/modelapiccpa function directly sets SetHTTP2 or ForceAttemptHTTP2 or Protocols
    ccpa_uses_http2 = []
    for addr, sz, fname in ccpahttp_funcs:
        for ins in ga.disasm_func(addr, sz):
            if ins.mnemonic == "call" and ins.op_str.startswith("0x"):
                callee = ga.func_by_addr(int(ins.op_str, 16))
                if callee and any(k in callee[1] for k in ["SetHTTP2", "http2", "HTTP2", "newCloudCodeTransport", "CreateCloudCodeHTTPClient", "NewHTTPTransportWithOptions", "Transport).Clone"]):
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
            ]
        )
        and "func" not in f
    )
    for addr, sz, fname in stream_entries:
        for ins in ga.disasm_func(addr, sz):
            if ins.mnemonic == "mov" and "[rip +" in ins.op_str:
                m = re.search(r"\[rip ([+-]) (0x[0-9a-f]+)\]", ins.op_str)
                if m:
                    disp = int(m.group(2), 16)
                    va = ins.address + ins.size + (disp if m.group(1) == "+" else -disp)
                    raw = ga.read_va(va, 8)
                    if len(raw) == 8:
                        val = struct.unpack_from("<q", raw, 0)[0]
                        if 1_000_000_000 <= val <= 3_600_000_000_000 and val % 1_000_000_000 == 0:
                            idle_globals.add((fname.rsplit(".", 1)[-1], hex(va), val / 1e9))

    # Also check any 600s / 60s constants near sendStreamRequestWithIdleTimeout callers
    idle_wrappers = ga.find_funcs(lambda f: "sendStreamRequestWithIdleTimeout" in f and "deferwrap" not in f and ".func" not in f)
    idle_callers = ga.find_callers({a for a, _, _ in idle_wrappers})
    caller_timeouts = []
    for c_va, caller_name, _ in idle_callers:
        c_func = [x for x in ga.funcs if x[1] == caller_name]
        if not c_func:
            continue
        f_addr = c_func[0][0]
        idx = bisect.bisect_left(ga.func_addrs, f_addr)
        f_sz = (ga.funcs[idx + 1][0] - f_addr) if idx + 1 < len(ga.funcs) else 0x800
        for ins in ga.disasm_func(f_addr, f_sz):
            if abs(ins.address - c_va) <= 0x60:
                short_caller = caller_name.rsplit("/", 1)[-1]
                if ins.mnemonic == "movabs":
                    imm = int(ins.op_str.split(",")[-1].strip(), 0)
                    if 1_000_000_000 <= imm <= 3_600_000_000_000 and imm % 1_000_000_000 == 0:
                        caller_timeouts.append((short_caller, imm / 1e9, "imm"))
                elif "[rip " in ins.op_str:
                    m = re.search(r"\[rip ([+-]) (0x[0-9a-f]+)\]", ins.op_str)
                    if m:
                        disp = int(m.group(2), 16)
                        va = ins.address + ins.size + (disp if m.group(1) == "+" else -disp)
                        raw = ga.read_va(va, 8)
                        if len(raw) == 8:
                            val = struct.unpack_from("<q", raw, 0)[0]
                            if 1_000_000_000 <= val <= 3_600_000_000_000 and val % 1_000_000_000 == 0:
                                caller_timeouts.append((short_caller, val / 1e9, f"global@{hex(va)}"))

    # 4. Check gateway.NewHTTPTransportWithOptions default ResponseHeaderTimeout
    gw_funcs = ga.find_funcs(lambda f: f.endswith("gateway.NewHTTPTransportWithOptions"))
    gw_resp_hdr_s = None
    if gw_funcs:
        addr, sz, _ = gw_funcs[0]
        insns = ga.disasm_func(addr, sz)
        for i, ins in enumerate(insns):
            if ins.mnemonic == "movabs":
                imm = int(ins.op_str.split(",")[-1].strip(), 0)
                if 1_000_000_000 <= imm <= 600_000_000_000:
                    window = insns[i : min(len(insns), i + 5)]
                    if any("0xb0" in w.op_str for w in window):
                        gw_resp_hdr_s = imm / 1e9

    # Verdict on HTTP/2 vs HTTP/1.1
    forced_http1 = (
        tr_details["calls_stripHTTP2NextProto"]
        or tr_details["sets_empty_TLSNextProto"]
        or tr_details["protocols_byte_forced"] == 1
    )

    return {
        "version": version,
        "exe_size": exe_path.stat().st_size,
        "total_go_funcs": len(ga.funcs),
        "forced_http1": forced_http1,
        "transport_details": tr_details,
        "transport_callers": [(hex(a), c.rsplit("/", 1)[-1], t) for a, c, t in transport_callers],
        "ccpa_http2_hints": ccpa_uses_http2,
        "ccpahttp_funcs": [f.rsplit("/", 1)[-1] for _, _, f in ccpahttp_funcs],
        "stream_idle_globals": sorted(idle_globals),
        "idle_caller_timeouts": sorted(set(caller_timeouts)),
        "gateway_default_ResponseHeaderTimeout_s": gw_resp_hdr_s,
    }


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


def main():
    ap = argparse.ArgumentParser(description="一键检查 Antigravity CloudCode HTTP/2 与流超时状态")
    ap.add_argument("--exe", type=Path, default=DEFAULT_EXE, help="language_server.exe 路径")
    ap.add_argument("--network", action="store_true", help="同时运行 75 秒空闲连接断流探针")
    ap.add_argument("--wait", type=int, default=75, help="--network 探针最大等待秒数 (默认 75)")
    args = ap.parse_args()

    if not args.exe.exists():
        raise SystemExit(f"找不到文件: {args.exe}")

    ver = detect_version(args.exe, DEFAULT_MAIN_LOG, DEFAULT_PKG_JSON)
    print(f"=== Antigravity 协议与超时一键检查 (版本: {ver}) ===")
    print(f"目标文件: {args.exe} ({args.exe.stat().st_size:,} bytes)")

    res = inspect_binary(args.exe, ver)
    td = res["transport_details"]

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
        print(f"\n[4] 实时网络空闲断流探针（等待最多 {args.wait}s）...")
        ts = [
            threading.Thread(target=probe_idle, args=("daily-cloudcode-pa.googleapis.com", "/", args.wait)),
            threading.Thread(target=probe_idle, args=("www.google.com", "/generate_204", args.wait)),
        ]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
    else:
        print("\n提示: 如需顺便实测当前代理节点是否仍有空闲 EOF 断流，可运行:")
        print(f"  python -u {Path(__file__)} --network")


if __name__ == "__main__":
    main()
