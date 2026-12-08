@echo off
setlocal EnableExtensions
chcp 65001 >nul
title Antigravity HTTP/2 心跳保活代理 (防30秒静默EOF断流)

set "SELF=%~f0"
set "NODE_BIN="
set "USE_ELECTRON_NODE="

where node.exe >nul 2>&1
if %ERRORLEVEL%==0 (
    set "NODE_BIN=node.exe"
) else (
    if defined ANTIGRAVITY_EXE if exist "%ANTIGRAVITY_EXE%" (
        set "NODE_BIN=%ANTIGRAVITY_EXE%"
        set "USE_ELECTRON_NODE=1"
    )
    if not defined NODE_BIN if exist "%APPDATA%\Antigravity\bin\agy-node.cmd" (
        for /f "usebackq tokens=1 delims= " %%A in (`findstr /i "Antigravity.exe" "%APPDATA%\Antigravity\bin\agy-node.cmd"`) do (
            if not defined NODE_BIN if exist %%~A (
                set "NODE_BIN=%%~A"
                set "USE_ELECTRON_NODE=1"
            )
        )
    )
    if not defined NODE_BIN (
        for %%P in (
            "%LOCALAPPDATA%\Programs\Antigravity\Antigravity.exe"
            "%ProgramFiles%\Antigravity\Antigravity.exe"
        ) do (
            if not defined NODE_BIN if exist %%~P (
                set "NODE_BIN=%%~P"
                set "USE_ELECTRON_NODE=1"
            )
        )
    )
    if not defined NODE_BIN (
        for /f "tokens=2,*" %%A in ('reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall" /s /f "Antigravity.exe" 2^>nul ^| findstr /i "DisplayIcon"') do (
            for /f "tokens=1 delims=," %%X in ("%%B") do (
                if not defined NODE_BIN if exist "%%~X" (
                    set "NODE_BIN=%%~X"
                    set "USE_ELECTRON_NODE=1"
                )
            )
        )
    )
)

if not defined NODE_BIN (
    echo [错误] 未找到 node.exe，也未能自动定位 Antigravity.exe。
    echo 请安装 Node.js，或设置环境变量 ANTIGRAVITY_EXE 指向 Antigravity.exe 后重试。
    pause
    exit /b 1
)

if defined USE_ELECTRON_NODE set "ELECTRON_RUN_AS_NODE=1"

"%NODE_BIN%" -e "const fs=require('fs'),path=require('path'),vm=require('vm'),p=process.argv[1],src=fs.readFileSync(p,'utf8'),m='\n//@@'+'NODE_JS_START@@',i=src.indexOf(m);if(i<0)throw new Error('marker missing');vm.runInThisContext('(function(require,__filename,__dirname){'+src.slice(i+m.length)+'\n})',{filename:p})(require,p,path.dirname(p));" "%SELF%" %*
set "RC=%ERRORLEVEL%"
if not "%RC%"=="0" (
    if /i not "%~1"=="--test" if /i not "%~1"=="--help" (
        echo.
        echo [退出码 %RC%] 按任意键关闭窗口...
        pause >nul
    )
)
exit /b %RC%
//@@NODE_JS_START@@
"use strict";

const http = require("node:http");
const http2 = require("node:http2");
const net = require("node:net");
const tls = require("node:tls");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const crypto = require("node:crypto");
const readline = require("node:readline");
const { execFileSync, spawn } = require("node:child_process");

// ======================== 默认配置 ========================
const LISTEN_HOST = "127.0.0.1";
const DEFAULT_PORT = 18765;
const DEFAULT_PING_SEC = 15;
const PING_TIMEOUT_MS = 10000;
const IDLE_SWEEP_MS = 5000;
const SESSION_IDLE_CLOSE_MS = 600000; // 10 分钟无请求后释放空闲池化连接

const DEFAULT_MITM_HOSTS = [
  "daily-cloudcode-pa.googleapis.com",
  "generativelanguage.googleapis.com",
  "cloudcode-pa.googleapis.com",
];

const DATA_DIR = path.join(
  process.env.LOCALAPPDATA || path.join(os.homedir(), ".antigravity-h2-keepalive"),
  "AntigravityH2KeepAlive"
);
const CERTS_DIR = path.join(DATA_DIR, "certs");

const HOP_BY_HOP_HEADERS = new Set([
  "connection",
  "proxy-connection",
  "keep-alive",
  "transfer-encoding",
  "te",
  "trailer",
  "upgrade",
  "proxy-authenticate",
  "proxy-authorization",
]);

// ======================== 参数解析 ========================
function parseArgs(argv) {
  const opts = {
    port: Number(process.env.H2_PROXY_PORT || DEFAULT_PORT),
    pingMs: Number(process.env.H2_PING_INTERVAL_MS || DEFAULT_PING_SEC * 1000),
    upstream: process.env.UPSTREAM_PROXY || "auto",
    mitmHosts: new Set(
      (process.env.H2_MITM_HOSTS || DEFAULT_MITM_HOSTS.join(","))
        .split(",")
        .map((s) => s.trim().toLowerCase())
        .filter(Boolean)
    ),
    restart: false,
    noLaunch: false,
    selfTest: false,
    testWaitSec: 40,
    quiet: false,
    help: false,
  };

  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--help" || a === "-h" || a === "/?") opts.help = true;
    else if (a === "--restart") opts.restart = true;
    else if (a === "--no-launch") opts.noLaunch = true;
    else if (a === "--test") opts.selfTest = true;
    else if (a === "--quiet") opts.quiet = true;
    else if (a === "--port" && argv[i + 1]) opts.port = Number(argv[++i]);
    else if (a === "--ping" && argv[i + 1]) opts.pingMs = Math.max(5, Number(argv[++i])) * 1000;
    else if (a === "--upstream" && argv[i + 1]) opts.upstream = argv[++i];
    else if (a === "--test-wait" && argv[i + 1]) opts.testWaitSec = Math.max(15, Number(argv[++i]));
  }
  return opts;
}

function printHelp() {
  console.log(`
Antigravity HTTP/2 心跳保活代理（单文件零依赖版）

原理:
  Antigravity 对 CloudCode 强制使用 HTTP/1.1，模型长思考/静默生成工具参数期间
  无应用层数据流动，容易被代理节点在 ~30 秒处误判空闲并掐断（EOF）。
  本工具在 127.0.0.1 拦截 CloudCode API 请求并升级为 HTTP/2，每 15 秒自动发送
  标准 H2 PING 心跳帧保活，其它流量原样透传，不影响浏览器/终端或其它软件。

用法:
  直接双击运行                     启动保活代理并自动拉起 Antigravity
  --restart                        若 Antigravity 已在运行，直接重启以注入代理
  --no-launch                      仅启动代理，不自动启动 Antigravity
  --test                           运行自检（验证本地 CA、H2 升级、直通隧道与 40s PING 保活）
  --port <端口>                    自定义本地监听端口（默认 18765）
  --ping <秒数>                    自定义 HTTP/2 PING 心跳间隔（默认 15）
  --upstream <auto|direct|URL>     上游代理（默认 auto 自动适配 TUN 与系统代理，如 http://127.0.0.1:7890 或 socks5://127.0.0.1:10808）
`);
}

function nowStr() {
  const d = new Date();
  const p = (n, w = 2) => String(n).padStart(w, "0");
  return `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}.${p(d.getMilliseconds(), 3)}`;
}

// ======================== 纯 JS X.509 v3 证书生成 (零依赖) ========================
function derLen(n) {
  if (n < 0x80) return Buffer.from([n]);
  const bytes = [];
  let v = n;
  while (v > 0) {
    bytes.unshift(v & 0xff);
    v >>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function derTag(tag, content) {
  const buf = Buffer.isBuffer(content) ? content : Buffer.concat(content);
  return Buffer.concat([Buffer.from([tag]), derLen(buf.length), buf]);
}

function derSeq(items) {
  return derTag(0x30, items);
}

function derSet(items) {
  return derTag(0x31, items);
}

function derInt(val) {
  let buf;
  if (typeof val === "number") {
    if (val === 0) {
      buf = Buffer.from([0]);
    } else {
      const arr = [];
      let v = val;
      while (v > 0) {
        arr.unshift(v & 0xff);
        v = Math.floor(v / 256);
      }
      buf = Buffer.from(arr);
    }
  } else {
    buf = Buffer.from(val);
    let i = 0;
    while (i < buf.length - 1 && buf[i] === 0) i++;
    buf = buf.subarray(i);
  }
  if (buf[0] & 0x80) buf = Buffer.concat([Buffer.from([0x00]), buf]);
  return derTag(0x02, buf);
}

function derBool(v) {
  return derTag(0x01, Buffer.from([v ? 0xff : 0x00]));
}

function derNull() {
  return Buffer.from([0x05, 0x00]);
}

function derOctet(buf) {
  return derTag(0x04, buf);
}

function derBitString(buf, unusedBits = 0) {
  return derTag(0x03, Buffer.concat([Buffer.from([unusedBits]), buf]));
}

function derOid(oidStr) {
  const parts = oidStr.split(".").map(Number);
  const out = [parts[0] * 40 + parts[1]];
  for (let i = 2; i < parts.length; i++) {
    let v = parts[i];
    if (v === 0) {
      out.push(0);
      continue;
    }
    const tmp = [];
    while (v > 0) {
      tmp.unshift(v & 0x7f);
      v >>= 7;
    }
    for (let j = 0; j < tmp.length - 1; j++) tmp[j] |= 0x80;
    out.push(...tmp);
  }
  return derTag(0x06, Buffer.from(out));
}

function derUtf8(str) {
  return derTag(0x0c, Buffer.from(str, "utf8"));
}

function derTime(date) {
  const p = (n, w = 2) => String(n).padStart(w, "0");
  const y = date.getUTCFullYear();
  const body =
    p(date.getUTCMonth() + 1) +
    p(date.getUTCDate()) +
    p(date.getUTCHours()) +
    p(date.getUTCMinutes()) +
    p(date.getUTCSeconds()) +
    "Z";
  if (y >= 1950 && y <= 2049) {
    return derTag(0x17, Buffer.from(p(y % 100) + body, "ascii"));
  }
  return derTag(0x18, Buffer.from(p(y, 4) + body, "ascii"));
}

function derName(entries) {
  return derSeq(
    entries.map(([oid, val]) => derSet([derSeq([derOid(oid), derUtf8(val)])]))
  );
}

function derExt(oid, critical, valueDer) {
  const items = [derOid(oid)];
  if (critical) items.push(derBool(true));
  items.push(derOctet(valueDer));
  return derSeq(items);
}

function spkiKeyId(pubKeyObj) {
  const spki = pubKeyObj.export({ type: "spki", format: "der" });
  return crypto.createHash("sha1").update(spki).digest();
}

function toPem(derBuf, label) {
  const b64 = derBuf.toString("base64");
  const lines = b64.match(/.{1,64}/g) || [];
  return `-----BEGIN ${label}-----\n${lines.join("\n")}\n-----END ${label}-----\n`;
}

function buildSignedCert({ subject, issuer, publicKey, signerKey, days, extensions }) {
  const serial = crypto.randomBytes(16);
  serial[0] &= 0x7f;
  if (serial[0] === 0) serial[0] = 1;

  const now = new Date();
  const notBefore = new Date(now.getTime() - 24 * 3600 * 1000);
  const notAfter = new Date(now.getTime() + days * 24 * 3600 * 1000);

  const algId = derSeq([derOid("1.2.840.113549.1.1.11"), derNull()]); // sha256WithRSAEncryption
  const spkiDer = publicKey.export({ type: "spki", format: "der" });

  const tbs = derSeq([
    derTag(0xa0, derInt(2)), // v3
    derInt(serial),
    algId,
    issuer,
    derSeq([derTime(notBefore), derTime(notAfter)]),
    subject,
    spkiDer,
    derTag(0xa3, derSeq(extensions)),
  ]);

  const signer = crypto.createSign("SHA256");
  signer.update(tbs);
  const sig = signer.sign(signerKey);

  return derSeq([tbs, algId, derBitString(sig, 0)]);
}

function ensureCerts(mitmHosts) {
  fs.mkdirSync(CERTS_DIR, { recursive: true });
  const caKeyPath = path.join(CERTS_DIR, "ca_key.pem");
  const caCertPath = path.join(CERTS_DIR, "ca_cert.pem");
  const leafKeyPath = path.join(CERTS_DIR, "leaf_key.pem");
  const leafCertPath = path.join(CERTS_DIR, "leaf_cert.pem");
  const metaPath = path.join(CERTS_DIR, "hosts.json");

  const hostsList = [...mitmHosts].sort();
  let caKeyObj, caPubObj, caNameDer;

  if (fs.existsSync(caKeyPath) && fs.existsSync(caCertPath)) {
    caKeyObj = crypto.createPrivateKey(fs.readFileSync(caKeyPath));
    caPubObj = crypto.createPublicKey(caKeyObj);
  } else {
    const pair = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
    caKeyObj = pair.privateKey;
    caPubObj = pair.publicKey;
    caNameDer = derName([
      ["2.5.4.3", "Antigravity Local H2 KeepAlive CA"],
      ["2.5.4.10", "Local User Proxy"],
    ]);
    const caKeyId = spkiKeyId(caPubObj);
    const caCertDer = buildSignedCert({
      subject: caNameDer,
      issuer: caNameDer,
      publicKey: caPubObj,
      signerKey: caKeyObj,
      days: 3650,
      extensions: [
        derExt("2.5.29.19", true, derSeq([derBool(true), derInt(0)])), // BasicConstraints CA:TRUE, pathlen:0
        derExt("2.5.29.15", true, derBitString(Buffer.from([0x86]), 1)), // digitalSignature + keyCertSign + cRLSign
        derExt("2.5.29.14", false, derOctet(caKeyId)), // SKI
      ],
    });
    fs.writeFileSync(caKeyPath, caKeyObj.export({ type: "pkcs8", format: "pem" }), { mode: 0o600 });
    fs.writeFileSync(caCertPath, toPem(caCertDer, "CERTIFICATE"));
  }

  let needLeaf = !(fs.existsSync(leafKeyPath) && fs.existsSync(leafCertPath) && fs.existsSync(metaPath));
  if (!needLeaf) {
    try {
      const saved = JSON.parse(fs.readFileSync(metaPath, "utf8"));
      if (JSON.stringify(saved.hosts) !== JSON.stringify(hostsList)) needLeaf = true;
      const x509 = new crypto.X509Certificate(fs.readFileSync(leafCertPath));
      const exp = new Date(x509.validTo).getTime();
      if (!Number.isFinite(exp) || exp - Date.now() < 30 * 86400 * 1000) needLeaf = true;
    } catch {
      needLeaf = true;
    }
  }

  if (needLeaf) {
    const leafPair = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
    const issuerDer = derName([
      ["2.5.4.3", "Antigravity Local H2 KeepAlive CA"],
      ["2.5.4.10", "Local User Proxy"],
    ]);
    const subjectDer = derName([["2.5.4.3", hostsList[0] || "daily-cloudcode-pa.googleapis.com"]]);
    const caKeyId = spkiKeyId(caPubObj);
    const leafKeyId = spkiKeyId(leafPair.publicKey);
    const sanDer = derSeq(hostsList.map((h) => derTag(0x82, Buffer.from(h, "ascii")))); // dNSName

    const leafCertDer = buildSignedCert({
      subject: subjectDer,
      issuer: issuerDer,
      publicKey: leafPair.publicKey,
      signerKey: caKeyObj,
      days: 800,
      extensions: [
        derExt("2.5.29.19", true, derSeq([])), // CA:FALSE
        derExt("2.5.29.15", true, derBitString(Buffer.from([0xa0]), 5)), // digitalSignature + keyEncipherment
        derExt("2.5.29.37", false, derSeq([derOid("1.3.6.1.5.5.7.3.1")])), // serverAuth
        derExt("2.5.29.17", false, sanDer), // SAN
        derExt("2.5.29.14", false, derOctet(leafKeyId)), // SKI
        derExt("2.5.29.35", false, derSeq([derTag(0x80, caKeyId)])), // AKI
      ],
    });
    fs.writeFileSync(leafKeyPath, leafPair.privateKey.export({ type: "pkcs8", format: "pem" }), { mode: 0o600 });
    fs.writeFileSync(leafCertPath, toPem(leafCertDer, "CERTIFICATE"));
    fs.writeFileSync(metaPath, JSON.stringify({ hosts: hostsList }, null, 2));
  }

  return {
    caCertPath,
    leafKey: fs.readFileSync(leafKeyPath),
    leafCert: fs.readFileSync(leafCertPath),
  };
}

// ======================== 上游 VPN/代理自动识别与拨号 ========================
function parseProxyUrl(raw, selfPort) {
  if (!raw) return null;
  let s = raw.trim();
  if (!s || s.toLowerCase() === "direct" || s.toLowerCase() === "none") return null;

  // 处理 Windows 注册表格式如 "http=127.0.0.1:7890;https=127.0.0.1:7890" 或 "socks=127.0.0.1:10808"
  if (s.includes("=") && !s.includes("://")) {
    const map = {};
    for (const part of s.split(";")) {
      const idx = part.indexOf("=");
      if (idx > 0) map[part.slice(0, idx).trim().toLowerCase()] = part.slice(idx + 1).trim();
    }
    if (map.https) s = `http://${map.https}`;
    else if (map.http) s = `http://${map.http}`;
    else if (map.socks) s = `socks5://${map.socks}`;
    else return null;
  } else if (!s.includes("://")) {
    s = `http://${s}`;
  }

  try {
    const u = new URL(s);
    const proto = u.protocol.replace(":", "").toLowerCase();
    const host = u.hostname;
    const port = Number(u.port || (proto.startsWith("socks") ? 1080 : 80));
    if (!host || !port) return null;
    if ((host === "127.0.0.1" || host === "localhost") && port === selfPort) return null;
    return {
      proto: proto.startsWith("socks") ? "socks5" : "http",
      host,
      port,
      raw: `${proto.startsWith("socks") ? "socks5" : "http"}://${host}:${port}`,
    };
  } catch {
    return null;
  }
}

function detectWindowsSystemProxy(selfPort) {
  try {
    const out = execFileSync(
      "reg.exe",
      ["query", "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings"],
      { encoding: "utf8", windowsHide: true, timeout: 3000 }
    );
    const mEnable = out.match(/ProxyEnable\s+REG_DWORD\s+0x([0-9a-fA-F]+)/i);
    if (!mEnable || parseInt(mEnable[1], 16) !== 1) return null;
    const mSrv = out.match(/ProxyServer\s+REG_SZ\s+(.+)/i);
    if (!mSrv) return null;
    return parseProxyUrl(mSrv[1].trim(), selfPort);
  } catch {
    return null;
  }
}

function resolveUpstreamProxy(upstreamOpt, selfPort) {
  if (upstreamOpt && upstreamOpt !== "auto") {
    return parseProxyUrl(upstreamOpt, selfPort);
  }
  for (const k of ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"]) {
    const p = parseProxyUrl(process.env[k], selfPort);
    if (p) return p;
  }
  return detectWindowsSystemProxy(selfPort);
}

function dialTcp(host, port, timeoutMs = 15000) {
  return new Promise((resolve, reject) => {
    const sock = net.connect({ host, port });
    const timer = setTimeout(() => {
      sock.destroy(new Error(`TCP connect timeout to ${host}:${port}`));
    }, timeoutMs);
    sock.once("connect", () => {
      clearTimeout(timer);
      sock.setNoDelay(true);
      resolve(sock);
    });
    sock.once("error", (err) => {
      clearTimeout(timer);
      reject(err);
    });
  });
}

async function dialViaHttpConnect(proxy, targetHost, targetPort) {
  const sock = await dialTcp(proxy.host, proxy.port);
  return new Promise((resolve, reject) => {
    let buf = Buffer.alloc(0);
    const timer = setTimeout(() => {
      sock.destroy(new Error(`Upstream HTTP CONNECT timeout (${proxy.raw})`));
    }, 15000);

    const onData = (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      const endIdx = buf.indexOf("\r\n\r\n");
      if (endIdx === -1) return;
      cleanup();
      const firstLine = buf.subarray(0, buf.indexOf("\r\n")).toString("ascii");
      if (!/^HTTP\/1\.[01]\s+200\b/.test(firstLine)) {
        sock.destroy();
        reject(new Error(`Upstream proxy rejected CONNECT: ${firstLine}`));
        return;
      }
      const rest = buf.subarray(endIdx + 4);
      if (rest.length > 0) sock.unshift(rest);
      resolve(sock);
    };
    const onErr = (err) => {
      cleanup();
      reject(err);
    };
    const onClose = () => {
      cleanup();
      reject(new Error("Upstream HTTP proxy closed during CONNECT"));
    };
    const cleanup = () => {
      clearTimeout(timer);
      sock.off("data", onData);
      sock.off("error", onErr);
      sock.off("close", onClose);
    };

    sock.on("data", onData);
    sock.on("error", onErr);
    sock.on("close", onClose);
    sock.write(
      `CONNECT ${targetHost}:${targetPort} HTTP/1.1\r\nHost: ${targetHost}:${targetPort}\r\nProxy-Connection: Keep-Alive\r\n\r\n`
    );
  });
}

async function dialViaSocks5(proxy, targetHost, targetPort) {
  const sock = await dialTcp(proxy.host, proxy.port);
  let buf = Buffer.alloc(0);
  let waiter = null;
  let closedErr = null;

  const onData = (chunk) => {
    buf = Buffer.concat([buf, chunk]);
    if (waiter && buf.length >= waiter.n) {
      const w = waiter;
      waiter = null;
      clearTimeout(w.timer);
      const out = buf.subarray(0, w.n);
      buf = buf.subarray(w.n);
      w.resolve(out);
    }
  };
  const onErr = (e) => {
    closedErr = e;
    if (waiter) {
      const w = waiter;
      waiter = null;
      clearTimeout(w.timer);
      w.reject(e);
    }
  };
  const onClose = () => onErr(new Error("SOCKS5 closed early"));

  sock.on("data", onData);
  sock.on("error", onErr);
  sock.on("close", onClose);

  const readN = (n) =>
    new Promise((resolve, reject) => {
      if (buf.length >= n) {
        const out = buf.subarray(0, n);
        buf = buf.subarray(n);
        resolve(out);
        return;
      }
      if (closedErr) {
        reject(closedErr);
        return;
      }
      const timer = setTimeout(() => {
        waiter = null;
        sock.destroy();
        reject(new Error("SOCKS5 handshake timeout"));
      }, 15000);
      waiter = { n, resolve, reject, timer };
    });

  try {
    sock.write(Buffer.from([0x05, 0x01, 0x00]));
    const auth = await readN(2);
    if (auth[0] !== 0x05 || auth[1] !== 0x00) {
      throw new Error(`SOCKS5 auth failed: ${auth.toString("hex")}`);
    }

    const hb = Buffer.from(targetHost, "ascii");
    const portBuf = Buffer.alloc(2);
    portBuf.writeUInt16BE(targetPort, 0);
    sock.write(Buffer.concat([Buffer.from([0x05, 0x01, 0x00, 0x03, hb.length]), hb, portBuf]));

    const hdr = await readN(4);
    if (hdr[0] !== 0x05 || hdr[1] !== 0x00) {
      throw new Error(`SOCKS5 connect failed (rep=${hdr[1]})`);
    }
    if (hdr[3] === 0x01) await readN(6);
    else if (hdr[3] === 0x03) {
      const ln = (await readN(1))[0];
      await readN(ln + 2);
    } else if (hdr[3] === 0x04) await readN(18);
  } catch (err) {
    sock.off("data", onData);
    sock.off("error", onErr);
    sock.off("close", onClose);
    sock.destroy();
    throw err;
  }

  sock.pause();
  sock.off("data", onData);
  sock.off("error", onErr);
  sock.off("close", onClose);
  if (buf.length > 0) sock.unshift(buf);
  return sock;
}

async function dialUpstream(upstreamProxy, targetHost, targetPort) {
  if (!upstreamProxy) return dialTcp(targetHost, targetPort);
  if (upstreamProxy.proto === "socks5") return dialViaSocks5(upstreamProxy, targetHost, targetPort);
  return dialViaHttpConnect(upstreamProxy, targetHost, targetPort);
}

// ======================== HTTP/2 心跳连接池与代理服务 ========================
function createKeepAliveProxy(opts, certs, upstreamProxy) {
  const sharedSecureCtx = tls.createSecureContext({
    key: certs.leafKey,
    cert: certs.leafCert,
  });

  const log = (...args) => {
    if (!opts.quiet) console.log(`[${nowStr()}]`, ...args);
  };

  const h2Pool = new Map();

  function cleanupEntry(entry) {
    if (entry.timer) {
      clearInterval(entry.timer);
      entry.timer = null;
    }
    if (h2Pool.get(entry.origin) === entry) {
      h2Pool.delete(entry.origin);
    }
  }

  async function getH2Session(targetHost, targetPort) {
    const origin = `https://${targetHost}:${targetPort}`;
    const existing = h2Pool.get(origin);
    if (existing) {
      if (existing.connecting) return existing.connecting;
      if (!existing.session.closed && !existing.session.destroyed) return existing;
    }

    const entry = {
      origin,
      session: null,
      lastActivityMs: Date.now(),
      lastStreamEndMs: Date.now(),
      activeStreams: 0,
      pingInFlight: false,
      timer: null,
      connecting: null,
    };

    entry.connecting = (async () => {
      let session;
      if (!upstreamProxy) {
        session = http2.connect(origin, { ALPNProtocols: ["h2"] });
      } else {
        const rawSock = await dialUpstream(upstreamProxy, targetHost, targetPort);
        const tlsSock = tls.connect({
          socket: rawSock,
          servername: targetHost,
          ALPNProtocols: ["h2"],
        });
        session = http2.connect(origin, {
          createConnection: () => tlsSock,
        });
      }

      entry.session = session;
      entry.connecting = null;

      session.on("connect", () => {
        entry.lastActivityMs = Date.now();
        log(`[H2] 已连接 ${origin} (alpn=${session.alpnProtocol || "h2"})`);
      });
      session.on("goaway", (code) => {
        log(`[H2] 收到 GOAWAY ${origin} code=${code}`);
        if (h2Pool.get(origin) === entry) h2Pool.delete(origin);
      });
      session.on("error", (err) => {
        log(`[H2] 会话异常 ${origin}: ${err.message}`);
        cleanupEntry(entry);
      });
      session.on("close", () => {
        cleanupEntry(entry);
      });

      entry.timer = setInterval(() => {
        if (session.closed || session.destroyed) {
          cleanupEntry(entry);
          return;
        }
        const now = Date.now();
        const idleFor = now - entry.lastActivityMs;
        const noStreamFor = now - entry.lastStreamEndMs;

        if (entry.activeStreams === 0 && noStreamFor > SESSION_IDLE_CLOSE_MS) {
          log(`[H2] 空闲超过 ${Math.round(noStreamFor / 1000)}s，释放连接 ${origin}`);
          try {
            session.close();
          } catch {}
          cleanupEntry(entry);
          return;
        }

        if (idleFor >= opts.pingMs && !entry.pingInFlight) {
          entry.pingInFlight = true;
          let timedOut = false;
          const pingTimer = setTimeout(() => {
            timedOut = true;
            entry.pingInFlight = false;
            log(`[H2] PING 超时 ${origin}，销毁死连接`);
            try {
              session.destroy(new Error("HTTP/2 PING timeout"));
            } catch {}
            cleanupEntry(entry);
          }, PING_TIMEOUT_MS);

          const sentAt = Date.now();
          const ok = session.ping((err, duration) => {
            clearTimeout(pingTimer);
            entry.pingInFlight = false;
            if (timedOut) return;
            if (err) {
              log(`[H2] PING 失败 ${origin}: ${err.message}`);
              return;
            }
            entry.lastActivityMs = Date.now();
            log(
              `[H2] ♥ PING ACK ${origin} (${Math.round(duration ?? Date.now() - sentAt)}ms, 活跃流=${entry.activeStreams})`
            );
          });
          if (!ok) {
            clearTimeout(pingTimer);
            entry.pingInFlight = false;
          }
        }
      }, IDLE_SWEEP_MS);
      entry.timer.unref?.();

      return entry;
    })();

    h2Pool.set(origin, entry);
    try {
      return await entry.connecting;
    } catch (err) {
      cleanupEntry(entry);
      throw err;
    }
  }

  function forwardToHttp2(targetHost, targetPort, clientReq, clientRes) {
    const reqPath = clientReq.url || "/";
    const method = clientReq.method || "GET";
    const startedAt = Date.now();

    // 在上游建连完成前先暂存请求体分片，避免丢失数据
    const earlyChunks = [];
    let reqEnded = false;
    let h2Stream = null;
    let activeEntry = null;
    let headersSent = false;
    let finished = false;

    const releaseStream = () => {
      if (!finished && activeEntry) {
        finished = true;
        activeEntry.activeStreams = Math.max(0, activeEntry.activeStreams - 1);
        activeEntry.lastStreamEndMs = Date.now();
      }
    };

    clientReq.on("data", (chunk) => {
      if (activeEntry) activeEntry.lastActivityMs = Date.now();
      if (h2Stream) {
        if (!h2Stream.writableEnded) h2Stream.write(chunk);
      } else {
        earlyChunks.push(chunk);
      }
    });
    clientReq.on("end", () => {
      reqEnded = true;
      if (activeEntry) activeEntry.lastActivityMs = Date.now();
      if (h2Stream && !h2Stream.writableEnded) h2Stream.end();
    });
    clientReq.on("aborted", () => {
      releaseStream();
      if (h2Stream) {
        try {
          h2Stream.close(http2.constants.NGHTTP2_CANCEL);
        } catch {}
      }
    });
    clientReq.on("error", (err) => {
      releaseStream();
      if (h2Stream) {
        try {
          h2Stream.destroy(err);
        } catch {}
      }
    });
    clientRes.on("close", () => {
      if (!clientRes.writableFinished) {
        releaseStream();
        if (h2Stream) {
          try {
            h2Stream.close(http2.constants.NGHTTP2_CANCEL);
          } catch {}
        }
      }
    });

    (async () => {
      try {
        const entry = await getH2Session(targetHost, targetPort);
        activeEntry = entry;

        const h2Headers = {
          ":method": method,
          ":path": reqPath,
          ":scheme": "https",
          ":authority": targetPort === 443 ? targetHost : `${targetHost}:${targetPort}`,
        };
        for (const [rawKey, val] of Object.entries(clientReq.headers)) {
          if (val === undefined) continue;
          const k = rawKey.toLowerCase();
          if (k === "host" || k.startsWith(":") || HOP_BY_HOP_HEADERS.has(k)) continue;
          h2Headers[k] = val;
        }

        entry.activeStreams += 1;
        entry.lastActivityMs = Date.now();
        h2Stream = entry.session.request(h2Headers);

        h2Stream.on("response", (headers) => {
          entry.lastActivityMs = Date.now();
          const status = Number(headers[":status"] || 502);
          const outHeaders = {};
          for (const [k, v] of Object.entries(headers)) {
            if (k.startsWith(":")) continue;
            if (HOP_BY_HOP_HEADERS.has(k.toLowerCase())) continue;
            outHeaders[k] = v;
          }
          headersSent = true;
          log(`[REQ] ${method} ${targetHost}${reqPath.slice(0, 80)} -> H2 ${status} (+${Date.now() - startedAt}ms)`);
          clientRes.writeHead(status, outHeaders);
          clientRes.flushHeaders();
        });

        h2Stream.on("data", (chunk) => {
          entry.lastActivityMs = Date.now();
          if (!clientRes.writableEnded) {
            const ok = clientRes.write(chunk);
            if (!ok) {
              h2Stream.pause();
              clientRes.once("drain", () => h2Stream.resume());
            }
          }
        });

        h2Stream.on("end", () => {
          entry.lastActivityMs = Date.now();
          releaseStream();
          log(`[OK ] ${method} ${targetHost}${reqPath.slice(0, 80)} (${Date.now() - startedAt}ms)`);
          if (!clientRes.writableEnded) clientRes.end();
        });

        h2Stream.on("error", (err) => {
          releaseStream();
          log(`[ERR] H2流异常 ${targetHost}${reqPath.slice(0, 60)}: ${err.message}`);
          if (!headersSent && !clientRes.headersSent) {
            clientRes.writeHead(502, { "content-type": "text/plain" });
            clientRes.end(`Upstream H2 error: ${err.message}`);
          } else if (!clientRes.destroyed) {
            clientRes.destroy(err);
          }
        });

        for (const c of earlyChunks) {
          if (!h2Stream.writableEnded) h2Stream.write(c);
        }
        earlyChunks.length = 0;
        if (reqEnded && !h2Stream.writableEnded) h2Stream.end();
      } catch (err) {
        releaseStream();
        log(`[ERR] 上游连接失败 ${targetHost}:${targetPort}: ${err.message}`);
        if (!clientRes.headersSent) {
          clientRes.writeHead(502, { "content-type": "text/plain" });
          clientRes.end(`Upstream connect error: ${err.message}`);
        }
      }
    })();
  }

  const server = http.createServer((clientReq, clientRes) => {
    let targetUrl;
    try {
      targetUrl = new URL(
        clientReq.url.startsWith("http")
          ? clientReq.url
          : `http://${clientReq.headers.host || "127.0.0.1"}${clientReq.url}`
      );
    } catch (e) {
      clientRes.writeHead(400);
      clientRes.end(`Bad URL: ${e.message}`);
      return;
    }

    const outHeaders = { ...clientReq.headers };
    delete outHeaders["proxy-connection"];
    const isLoopback = ["127.0.0.1", "localhost", "::1"].includes(targetUrl.hostname.toLowerCase());

    const reqOpts =
      !isLoopback && upstreamProxy && upstreamProxy.proto === "http"
        ? {
            hostname: upstreamProxy.host,
            port: upstreamProxy.port,
            path: targetUrl.toString(),
            method: clientReq.method,
            headers: outHeaders,
          }
        : {
            hostname: targetUrl.hostname,
            port: targetUrl.port || 80,
            path: `${targetUrl.pathname}${targetUrl.search}`,
            method: clientReq.method,
            headers: outHeaders,
          };

    const upReq = http.request(reqOpts, (upRes) => {
      clientRes.writeHead(upRes.statusCode || 502, upRes.headers);
      upRes.pipe(clientRes);
    });
    upReq.on("error", (err) => {
      if (!clientRes.headersSent) clientRes.writeHead(502);
      clientRes.end(`Forward error: ${err.message}`);
    });
    clientReq.pipe(upReq);
  });

  server.on("connect", (req, clientSocket, head) => {
    const [rawHost, rawPort] = (req.url || "").split(":");
    const host = (rawHost || "").toLowerCase();
    const port = Number(rawPort || "443");
    if (!host || !port) {
      clientSocket.end("HTTP/1.1 400 Bad Request\r\n\r\n");
      return;
    }

    if (opts.mitmHosts.has(host) && port === 443) {
      clientSocket.write(
        "HTTP/1.1 200 Connection Established\r\nProxy-Agent: agy-h2-keepalive\r\n\r\n"
      );
      const tlsSock = new tls.TLSSocket(clientSocket, {
        isServer: true,
        secureContext: sharedSecureCtx,
        ALPNProtocols: ["http/1.1"],
      });
      if (head && head.length > 0) tlsSock.unshift(head);
      tlsSock.on("error", (err) => {
        if (err.code !== "ECONNRESET") log(`[TLS] ${host}: ${err.message}`);
      });

      const innerHttp = http.createServer((innerReq, innerRes) => {
        forwardToHttp2(host, port, innerReq, innerRes);
      });
      innerHttp.requestTimeout = 0;
      innerHttp.headersTimeout = 0;
      innerHttp.keepAliveTimeout = 600000;
      innerHttp.emit("connection", tlsSock);
      return;
    }

    // 非目标域名：纯 TCP 透传（自动跟随 TUN 或上游代理）
    const isLoopback = ["127.0.0.1", "localhost", "::1"].includes(host);
    dialUpstream(isLoopback ? null : upstreamProxy, host, port)
      .then((upstream) => {
        clientSocket.write(
          "HTTP/1.1 200 Connection Established\r\nProxy-Agent: agy-h2-keepalive\r\n\r\n"
        );
        if (head && head.length > 0) upstream.write(head);
        upstream.pipe(clientSocket);
        clientSocket.pipe(upstream);
        upstream.on("error", () => {
          if (!clientSocket.destroyed) clientSocket.destroy();
        });
        clientSocket.on("error", () => {
          if (!upstream.destroyed) upstream.destroy();
        });
      })
      .catch((err) => {
        log(`[TUNNEL] ${host}:${port} 失败: ${err.message}`);
        if (!clientSocket.destroyed) clientSocket.end("HTTP/1.1 502 Bad Gateway\r\n\r\n");
      });
  });

  server.requestTimeout = 0;
  server.headersTimeout = 0;

  return { server, h2Pool };
}

// ======================== 自动查找 Antigravity.exe ========================
function findAntigravityExe() {
  if (process.env.ANTIGRAVITY_EXE && fs.existsSync(process.env.ANTIGRAVITY_EXE)) {
    return process.env.ANTIGRAVITY_EXE;
  }

  // 1. 尝试从正在运行的进程路径获取
  try {
    const out = execFileSync(
      "powershell.exe",
      [
        "-NoProfile",
        "-Command",
        "(Get-Process -Name Antigravity -ErrorAction SilentlyContinue | Select-Object -First 1).Path",
      ],
      { encoding: "utf8", windowsHide: true, timeout: 4000 }
    ).trim();
    if (out && fs.existsSync(out)) return out;
  } catch {}

  // 2. 尝试从 Antigravity 自身生成的 agy-node.cmd 提取真实安装路径（支持任意自定义盘符）
  try {
    const agyNodeCmd = path.join(process.env.APPDATA || "", "Antigravity", "bin", "agy-node.cmd");
    if (fs.existsSync(agyNodeCmd)) {
      const txt = fs.readFileSync(agyNodeCmd, "utf8");
      const m = txt.match(/"([^"\r\n]+Antigravity\.exe)"/i);
      if (m && fs.existsSync(m[1])) return m[1];
    }
  } catch {}

  // 3. 尝试从 Windows 卸载注册表获取（支持任意自定义安装路径）
  for (const hive of [
    "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
    "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
  ]) {
    try {
      const out = execFileSync("reg.exe", ["query", hive, "/s", "/f", "Antigravity.exe"], {
        encoding: "utf8",
        windowsHide: true,
        timeout: 4000,
      });
      const m = out.match(/([A-Za-z]:\\[^\r\n",]*?Antigravity\.exe)/i);
      if (m && fs.existsSync(m[1])) return m[1];
    } catch {}
  }

  // 4. 系统默认安装目录兜底
  const candidates = [
    path.join(process.env.LOCALAPPDATA || "", "Programs", "Antigravity", "Antigravity.exe"),
    path.join(process.env.ProgramFiles || "C:\\Program Files", "Antigravity", "Antigravity.exe"),
  ];
  for (const c of candidates) {
    if (c && fs.existsSync(c)) return c;
  }
  return null;
}

function isAntigravityRunning() {
  try {
    const out = execFileSync("tasklist.exe", ["/FI", "IMAGENAME eq Antigravity.exe", "/NH"], {
      encoding: "utf8",
      windowsHide: true,
      timeout: 3000,
    });
    return /Antigravity\.exe/i.test(out);
  } catch {
    return false;
  }
}

function killAntigravity() {
  try {
    execFileSync("taskkill.exe", ["/F", "/IM", "Antigravity.exe", "/T"], {
      windowsHide: true,
      stdio: "ignore",
      timeout: 5000,
    });
  } catch {}
}

function askLine(promptText) {
  return new Promise((resolve) => {
    const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
    rl.question(promptText, (ans) => {
      rl.close();
      resolve(ans.trim());
    });
  });
}

// ======================== 内置自检模式 (--test) ========================
async function runSelfTest(opts, certs, upstreamProxy) {
  const testPort = opts.port === DEFAULT_PORT ? 18769 : opts.port;
  const testOpts = { ...opts, port: testPort, pingMs: Math.min(opts.pingMs, 10000) };
  const { server } = createKeepAliveProxy(testOpts, certs, upstreamProxy);

  await new Promise((res, rej) => {
    server.once("error", rej);
    server.listen(testPort, LISTEN_HOST, res);
  });

  const viaProxy = (host, pathStr, caPem) =>
    new Promise((resolve, reject) => {
      const raw = net.connect(testPort, LISTEN_HOST, () => {
        raw.write(`CONNECT ${host}:443 HTTP/1.1\r\nHost: ${host}:443\r\n\r\n`);
      });
      let hdrBuf = Buffer.alloc(0);
      const onData = (c) => {
        hdrBuf = Buffer.concat([hdrBuf, c]);
        const idx = hdrBuf.indexOf("\r\n\r\n");
        if (idx === -1) return;
        raw.off("data", onData);
        const connLine = hdrBuf.subarray(0, hdrBuf.indexOf("\r\n")).toString("ascii");
        if (!/^HTTP\/1\.[01]\s+200\b/.test(connLine)) {
          raw.destroy();
          reject(new Error(`CONNECT 失败: ${connLine}`));
          return;
        }
        const tlsSock = tls.connect({
          socket: raw,
          servername: host,
          ca: caPem ? [caPem] : undefined,
          ALPNProtocols: ["http/1.1"],
        });
        tlsSock.on("secureConnect", () => {
          tlsSock.write(`GET ${pathStr} HTTP/1.1\r\nHost: ${host}\r\nConnection: close\r\n\r\n`);
        });
        let body = Buffer.alloc(0);
        tlsSock.on("data", (d) => (body = Buffer.concat([body, d])));
        tlsSock.on("end", () => {
          const line = body.subarray(0, body.indexOf("\r\n")).toString("ascii");
          resolve({ statusLine: line, bytes: body.length });
        });
        tlsSock.on("error", reject);
      };
      raw.on("data", onData);
      raw.on("error", reject);
    });

  try {
    const caPem = fs.readFileSync(certs.caCertPath);
    console.log(`[自检 1/3] 测试 CloudCode HTTP/1.1 -> HTTP/2 + 本地 CA 校验...`);
    const t0 = Date.now();
    const r1 = await viaProxy("daily-cloudcode-pa.googleapis.com", "/", caPem);
    if (!/^HTTP\/1\.[01]\s+(200|404)\b/.test(r1.statusLine)) {
      throw new Error(`自检 1/3 失败: ${r1.statusLine}`);
    }
    console.log(`  通过 (${Date.now() - t0}ms): ${r1.statusLine} (${r1.bytes}B)`);

    console.log(`[自检 2/3] 测试非目标域名直通透传 (www.google.com, 系统根证书)...`);
    const r2 = await viaProxy("www.google.com", "/generate_204", null);
    if (!/^HTTP\/1\.[01]\s+204\b/.test(r2.statusLine)) {
      throw new Error(`自检 2/3 失败: ${r2.statusLine}`);
    }
    console.log(`  通过: ${r2.statusLine}`);

    console.log(`[自检 3/3] 静默等待 ${opts.testWaitSec} 秒，验证 H2 PING 心跳保活跨过 30s 断流阈值...`);
    await new Promise((r) => setTimeout(r, opts.testWaitSec * 1000));
    const t1 = Date.now();
    const r3 = await viaProxy("daily-cloudcode-pa.googleapis.com", "/", caPem);
    if (!/^HTTP\/1\.[01]\s+(200|404)\b/.test(r3.statusLine)) {
      throw new Error(`自检 3/3 失败: ${r3.statusLine}`);
    }
    console.log(`  通过 (${Date.now() - t1}ms 复用长连接): ${r3.statusLine} (${r3.bytes}B)`);
    console.log("\n✅ 自检全部通过！你的 VPN + 本地 HTTP/2 心跳保活链路工作正常。");
  } finally {
    server.close();
  }
}

// ======================== 主入口 ========================
async function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.help) {
    printHelp();
    return;
  }

  console.log("============================================================");
  console.log("  Antigravity HTTP/2 心跳保活代理 (防代理节点 30s 静默 EOF)");
  console.log("============================================================");

  const certs = ensureCerts(opts.mitmHosts);
  const upstreamProxy = resolveUpstreamProxy(opts.upstream, opts.port);

  console.log(`运行引擎 : Node ${process.versions.node}`);
  console.log(`本地证书 : ${certs.caCertPath}`);
  console.log(
    `上游出口 : ${upstreamProxy ? `${upstreamProxy.raw} (已自动链入系统/环境代理)` : "直连系统网络 (自动跟随 TUN/VPN)"}`
  );
  console.log(`心跳间隔 : 每 ${opts.pingMs / 1000} 秒发送 HTTP/2 PING`);
  console.log(`保活域名 : ${[...opts.mitmHosts].join(", ")}`);
  console.log("------------------------------------------------------------");

  if (opts.selfTest) {
    await runSelfTest(opts, certs, upstreamProxy);
    process.exit(0);
  }

  const { server } = createKeepAliveProxy(opts, certs, upstreamProxy);
  await new Promise((resolve, reject) => {
    server.once("error", (err) => {
      if (err.code === "EADDRINUSE") {
        reject(new Error(`端口 127.0.0.1:${opts.port} 已被占用（可能已打开一个保活窗口）。可用 --port 指定其他端口。`));
      } else {
        reject(err);
      }
    });
    server.listen(opts.port, LISTEN_HOST, resolve);
  });

  console.log(`[${nowStr()}] 本地保活代理已监听 http://${LISTEN_HOST}:${opts.port}`);

  if (!opts.noLaunch) {
    let agyExe = findAntigravityExe();
    if (!agyExe) {
      const input = await askLine(
        "未自动找到 Antigravity.exe，请把 Antigravity.exe 拖进本窗口后按回车（直接回车则仅保持代理运行）: "
      );
      const cleaned = input.replace(/^"|"$/g, "");
      if (cleaned && fs.existsSync(cleaned)) agyExe = cleaned;
    }

    if (agyExe) {
      if (isAntigravityRunning()) {
        let doRestart = opts.restart;
        if (!doRestart && process.stdin.isTTY) {
          const ans = await askLine(
            "\n检测到 Antigravity 已在运行（不重启无法应用心跳代理）。\n是否现在自动关闭并重启 Antigravity？[Y/n] (直接回车=是): "
          );
          doRestart = ans === "" || /^y/i.test(ans);
        }
        if (doRestart) {
          console.log(`[${nowStr()}] 正在关闭现有 Antigravity...`);
          killAntigravity();
          await new Promise((r) => setTimeout(r, 1500));
        } else {
          console.log(`[${nowStr()}] 未重启现有 Antigravity；请手动完全退出后重新双击本文件，否则不会生效。`);
        }
      }

      console.log(`[${nowStr()}] 正在启动 Antigravity: ${agyExe}`);
      const childEnv = {
        ...process.env,
        AGY_LLM_GATEWAY_PROXY_URL: `http://${LISTEN_HOST}:${opts.port}`,
        AGY_LLM_GATEWAY_CA_CERT: certs.caCertPath,
        AGY_CA_CERT: certs.caCertPath,
      };
      delete childEnv.ELECTRON_RUN_AS_NODE;

      const child = spawn(agyExe, [], {
        env: childEnv,
        detached: true,
        stdio: "ignore",
      });
      child.unref();
    }
  }

  console.log("\n✅ 已就绪！使用 Antigravity 期间请保持本窗口开启（最小化即可），关闭窗口即停止保活代理。\n");
}

main().catch((err) => {
  console.error("\n[启动失败]", err.message || err);
  process.exit(1);
});
