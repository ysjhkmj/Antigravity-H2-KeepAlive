# Antigravity HTTP/2 心跳保活代理

> 解决 Google Antigravity 在模型长时间思考或静默期间，因 HTTP/1.1 连接空闲触发代理节点约 30 秒超时被掐断（`EOF` 断流）的问题。提供 **Windows / macOS 单文件零依赖** 保活脚本。

## 原作者与致谢

- **原作者**：B站UP主 **这可是bbt啊**
- **原视频教程**：https://www.bilibili.com/video/BV1BjCMz1ESk/

本项目的核心排查思路、协议级诊断脚本（`check_antigravity_http2.py`）以及 Windows 版单文件保活代理（`Antigravity_H2_KeepAlive.cmd`）均来自原作者 **这可是bbt啊**。本仓库在此基础上补充了 **macOS 适配版保活代理（`Antigravity_H2_KeepAlive.command`）**、**macOS 适配版协议诊断脚本（`check_antigravity_http2_mac.py`）** 与项目文档整理，方便跨平台用户直接使用。

---

## 问题现象（错误发生情况）

在使用 Google Antigravity 进行复杂编码、工具调用或深度思考（Long Thinking）时，经常出现以下现象：

- 模型思考时间较长，或客户端正在静默等待后端响应（约 30 秒内无应用层字节流动）时，请求突然失败中断；
- 日志或界面报错表现为 **`EOF` 断流**、流式输出意外结束或连接提前重置；
- 通常在使用了空闲超时较短（约 30s）的代理节点、网关或中转服务时尤为频繁。

---

## 原因分析

通过解析 Antigravity 后台 `language_server`（`codeassistclient.newCloudCodeTransport`）的传输层配置，可以发现以下原因：

1. **强制降级使用 HTTP/1.1**：Antigravity 访问 CloudCode / Gemini API 时，在传输层主动剥离了 HTTP/2 支持：
   - 调用 `stripHTTP2NextProto` 删除 TLS ALPN 中的 `"h2"`；
   - 将 `TLSNextProto` 设为空 map，禁用 HTTP/2；
   - 将 `Transport.Protocols` 位掩码强制为仅 HTTP/1.1（`1`），并清零 `ResponseHeaderTimeout`。
2. **缺少空闲保活心跳**：HTTP/1.1 协议本身没有连接层的 PING/心跳帧机制。当模型长思考或流式响应静默超过 30 秒时，TCP 链路没有任何数据包往来，中间代理节点或网关会将其判定为空闲死连接并主动发送 FIN/EOF 切断连接。

---

## 解决方法（工作原理）

本工具在本地 `127.0.0.1`（默认端口 `18765`）启动一个轻量级 HTTPS 代理，在不修改 Antigravity 本体文件、也不改动系统根证书信任库的前提下完成协议升级与保活：

1. **定向拦截与协议升级（HTTP/1.1 → HTTP/2）**：
   - 仅拦截目标 API 域名的 `443` 端口请求：
     - `daily-cloudcode-pa.googleapis.com`
     - `generativelanguage.googleapis.com`
     - `cloudcode-pa.googleapis.com`
   - 本地与 Antigravity 之间使用 HTTP/1.1 通信，代理向真实上游建立 **HTTP/2** 连接池并复用连接。
2. **标准 HTTP/2 PING 心跳保活**：
   - 默认每 **15 秒** 向空闲上游 HTTP/2 会话发送标准 `PING` 帧（10 秒未收到 ACK 则判定死连接并销毁重建；空闲超过 10 分钟无流则自动释放连接），持续刷新链路活跃度，轻松跨过代理节点的 30 秒断流阈值。
3. **非目标流量原样透传**：
   - 其他所有域名直接走纯 TCP 隧道透传，不解包、不拦截 TLS，不影响浏览器、终端或其他软件的正常网络流量。
4. **本地自签 CA 定向注入**：
   - 首次运行时在本地动态生成自签名 CA 与叶子证书（私钥权限 `0600`），**不写入系统受信任根证书库**，仅通过 `AGY_LLM_GATEWAY_PROXY_URL`、`AGY_LLM_GATEWAY_CA_CERT`、`AGY_CA_CERT` 环境变量定向交给 Antigravity 进程使用。

---

## 仓库文件与功能说明

| 文件 | 适用平台 | 功能说明 |
| :--- | :--- | :--- |
| [`Antigravity_H2_KeepAlive.cmd`](Antigravity_H2_KeepAlive.cmd) | Windows | **单文件零依赖保活代理**：优先使用系统 `node.exe`，找不到时自动回退使用 Antigravity 自带 Electron（`ELECTRON_RUN_AS_NODE=1`）；自动读取环境变量与 Windows 注册表系统代理（支持 TUN/VPN）；本地证书存放在 `%LOCALAPPDATA%\AntigravityH2KeepAlive\certs`；自动定位并拉起 `Antigravity.exe` 注入代理环境变量。 |
| [`Antigravity_H2_KeepAlive.command`](Antigravity_H2_KeepAlive.command) | macOS | **单文件零依赖保活代理（macOS 适配版）**：优先使用 Homebrew/系统 `node`，找不到时回退使用 `Antigravity.app` 自带 Electron；自动读取环境变量与 `scutil --proxy` 系统代理（支持 TUN/VPN）；本地证书存放在 `~/Library/Application Support/AntigravityH2KeepAlive/certs`；自动按环境变量、运行进程、`/Applications` 与 Spotlight（`com.google.antigravity`）查找应用；重启时先通过 `osascript` 优雅退出；通过 `launchctl setenv` 注入 GUI 会话环境变量后用 `open -a` 启动，代理退出时自动执行 `launchctl unsetenv` 清理。 |
| [`check_antigravity_http2.py`](check_antigravity_http2.py) | Windows | **协议与超时一键诊断脚本**：静态解析 `language_server.exe`（PE x86_64）的 `.gopclntab` 符号表与反汇编指令，验证官方版本是否仍强制 HTTP/1.1 以及 `streamIdleTimeout` / `ResponseHeaderTimeout` 配置；加 `--network` 可运行约 75 秒空闲连接断流探针。依赖 `pefile` 与 `capstone`（注：当前版本仅支持 Windows PE/x86_64 二进制）。 |
| [`check_antigravity_http2_mac.py`](check_antigravity_http2_mac.py) | macOS | **协议与超时一键诊断脚本（macOS 适配版）**：改编自原作者的 Windows 诊断脚本，纯 Python 标准库零依赖解析 Mach-O Go 二进制（支持 Apple Silicon `arm64` 及 Intel `x86_64` 回退），自动定位 `Antigravity.app` 并检测是否仍强制 HTTP/1.1 与超时配置；支持 `--network` 与 `--network-only` 实测断流探针。 |

---

## 快速使用指南

### 1. Windows

- **日常使用**：直接双击运行 `Antigravity_H2_KeepAlive.cmd`，脚本会自动启动本地保活代理并拉起 Antigravity；若 Antigravity 已在运行，会提示是否自动重启以应用代理。
- **使用期间**：请保持命令行窗口开启（最小化即可），关闭窗口即停止代理。
- **命令行示例**：
  ```bat
  Antigravity_H2_KeepAlive.cmd --test
  Antigravity_H2_KeepAlive.cmd --restart
  ```

### 2. macOS

- **首次赋权**：首次从仓库下载后，在终端执行一次：
  ```bash
  chmod +x Antigravity_H2_KeepAlive.command
  ```
- **日常使用**：双击 `Antigravity_H2_KeepAlive.command`（或在终端执行 `./Antigravity_H2_KeepAlive.command`），脚本会启动本地保活代理并自动拉起 `Antigravity.app`；若检测到 Antigravity 已运行，会询问是否自动退出并重启。
- **使用期间与退出注意**：
  - 使用 Antigravity 期间请保持终端窗口开启（最小化即可）。
  - 按 `Ctrl+C` 或关闭终端窗口停止代理时，脚本会自动执行 `launchctl unsetenv` 清理环境变量；**但已经打开的 Antigravity 进程仍会指向 `127.0.0.1:18765`**，如需在无代理模式下继续使用，请按 `⌘Q` 完全退出 Antigravity 后再正常打开，或重新启动保活脚本。
- **命令行示例**：
  ```bash
  ./Antigravity_H2_KeepAlive.command --test
  ./Antigravity_H2_KeepAlive.command --restart
  ```

### 3. 运行内置自检（`--test`）

启动代理前建议先运行 `--test`，会自动依次验证：
1. `[自检 1/3]` CloudCode 请求成功由本地 HTTP/1.1 升级为上游 HTTP/2，并通过本地 CA 校验；
2. `[自检 2/3]` 非目标域名（`www.google.com/generate_204`）直通透传正常；
3. `[自检 3/3]` 静默等待 40 秒期间持续收到 HTTP/2 PING ACK，跨过 30 秒断流阈值并成功复用长连接。

---

## 常用命令行参数与环境变量

### 命令行参数

| 参数 | 说明 | 默认值 |
| :--- | :--- | :--- |
| `--restart` | 若 Antigravity 已在运行，不询问直接重启并注入代理 | 交互提示 |
| `--no-launch` | 仅启动本地保活代理，不自动启动 Antigravity | 关闭 |
| `--test` | 运行内置三项连通性与 40 秒 PING 保活自检后退出 | 关闭 |
| `--test-wait <秒数>` | 自定义 `--test` 静默等待秒数（最小 15 秒） | `40` |
| `--port <端口>` | 自定义本地代理监听端口 | `18765` |
| `--ping <秒数>` | 自定义 HTTP/2 PING 心跳发送间隔（最小 5 秒） | `15` |
| `--upstream <auto\|direct\|URL>` | 上游出口代理（支持 `http://...` 或 `socks5://...`） | `auto`（自动识别系统/环境代理与 TUN） |
| `--quiet` | 减少终端请求与心跳日志输出 | 关闭 |
| `--help` / `-h` | 显示帮助信息 | - |

### 环境变量

| 变量名 | 说明 |
| :--- | :--- |
| `H2_PROXY_PORT` | 覆盖默认本地监听端口（默认 `18765`） |
| `H2_PING_INTERVAL_MS` | 覆盖心跳间隔（单位毫秒，默认 `15000`） |
| `UPSTREAM_PROXY` | 覆盖上游代理配置（`auto` / `direct` / 代理 URL） |
| `H2_MITM_HOSTS` | 逗号分隔的需要升级为 HTTP/2 保活的域名列表 |
| `ANTIGRAVITY_EXE` | （仅 Windows）手动指定 `Antigravity.exe` 路径 |
| `ANTIGRAVITY_APP` | （仅 macOS）手动指定 `Antigravity.app` 路径 |

### 诊断脚本用法

**Windows（`check_antigravity_http2.py`）：**

```bash
pip install pefile capstone

# 静态检查本地 language_server.exe 的 HTTP/2 与超时配置
python check_antigravity_http2.py --exe "你的路径\Antigravity\resources\bin\language_server.exe"

# 附加实时网络探针（等待约 75 秒验证代理节点是否出现 31s 空闲 EOF）
python -u check_antigravity_http2.py --exe "你的路径\Antigravity\resources\bin\language_server.exe" --network
```

**macOS（`check_antigravity_http2_mac.py`，零依赖）：**

```bash
# 自动定位 /Applications/Antigravity.app 并静态检查 HTTP/2 与超时配置
python3 check_antigravity_http2_mac.py

# 附加实时网络探针（等待约 75 秒验证代理节点是否出现 31s 空闲 EOF）
python3 -u check_antigravity_http2_mac.py --network

# 仅运行网络探针（不检查本地二进制）
python3 -u check_antigravity_http2_mac.py --network-only
```

---

## 安全与隐私说明

- **仅本地回环监听**：代理仅绑定 `127.0.0.1`，不向局域网或公网暴露端口。
- **不污染系统信任库**：本地生成的自签 CA 与证书保存在各自用户数据目录下，仅对 Antigravity 进程生效。
- **最小化拦截范围**：仅对白名单内的 CloudCode / Gemini API 域名执行本地协议转换，其余 HTTPS 连接均直接 TCP 透传。
