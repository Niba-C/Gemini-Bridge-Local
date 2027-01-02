# Gemini Bridge Local (v1.3.0)

**Gemini Bridge Local** 是一个完全运行在本机 macOS（Apple Silicon）上的 **stdio MCP 安全开发桥接器与常驻执行网关**，为 Gemini 桌面端（任务模式）或其他兼容 stdio MCP 的客户端提供受控的本机文件读写、回滚快照、macOS Seatbelt 沙箱终端会话、可选 3D / DCC（Blender、Unreal Engine）工具链以及可选 **受控 SSHv2 远端协同模块**，同时配套原生 SwiftUI 管理应用 **`Gemini Bridge Manager.app`** 和任务模式 Skill。

> 本项目基于 [Sword-New-New/Gemini-Bridge](https://github.com/Sword-New-New/Gemini-Bridge)（MIT）本地化改造与演进。更多版本说明见 [src/docs/RELEASE-1.3.0.md](src/docs/RELEASE-1.3.0.md) 与 [src/docs/RELEASE-1.2.0.md](src/docs/RELEASE-1.2.0.md)，完整验收与修订报告见 [docs/DELIVERY-1.3.0.md](docs/DELIVERY-1.3.0.md)。

---

## 核心特性

- **14 个核心工具 + 6 个可选 3D / DCC 工具 + 6 个可选受控远端 SSH 工具**：
  - **7 个核心只读工具**：`workspace_info`、`list_dir`、`find_files`、`grep_search`、`read_file`（支持文本、图片、PDF 文本提取与页图渲染）、`git_read`（支持 worktree 与子模块）、`check_session`
  - **7 个核心写入与执行工具**：`edit_file`、`write_file`、`apply_patch`（Codex 补丁与统一差异）、`manage_files`、`rollback_change`、`run_command`（支持 Seatbelt 沙箱、后台与 PTY）、`control_session`
  - **6 个可选 3D / DCC 工具（按需启用 `dcc_3d` 模块）**：`inspect_3d_asset`、`render_3d_preview`、`compose_contact_sheet`、`dcc_sessions`、`dcc_live_action`、`dcc_live_exec`
  - **6 个可选受控远端 SSH 工具（按需启用 `remote` 模块，无 `remote_exec` 任意 Shell）**：
    - Gate 0（只读）：`remote_status`、`remote_list_dir`、`remote_http_get`
    - Gate 1（租约或带外审批，Manager 离线 Fail-Closed）：`remote_http_action`、`remote_transfer`、`remote_run_task`
- **四级 macOS Seatbelt 沙箱与带外审批（v1.2.0 引入）**：
  - 支持 **L0**（只读沙箱）、**L1**（标准开发沙箱，默认隔离凭据与特权套接字）、**L2**（按需预设/域名/目录定向放行）与 **L3**（免沙箱破窗，租约硬上限 ≤15 分钟并支持一键熔断）。
  - 内置本机 `asyncio` HTTP/CONNECT + SOCKS5 域名白名单出口代理，配合 `/usr/bin/log stream` 实现双信道确定性拦截归因（`COMMAND_ERROR` vs `SANDBOX_BLOCKED`）。
  - 结构化 `elevation` 审批票据绑定规范化参数 SHA-256（同步等待 8 秒，支持 `check_session(ticket_id=..., wait_seconds=...)` 最长 12 秒长轮询，弹窗 5 分钟有效），拒绝后写入跨会话拒绝指纹防循环。
- **受控 SSHv2 远端协同架构（v1.3.0 新增）**：
  - **进程内 `asyncssh==2.26.0` + `h11` 内存流**：零 CLI 参数注入、零 Mac 本机监听 TCP 端口，禁用 `~/.ssh/config`、`~/.ssh/known_hosts` 与 `SSH_AUTH_SOCK`。
  - **双密钥分权与离线指纹锁定**：`worker` 负责 `direct-tcpip` 回环 HTTP 转发与零 Shell 任务分发器（`dispatch.py`，Windows 64-bit Job Object / POSIX 进程组）；`sftp` 仅限 `ForceCommand internal-sftp` + `ChrootDirectory`；严格锁定 Ed25519 主机指纹（零 TOFU）。
  - **ComfyUI L7 加固与资产传输**：默认拒放危险路由与节点，支持 `json_body_local_path` 读取工作区 JSON 工作流（上限 4 MiB），`comfy_output` 默认放行 `.glb` / `.gltf`，`/view` 流式二进制落盘上限 64 MiB 并生成 `snapshot_id`。
  - **一键配对与熔断保护**：内置 Windows PowerShell 与 Linux Bash 配对脚本生成器，配合哈希链审计日志与连续 3 次安全违规自动熔断锁主机。
- **Aqua Daemon 隔离架构**：stdio 连接器仅负责协议收发和本机 RPC，实际执行由用户图形会话内的独立 Aqua LaunchAgent（`com.geminibridge.local.v130.daemon`）通过私有 Unix 套接字或原子文件队列完成。
- **三级权限、原子快照与回滚**：工作区支持 `read_only`、`read_write`、`workspace` 三档权限及限时降权（`--ttl-minutes`）；基于 APFS 卷 UUID（`ATTR_VOL_UUID`）与 `st_ino` 校验安装与快照身份；自动保存修改前快照（最多 200 条、500 MiB 配额）。
- **原生 SwiftUI 管理应用**：`Gemini Bridge Manager.app` 提供概览、工作区、工具模块、远端主机（含三步配对向导与带外审批卡片）、快照与回滚、会话与引擎、诊断与日志，以及菜单栏急停与远端一键切断（Kill Switch）。
- **并存隔离安装**：安装至 `~/.local/share/gemini-bridge-local-v1.3.0`，支持从 v1.2.0 / v1.1.0 / v1.0.0 / v0.9.0 只读导入工作区，不覆盖已有版本，也不修改客户端配置。

---

## 目录结构

```text
.
├── LICENSE                          # MIT 许可证（保留上游版权声明）
├── README.md                        # 项目说明（本文件）
├── .gitignore                       # Git 忽略规则
├── src/                             # Bridge 核心源码、Seatbelt 沙箱、远端 SSH 模块、DCC 伴侣与安装脚本
├── manager-app/                     # 原生 SwiftUI 管理 App（macOS 14+, Apple Silicon）
├── skills/                          # 给 Gemini 任务模式使用的 Skill
│   └── gemini-bridge-local-v130/
│       └── SKILL.md
├── tests/                           # 8 层端到端验收与回归测试套件（test_*_130.py）
├── scripts/
│   ├── setup_v130_upgrade.py        # 并存安装与旧版工作区导入脚本
│   └── package_130.py               # 离线发行包构建脚本
└── docs/
    ├── 技术设计与安全规范.md          # 本地 stdio MCP 设计与安全规范
    └── DELIVERY-1.3.0.md            # v1.3.0 交付、8/8 验收与修订报告
```

---

## 快速开始

### 环境要求

- macOS 14+（Apple Silicon `arm64`）
- Python 3.12 与 [`uv`](https://github.com/astral-sh/uv)
- Xcode Command Line Tools（用于构建 `Gemini Bridge Manager.app` 及 PDF 辅助工具）
- Blender / Unreal Engine（仅在使用可选 `dcc_3d` 模块时需要）
- Windows（Win32-OpenSSH）或 Linux（OpenSSH `sshd`）节点（仅在使用可选 `remote` 模块时需要）

### 1. 安装 Bridge 到隔离目录

```bash
python3.12 -IB src/scripts/install-local.py --prefix ~/.local/share/gemini-bridge-local-v1.3.0
```

如果使用离线发布包 ZIP（例如从 GitHub Releases 下载）：

```bash
shasum -a 256 -c SHA256SUMS
unzip gemini-bridge-local-v1.3.0-macos.zip
python3.12 -IB scripts/install-local.py --offline --prefix ~/.local/share/gemini-bridge-local-v1.3.0
```

### 2. 初始化工作区并启动 Aqua Daemon

```bash
B="$HOME/.local/share/gemini-bridge-local-v1.3.0/bridge"
"$B" workspace add /path/to/my-project --name my-project --access read_only --default
"$B" enable
"$B" daemon install
"$B" daemon start
"$B" doctor --json
```

如需从旧版本只读导入已有工作区配置：

```bash
"$B" import-v120 "$HOME/.local/share/gemini-bridge-local-v1.2.0" --json
# 也兼容从更早版本导入：
"$B" import-v110 "$HOME/.local/share/gemini-bridge-local-v1.1.0" --json
```

按需启用可选模块：

```bash
"$B" module enable dcc_3d   # 开启 6 个 3D / DCC 工具
"$B" module enable remote   # 开启 6 个受控远端 SSH 工具
```

配对局域网 Windows / Linux 算力机（示例网段请替换为你的实际局域网 CIDR）：

```bash
"$B" remote init-script win4090 --os windows --cidr 192.168.1.0/24 --preset comfyui_blender
# 在远端主机以管理员 / root 运行脚本后，将输出的 GBL-PAIR-V1:... 配对码粘回：
"$B" remote pair "GBL-PAIR-V1:..." --cidr 192.168.1.0/24
"$B" remote test win4090
```

### 3. 构建并安装管理 App

```bash
/bin/bash manager-app/Scripts/build-mac.sh "$HOME/Applications/Gemini Bridge Manager.app"
```

### 4. 配置 Gemini 桌面端 MCP 连接器

在 Gemini Mac → 设置 → 关联应用 / MCP 连接器中添加或编辑连接器：

- **命令 (Command)**：将 `<your-username>` 替换为你的 macOS 用户名
  ```text
  /Users/<your-username>/.local/share/gemini-bridge-local-v1.3.0/gemini
  ```
- **参数 (Args)**：留空

配合任务模式使用时，可将 [skills/gemini-bridge-local-v130/SKILL.md](skills/gemini-bridge-local-v130/SKILL.md) 配置到 Gemini Skill 中。

---

## 运行测试

### macOS 管理 App 单元测试

```bash
/bin/bash manager-app/Scripts/test-manager.sh
```

### Python 自动化验收测试

在已安装 `mcp` 与 `asyncssh` 依赖的 Python 3.12 环境中运行各层测试：

```bash
GB130_TEST_SOURCE="$PWD/src" python3.12 -m unittest tests/test_core_read_130.py
GB130_TEST_SOURCE="$PWD/src" python3.12 -m unittest tests/test_edit_snapshot_130.py
GB130_TEST_SOURCE="$PWD/src" python3.12 -m unittest tests/test_daemon_sessions_130.py
GB130_TEST_SOURCE="$PWD/src" python3.12 -m unittest tests/test_mcp_wire_130.py
GB130_TEST_SOURCE="$PWD/src" python3.12 -m unittest tests/test_remote_ssh_130.py
```

---

## 安全设计要点

- **Seatbelt 沙箱与凭据/Beltdown 防护**：L0–L2 默认隔离 `~/.ssh`、云/容器凭据、`Keychains`、浏览器凭据与桥接 `state/`，锁定 `.git/config`、`.git/hooks`、`.vscode`/`.cursor`/`.claude`/`.mcp.json` 等配置，叠加 `no-exec` 缓存保护与特权套接字封堵；宿主侧 Git 调用通过 `GIT_CONFIG_COUNT` 全量覆盖高危选项。
- **远端零任意 Shell 与 Fail-Closed 门控**：远端仅开放 3 个 Gate 0 只读工具与 3 个 Gate 1 受控写工具（Manager 离线默认 Fail-Closed）；严格执行双密钥分权、离线 Ed25519 主机指纹锁定、SFTPv4+ 符号链接白名单校验、双端路径消毒、禁 3xx 重定向与 3 次违规自动熔断锁主机。
- **风险提示**：授予 `workspace` 权限并批准 L3 免沙箱破窗的宿主命令以当前用户权限运行，请仅对可信项目开放执行权限并保留带外审批与客户端确认机制。

更多设计细节见 [docs/技术设计与安全规范.md](docs/技术设计与安全规范.md)、[src/docs/RELEASE-1.2.0.md](src/docs/RELEASE-1.2.0.md) 与 [src/docs/RELEASE-1.3.0.md](src/docs/RELEASE-1.3.0.md)。

---

## 致谢与许可证

- 基于 [Sword-New-New/Gemini-Bridge](https://github.com/Sword-New-New/Gemini-Bridge) 演进开发。
- 本项目采用 [MIT License](LICENSE)。
