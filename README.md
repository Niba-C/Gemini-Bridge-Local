# Gemini Bridge Local (v1.1.0)

**Gemini Bridge Local** 是一个完全运行在本机 macOS（Apple Silicon）上的 **stdio MCP 安全开发桥接器与常驻执行网关**，为 Gemini 桌面端（任务模式）或其他兼容 stdio MCP 的客户端提供受控的本机文件读写、回滚快照、终端会话与可选 3D / DCC（Blender、Unreal Engine）工具链能力，同时配套原生 SwiftUI 管理应用 **`Gemini Bridge Manager.app`** 和任务模式 Skill。

> 本项目基于 [Sword-New-New/Gemini-Bridge](https://github.com/Sword-New-New/Gemini-Bridge)（MIT）本地化改造与演进。更多版本说明见 [src/docs/RELEASE-1.1.0.md](src/docs/RELEASE-1.1.0.md)，完整自动验收报告见 [docs/DELIVERY-1.1.0.md](docs/DELIVERY-1.1.0.md)。

---

## 核心特性

- **14 个核心工具 + 6 个可选 3D / DCC 工具**：
  - **7 个只读工具**：`workspace_info`、`list_dir`、`find_files`、`grep_search`、`read_file`（支持文本、图片、PDF 文本提取与页图渲染）、`git_read`（支持 worktree 与子模块）、`check_session`
  - **7 个写入与执行工具**：`edit_file`、`write_file`、`apply_patch`（Codex 补丁与统一差异）、`manage_files`、`rollback_change`、`run_command`（支持后台与 PTY）、`control_session`
  - **6 个可选 3D / DCC 工具（按需启用 `dcc_3d` 模块）**：`inspect_3d_asset`、`render_3d_preview`、`compose_contact_sheet`、`dcc_sessions`、`dcc_live_action`、`dcc_live_exec`
- **Aqua Daemon 隔离架构**：stdio 连接器仅负责协议收发和本机 RPC，实际执行由用户图形会话内的独立 Aqua LaunchAgent（`com.geminibridge.local.v110.daemon`）通过私有 Unix 套接字或原子文件队列完成；无远程 MCP、无联网认证或隧道。
- **三级权限与跨重启持久化**：工作区支持 `read_only`、`read_write`、`workspace` 三档权限及限时降权（`--ttl-minutes`）；基于 APFS 卷 UUID（`ATTR_VOL_UUID`）与 `st_ino` 校验安装与快照身份，跨重启稳定。
- **原子快照与回滚**：文件工具自动保存修改前快照（最多 200 条、500 MiB 配额），支持按文件局部回滚、区间回滚与系统/私有废纸篓安全降级。
- **原生 SwiftUI 管理应用**：`Gemini Bridge Manager.app` 提供工作区权限管理、模块热开关、活跃会话与引擎监控、快照回滚、诊断信息以及菜单栏急停控制。
- **并存隔离安装**：安装至 `~/.local/share/gemini-bridge-local-v1.1.0`，支持从 v0.9.0 / v1.0.0 只读导入工作区，不覆盖已有版本，也不修改客户端配置。

---

## 目录结构

```text
.
├── LICENSE                          # MIT 许可证（保留上游版权声明）
├── README.md                        # 项目说明（本文件）
├── .gitignore                       # Git 忽略规则
├── src/                             # Bridge 核心源码、DCC 伴侣、版本说明与安装脚本
├── manager-app/                     # 原生 SwiftUI 管理 App（macOS 14+, Apple Silicon）
├── skills/                          # 给 Gemini 任务模式使用的 Skill
│   └── gemini-bridge-local-v110/
│       └── SKILL.md
├── tests/                           # 7 层端到端验收与回归测试套件（test_*_110.py）
├── scripts/
│   ├── setup_v110_upgrade.py        # 并存安装与旧版工作区导入脚本
│   └── package_110.py               # 离线发行包构建脚本
└── docs/
    ├── 技术设计与安全规范.md          # 本地 stdio MCP 设计与安全规范
    └── DELIVERY-1.1.0.md            # v1.1.0 交付与 7/7 自动验收报告
```

---

## 快速开始

### 环境要求

- macOS 14+（Apple Silicon `arm64`）
- Python 3.12 与 [`uv`](https://github.com/astral-sh/uv)
- Xcode Command Line Tools（用于构建 `Gemini Bridge Manager.app` 及 PDF 辅助工具）
- Blender / Unreal Engine（仅在使用可选 `dcc_3d` 模块时需要）

### 1. 安装 Bridge 到隔离目录

```bash
python3.12 -IB src/scripts/install-local.py --prefix ~/.local/share/gemini-bridge-local-v1.1.0
```

如果使用离线发布包 ZIP（例如从 GitHub Releases 下载）：

```bash
shasum -a 256 -c SHA256SUMS
unzip gemini-bridge-local-v1.1.0-macos.zip
python3.12 -IB scripts/install-local.py --offline --prefix ~/.local/share/gemini-bridge-local-v1.1.0
```

### 2. 初始化工作区并启动 Aqua Daemon

```bash
B="$HOME/.local/share/gemini-bridge-local-v1.1.0/bridge"
"$B" workspace add /path/to/my-project --name my-project --access read_only --default
"$B" enable
"$B" daemon install
"$B" daemon start
"$B" doctor --json
```

如需从 v1.0.0 或 v0.9.0 导入已有工作区配置：

```bash
"$B" import-v100 "$HOME/.local/share/gemini-bridge-local-v1.0.0" --json
# 或从 v0.9.0 导入：
"$B" import-v090 "$HOME/.local/share/gemini-bridge-local-v0.9.0" --json
```

按需启用 3D / DCC 模块（开启后工具数从 14 增至 20）：

```bash
"$B" module enable dcc_3d
```

### 3. 构建并安装管理 App

```bash
/bin/bash manager-app/Scripts/build-mac.sh "$HOME/Applications/Gemini Bridge Manager.app"
```

### 4. 配置 Gemini 桌面端 MCP 连接器

在 Gemini Mac → 设置 → 关联应用 / MCP 连接器中添加或编辑连接器：

- **命令 (Command)**：将 `<your-username>` 替换为你的 macOS 用户名
  ```text
  /Users/<your-username>/.local/share/gemini-bridge-local-v1.1.0/gemini
  ```
- **参数 (Args)**：留空

配合任务模式使用时，可将 [skills/gemini-bridge-local-v110/SKILL.md](skills/gemini-bridge-local-v110/SKILL.md) 配置到 Gemini Skill 中。

---

## 运行测试

### macOS 管理 App 单元测试

```bash
/bin/bash manager-app/Scripts/test-manager.sh
```

### Python 自动化验收测试

在已安装 `mcp` 依赖的 Python 3.12 环境中运行各层测试：

```bash
python3.12 -m unittest tests/test_core_read_110.py
python3.12 -m unittest tests/test_edit_snapshot_110.py
python3.12 -m unittest tests/test_daemon_sessions_110.py
python3.12 -m unittest tests/test_mcp_wire_110.py
```

---

## 安全设计要点

- **权限分级与急停控制**：`read_only` 仅允许读取，`read_write` 增加文件编辑与回滚，`workspace` 允许宿主命令与编辑器热连；支持随时 `bridge pause` 暂停写入和执行，以及 `bridge session kill-all` 终止所有终端进程组。
- **敏感文件与符号链接防护**：严格校验工作区根目录身份（APFS 卷 UUID + `st_ino`）、路径越界、符号链接、敏感凭据文件与 Git 内部写保护；仅对 `.env.example` 等模板文件精确放行。
- **回环通道与代理隔离**：编辑器伴侣仅绑定 `127.0.0.1` 并带令牌认证；网络代理默认关闭，配置保存于 `0600` 权限的私有状态文件并对输出脱敏。
- **风险提示**：授予 `workspace` 权限后的宿主命令与编辑器脚本以当前用户权限运行，请仅对可信项目开放执行权限并保留客户端确认机制。

更多设计细节见 [docs/技术设计与安全规范.md](docs/技术设计与安全规范.md) 与 [src/docs/RELEASE-1.1.0.md](src/docs/RELEASE-1.1.0.md)。

---

## 致谢与许可证

- 基于 [Sword-New-New/Gemini-Bridge](https://github.com/Sword-New-New/Gemini-Bridge) 演进开发。
- 本项目采用 [MIT License](LICENSE)。
