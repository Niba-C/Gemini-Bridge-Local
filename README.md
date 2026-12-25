# Gemini Bridge Local (v0.8.1)

**Gemini Bridge Local** 是一个完全运行在本机 macOS（Apple Silicon）上的 **stdio MCP 安全工具链与测试验证网关**，为 Gemini 桌面端（任务模式）或其他兼容 stdio MCP 的客户端提供受控的本机开发工具链调用能力，同时配套原生 SwiftUI 管理应用 **`Gemini Bridge Manager.app`** 和任务模式 Skill。

> 本项目基于 [Sword-New-New/Gemini-Bridge](https://github.com/Sword-New-New/Gemini-Bridge)（MIT）本地化改造与演进。更多版本说明见 [src/docs/RELEASE-0.8.1.md](src/docs/RELEASE-0.8.1.md)。

---

## 核心特性

- **20 个固定 Schema MCP 工具**：
  - **环境探测、静态诊断与 Git 只读**：`workspace_status`、`inspect_toolchain`、`project_overview`、`list_project_files`、`search_code`、`search_many`、`search_project_files`、`read_files`、`read_project_file`、`read_project_image`、`code_outline`、`check_project_syntax`、`diagnose_project`、`git_read`
  - **安全多文件编辑**：`prepare_project_changes`、`apply_project_change`、`inspect_project_changes`
  - **白名单预设命令**：`list_project_tasks`、`run_project_check`、`run_project_task`
- **零任意 Shell 暴露**：只允许执行项目显式登记或安全扫描导入的白名单任务；带有 `live`、`soak`、`e2e`、`stress`、`load`、`bench`、`smoke`、`prod` 等词的 `package.json` 脚本在自动扫描时默认归类为 `task` 档且**默认关闭（`enabled: false`）**。
- **零执行静态版本探测**：`inspect_toolchain` 对 `node_modules/.bin/*`（含 `tsc` → `typescript`、`biome` → `@biomejs/biome`、`playwright` → `@playwright/test` 以及 `pnpm` 布局）仅做受限的静态包版本读取，绝不执行项目内二进制文件。
- **原生 SwiftUI 管理应用**：`Gemini Bridge Manager.app` 可视化管理已注册项目、预设任务开关、诊断信息和运行日志（支持多版本并存管理）。
- **并存隔离安装**：安装至独立前缀目录，不覆盖已有版本，也不修改用户仓库文件。

---

## 目录结构

```text
.
├── LICENSE                          # MIT 许可证（保留上游版权声明）
├── README.md                        # 项目说明（本文件）
├── .gitignore                       # Git 忽略规则
├── src/                             # Bridge 核心源码、文档、示例与安装/打包脚本
├── manager-app/                     # 原生 SwiftUI 管理 App（macOS 14+, Apple Silicon）
├── skills/                          # 给 Gemini 任务模式使用的 Skill
│   └── gemini-bridge-local-v081/
│       └── SKILL.md
├── tests/                           # 端到端与回归测试套件（test_*_081.py）
├── scripts/
│   └── setup_v081_upgrade.py        # 可选的一键并存安装/项目登记脚本
└── docs/
    ├── 技术设计与安全规范.md          # 本地 stdio MCP 设计与安全规范
    └── v0.8.1-升级与使用指南.md      # v0.8.1 升级与使用指南
```

---

## 快速开始

### 环境要求

- macOS 14+（Apple Silicon `arm64`）
- Python 3.12 与 [`uv`](https://github.com/astral-sh/uv)
- Xcode Command Line Tools（用于构建 `Gemini Bridge Manager.app`）

### 1. 安装 Bridge 到隔离目录

```bash
python3 -IB src/scripts/install-local.py --prefix ~/.local/share/gemini-bridge-local-v0.8.1
```

如果使用发布包 ZIP（例如从 GitHub Releases 下载）：

```bash
shasum -a 256 -c gemini-bridge-local-v0.8.1-macos.zip.sha256
unzip gemini-bridge-local-v0.8.1-macos.zip
python3 -IB gemini-bridge-local-v0.8.1/scripts/install-local.py --prefix ~/.local/share/gemini-bridge-local-v0.8.1
```

也可以使用可选辅助脚本（支持 `--project NAME=PATH`、`--default-project`、`--prefix`、`--apps-dir`、`--skip-app`）：

```bash
python3 scripts/setup_v081_upgrade.py --project my-project=/path/to/my-project --default-project my-project
```

### 2. 构建并安装管理 App

```bash
/bin/bash manager-app/Scripts/build-mac.sh "$HOME/Applications/Gemini Bridge Manager.app"
```

### 3. 配置 Gemini 桌面端 MCP 连接器

在 Gemini Mac → 设置 → 关联应用 / MCP 连接器中添加或编辑连接器：

- **命令 (Command)**：将 `<your-username>` 替换为你的 macOS 用户名
  ```text
  /Users/<your-username>/.local/share/gemini-bridge-local-v0.8.1/gemini
  ```
- **参数 (Args)**：留空

配合任务模式使用时，可将 [skills/gemini-bridge-local-v081/SKILL.md](skills/gemini-bridge-local-v081/SKILL.md) 配置到 Gemini Skill 中。

### 4. Owner CLI 常用命令

```bash
B="$HOME/.local/share/gemini-bridge-local-v0.8.1/bridge"
"$B" toolchain --json
"$B" add /path/to/my-project --name my-project --edit --scan-tasks --default
"$B" task scan my-project --apply
"$B" enable
```

---

## 运行测试

### macOS 管理 App 单元测试

```bash
/bin/bash manager-app/Scripts/test-manager.sh
```

### Python 端到端与回归测试

在已安装 `mcp` 依赖的 Python 3.12 环境中运行：

```bash
python3 -m unittest tests/test_toolchain_gateway_081.py
python3 -m unittest tests/test_static_diagnostics_081.py
python3 -m unittest tests/test_personal_tasks_081.py
python3 -m unittest tests/test_personal_edit_081.py
python3 -m unittest tests/test_manager_cli_081.py
```

---

## 安全设计要点

- **隔离环境与敏感信息脱敏**：执行预设任务时清理高危/凭证类环境变量（如 `OPENAI_API_KEY`、`GEMINI_API_KEY`、`AWS_SECRET_ACCESS_KEY`、`DYLD_INSERT_LIBRARIES` 等），并对日志与输出中的主目录路径及疑似 Secret 进行脱敏。
- **头尾保留截断**：超长命令输出默认保留前 40% + 后 60%，并支持 `tail_lines` 快速定位末尾失败摘要。
- **路径越界与符号链接防护**：严格校验 `target_path` 为项目内相对路径；静态版本探测使用受限的 `O_NOFOLLOW` 检查。
- **宿主沙箱说明**：Gemini Mac 会将本地 stdio MCP 服务运行在 macOS Seatbelt 沙箱中（Bridge 本身不调用 `sandbox-exec`），极少数需要嵌套 `sandbox-exec` 或查看宿主机进程表的用例需在宿主终端执行。

更多安全规范详见 [docs/技术设计与安全规范.md](docs/技术设计与安全规范.md)。

---

## 致谢与许可证

- 基于 [Sword-New-New/Gemini-Bridge](https://github.com/Sword-New-New/Gemini-Bridge) 演进开发。
- 本项目采用 [MIT License](LICENSE)。
