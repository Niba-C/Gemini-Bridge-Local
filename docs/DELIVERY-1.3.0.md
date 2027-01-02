# Gemini Bridge Local 1.3.0 — 交付报告

## 1. 交付概览

- **版本与目录**：`local-v1.3.0-release-dev/`（未修改 `local-v1.2.0-release-dev/` 或任何历史开发目录）
- **核心新增能力**：基于调研文档设计的 **开源通用 SSHv2 远端协同架构**（双密钥分权 + 进程内 AsyncSSH + 指纹锁定 + 无本地监听端口 + 无任意远端 Shell）
  - 通用配置格式：`state/remote/hosts.json`（`schema_version: "1.3.0"`，严格 `extra="forbid"`），支持 `windows` / `linux` / `macos`、通用及 `comfyui` HTTP 服务模板、逻辑目录根与类型化任务模板
  - 双密钥分权：`worker`（`ai_worker`：`direct-tcpip` 回环 HTTP 转发 + `ForceCommand` `dispatch.py`）与 `sftp`（`ai_sftp`：`ForceCommand internal-sftp` + `ChrootDirectory`），独立 `0600` 私钥存于 `state/remote/keys/`
  - 6 个可选 `remote` MCP 工具（默认关闭，支持热重载）：
    - Gate 0 只读：`remote_status`、`remote_list_dir`、`remote_http_get`
    - Gate 1 审批/租约门控：`remote_http_action`、`remote_transfer`、`remote_run_task`
    - **不提供** Gate 2 `remote_exec`
  - 跨平台零 Shell 任务分发器（`dispatch.py`）：Windows 64-bit Job Object 断连即杀（`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`）、POSIX 进程组清理、Blender 强制 `--factory-startup --disable-autoexec`
  - 配对脚本生成器：Windows PowerShell（`sshd.exe -t` 校检与回滚、SID 精确 ACL、全局指令置顶、`OpenSSH-Server-In-TCP` 禁用与 `-Profile Any` 阻断规则）与 Linux Bash（`00-gemini-bridge-global.conf` + `99-gemini-bridge-match.conf` 分离）
  - 完整 `bridge remote ...` CLI 与 SwiftUI Manager UI（`远端主机` 标签页、三步配对向导、专用远端审批卡片、菜单栏一键切断 Kill Switch）

## 2. 发行包校验信息

以下校验信息对应包含第 4.1 节验收后修订的最新发行包（2027-01-02 打包并经 `shasum -a 256 -c SHA256SUMS` 与 `codesign --verify --strict` 验证）：

- **ZIP**：`dist/gemini-bridge-local-v1.3.0-macos.zip`（12,519,364 bytes）
  - `SHA-256`: `461e79d0fc2cea7a4bd42b07991e94d41963583ec2febba8e9f3d54ce89380ae`
  - 离线 wheel 缓存：31 个 wheel（新增纯 Python `asyncssh==2.26.0`），锁文件 `requirements-local.txt` `SHA-256`: `68a8a9b41220d30b9fbd983b37add4ee25be32210f1d8c42df8261ac54f1ff1b`
- **Manager App**：`dist/Gemini Bridge Manager.app`（`arm64`，已通过 `codesign --verify --strict` 校验）
  - `UUID`: `4ECE923F-BA30-3020-89B7-47592ABC3D57`
  - `app_binary_sha256`: `ce2cabf6e337f056c346b257fbf0e9315923daf5dba69a548f244c1ce61bd5c6`
  - `app_manifest_sha256`: `18a0c874cfa50084847a4ec83c1ea344aa4db84ba5ff57c7fae3be0d1b1a49bb`

> **说明**：下方第 3 节的 8/8 全量自动验收结果对应 v1.3.0 基线验收运行（`acceptance-130.json`），随后合入第 4.1 节所列的验收后修订与第 5 节的易用性 / Win32-OpenSSH 兼容更新，并重新打包生成上述校验值。

## 3. 八层全量验收结果（`verify_130.py --allow-missing-ue`）

- **总状态**：`PASS`（`8/8` 层通过，`184` 个用例，`177` 项 Swift 断言，`0` 跳过，`0` 失败，`0` 错误，耗时 `387.561 s`）
- **环境**：macOS `27.3` (`arm64`)，Python `3.12.14`，MCP `1.30.0`，Pydantic `2.14.4`

| 层级 | 模块 | 状态 | 用例数 / 断言数 | 耗时 (s) |
| --- | --- | --- | --- | --- |
| Tier 1 | `core_read` | PASS | 29 cases | 18.35 |
| Tier 2 | `edit_snapshot` | PASS | 40 cases | 1.91 |
| Tier 3 | `daemon_sessions` | PASS | 37 cases | 62.42 |
| Tier 4 | `mcp_wire` | PASS | 16 cases | 60.18 |
| Tier 5 | `3d_dcc` | PASS | 25 cases | 65.58 |
| Tier 5 | `unreal_commandlet` | **UNAVAILABLE** | — | 本机未安装 UnrealEditor-Cmd |
| Tier 6 | `ManagerCoreTests` + `ManagerWireTests` + `ManagerRenderTests` + `swiftc` + `codesign` | PASS | 4 cases / 177 checks | 82.68 |
| Tier 7 | `release` + `dist_checksums` | PASS | 13 cases | 60.01 |
| Tier 8 | `remote_ssh`（T01–T18 + Happy Paths + 安全审阅回归） | PASS | 20 cases | 36.42 |

> **诚实说明**：
> - `unreal_commandlet` 标记为 `UNAVAILABLE`（宿主机未安装 UnrealEditor-Cmd）。
> - Tier 8 自动化测试使用内嵌 AsyncSSH 服务器 + Mock ComfyUI + 真实 `dispatch.py`；真实 Windows Win32-OpenSSH / Linux sshd 节点配对仍需在目标算力机上执行人工联调。

## 4. 独立安全审阅与修复闭环

独立子代理审阅原结论为 `NEEDS_FIXES`（2 CRITICAL、10 HIGH、12 MEDIUM、11 LOW），主要修复项均已落地并经回归测试验证：

- **Critical**：
  - **C1**（Windows/Linux `sshd_config` 与 ACL）：重构 `setup_scripts.py`，全局指令置于 `Match User` 之前，使用 SID（`*S-1-5-18`、`*S-1-5-32-544`），`sshd.exe -t` 校验失败自动回滚，禁用 `OpenSSH-Server-In-TCP` 并补齐 `-Profile Any` 阻断规则；Linux 拆分为 `00-gemini-bridge-global.conf` 与 `99-gemini-bridge-match.conf`。
  - **C2**（SFTPv4+ symlink 校验）：`_sftp_is_symlink_or_reparse()` 改为基于 `asyncssh.constants` 的严格白名单（支持无 `S_IFMT` 位的 SFTPv4+ 响应，阻止 symlink/device/FIFO/socket）。
- **High**：
  - **H1**（Win32 Job Object 64 位句柄与 `watch_stdin`）：显式声明 `argtypes`/`restype`，加锁原子句柄关闭，修复 `read(4096)` EOF 循环，增加 junction/reparse 与扩展名双检。
  - **H2**（配对脚本校验与可选管理员白名单）：严格校验用户名/目录/`host_id`，增加 `--allow-admin-user`。
  - **H3**（ComfyUI L7 加固）：补齐 `/api/userdata`、`/api/experiment`、`/api/extensions` 拒放前缀，扩展路径加载键校验，去除 `class_type` 前后空白，启用 `/upload/image` 子目录/文件名严格校验。
  - **H4**（Manager 心跳分离）：`owner_remote_status` 与 `owner_approvals` 仅在显式携带 `heartbeat=true`（`--heartbeat`）时刷新 Manager 在线状态，防止 CLI 查询绕过 `manager_offline_fail_closed`。
  - **H5–H8**（AsyncSSH 与传输安全）：上传 SHA-256 与大小绑定进 Gate 1 `canonical_args`；修复 `client_certs=[]` 与 `known_hosts=asyncssh.import_known_hosts("")`、`config=None` 等哨兵陷阱；连接池加锁与断连后复检；Kill Switch 仅在已有活连接上发 `/interrupt`；`_sftp_upload_async` 使用 `FXF_WRITE | FXF_CREAT | FXF_EXCL`、`encoding=None` 与非覆盖 `rename`。
  - **H9**（`commit_staged_file` 流式原子提交）：单次 `O_RDONLY | O_NOFOLLOW` + `fstat` 身份核验，流式计算 SHA-256，发布失败回滚恢复原文件，`overwrite=False` 严格拒绝覆盖（已通过 >20 MiB 回归测试）。
  - **H10**（Swift CLI 参数注入防护）：`OwnerCommand` 全部远端选项改为 `--flag=value` 语法并将位置参数置于 `--` 之后，`BridgeCLI.swift` 前置 `--json`。
- **Medium / Low**：
  - 流式传输增量配额扣减（`_h11_http_request` / `_sftp_download_async` + O(1) 窗口合并）。
  - `bridge remote remove` 在 Daemon 在线时经 IPC 关闭活跃连接池与任务；`bridge remote grant` 检查 `enabled` 与锁定状态。
  - `tail_audit_log()` 改为从 EOF 反向窗口读取；`_load_tail()` 遇到损坏尾行置 `CORRUPT_TAIL` 而非静默重置。
  - 同步 `remote_run_task` 限制 `timeout_seconds <= 240`（超长任务要求 `async_mode=true`），MCP `remote_http_action` 超时对齐为 `140s`。
  - Daemon 为远端写操作注入 `on_started` 回调，防止效应发生后的网络中断清除幂等记录。
  - `ApprovalView.swift` 增加独立远端审批按钮/文案/租约影响范围提示，并将客户端 `reason` 明确标注为不可信文本；`BridgeStore.swift` 修复 `loadSandboxState` 竞态与自检去重；`RemoteHostsView.swift` 校验端口与 `host_id`；`MenuBarView.swift` 在存在活跃远端任务时也显示熔断按钮。
  - `local_sandbox.py` 强化大小写不敏感的 SBPL 隔离正则；`setup_v130_upgrade.py` 转义 `pgrep -f` 正则并在解压前二次校验 ZIP SHA-256。

### 4.1 验收后修订（2027-01-01 晚 – 2027-01-02）

- **远端审批票据可见性（`local_sessions.py`）**：新增 `_verify_ticket_visible()`，确保 `check_session(ticket_id=...)` 与 `open_approvals()` 正确校验并透出 `remote:<host_id>` 审批票据。
- **ComfyUI 3D 资产与大 JSON 工作流支持（`local_remote.py` / `local_remote_policy.py` / `local_agent_tools.py` / `SKILL.md` / `test_remote_ssh_130.py`）**：
  - `comfy_output` 默认白名单新增 `.glb` / `.gltf`。
  - `/view` 流式二进制响应上限提升至 64 MiB（`max_binary_response_bytes = 64 << 20`）。
  - `remote_http_action` 新增 `json_body_local_path`（上限 4 MiB，与 `json_body` 互斥，严格保留工作区边界校验与 ComfyUI 工作流静态体检，方便提交含点号键名或较大体积的 JSON 工作流）。
  - 新增回归测试 `test_glb_large_view_and_json_body_local_path`（Tier 8 用例总数增至 21）。
- **Manager 侧边栏图标渲染优化（`GeminiBridgeManagerApp.swift`）**：拆分 `ManagerSidebar` 与 `ManagerDetailView`，显式采用单色 SF Symbols 渲染并区分选中/未选中图标着色。

## 5. 部署与并存说明

- **v1.3.0 隔离安装**：`~/.local/share/gemini-bridge-local-v1.3.0`（Aqua Daemon 标签 `com.geminibridge.local.v130.daemon`，通道 `uds`），已从 v1.2.0 只读导入工作区配置，并保持与旧版并存隔离。
- **Manager App**：`~/Applications/Gemini Bridge Manager.app`（`codesign --verify --strict` 通过）。
- **易用性与 Win32-OpenSSH 9.5 兼容更新**：
  - 自动检测本机活动网段 CIDR、支持逗号分隔多 CIDR 归一化与云元数据网段早拒。
  - 卡片新增「重新配对」与自适应换行自检标签（支持 `cidr_check` / `PermissionDenied` / `ChannelOpenError` / `Access is denied` 精准提示）。
  - Windows 配对脚本改用无 Profile 依赖的 `C:\ProgramData\ssh\gb_<user>_authorized_keys`（`AuthorizedKeysFile __PROGRAMDATA__/ssh/...` + `/setowner '*S-1-5-18'`）、按 SID `S-1-5-32-545` 加入本地 `Users` 组、自动清理旧版 `C:\Users\<user>\.ssh\authorized_keys`。
  - 扩展系统级 Python 搜索（含 `ProgramData\miniconda3` / `anaconda3` 与 `Blender Foundation` 内置 Python，跳过 `WindowsApps` / 0 字节桩 / `pyvenv.cfg`），仅当回退到用户目录 Python 时对该运行时目录按最小范围授予 `ai_worker:(OI)(CI)RX`。
  - 改用无参数静态包装 `C:\ProgramData\GeminiBridge\run_dispatch.cmd`（无 `%*`），执行 `icacls "$InstallDir\*" /reset` 并在脚本内自带本地 `__ping__` 冒烟测试，`authorized_keys` 简化为 `command="C:\ProgramData\GeminiBridge\run_dispatch.cmd"`。
  - 后端 `self_test_host` 透传 `PermissionDenied` / `ChannelOpenError` / `SFTPError` / `dispatcher_empty_response` stderr 摘要，不再吞掉详细原因。
  - 默认保留当前管理员终端 SSH 登录并保护首次原始备份 `sshd_config.gb130.bak`。

## 6. 远端节点快速上手（Windows / Linux）

1. 在 Manager App **工具模块** 或 **远端主机** 页面启用 **远端 SSH 模块**（或执行 `~/.local/share/gemini-bridge-local-v1.3.0/bridge module enable remote`）。
2. 打开 **远端主机 → 添加远端主机** 三步向导（或使用 CLI）：
   ```bash
   ~/.local/share/gemini-bridge-local-v1.3.0/bridge remote init-script win4090 --os windows --cidr 192.168.1.0/24
   ```
   （Linux 节点将 `--os windows` 换为 `--os linux`。）
3. 在算力机以管理员（Windows PowerShell）或 root/sudo（Linux Bash）执行生成的一次性脚本，复制末尾输出的 `GBL-PAIR-V1:...` 配对码粘回向导（或执行 `bridge remote pair <CODE> --cidr <CIDR>`）。
4. 运行 `bridge remote test <host_id>` 确认指纹锁定、SFTP 根目录、回环服务与 `dispatcher_ping` 全部通过。
5. 若要切换客户端至 v1.3.0，使用：`~/.local/share/gemini-bridge-local-v1.3.0/gemini`（详见 `bridge client-config`）。
