# Gemini Bridge Local 1.2.0

该版本在 `1.1.0` 基础上引入可控的 `run_command` **四级 macOS Seatbelt 内核沙箱、内置本机出口代理、确定性拦截归因与带外审批**，保持 **14 个核心 + 6 个可选 `dcc_3d` 工具** 与零新增第三方 Python 依赖。

## 四级隔离模型（L0 / L1 / L2 / L3）

- **L0 只读沙箱**：`read_only` 与 `read_write` 工作区默认仍禁止 `run_command`。通过 `bridge workspace set-ro-exec <name> on` 或 Manager 开关显式开启后，仅允许断网只读执行，禁止任何写入与提权。
- **L1 标准开发沙箱（`workspace` 默认）**：可写规范化工作区、私有 `$TMPDIR` 与安全语言缓存目录（均叠加 `no-exec`），默认放行 `localhost` 回环（可按工作区关闭），外网经由本机 `asyncio` HTTP/CONNECT + SOCKS5 代理（默认空域名白名单）。
- **L2 定向能力开小口**：保持 Seatbelt 开启，仅通过预设（`pkg_js`、`pkg_python`、`pkg_rust_go`、`xcode_swift`、`metal_gpu`、`chromium`、`unreal`）、单域名白名单（`net_domain`）或受控目录写入（`fs_write`，强制校验 APFS 身份并拒绝敏感/系统/可执行目录）按需扩容。
- **L3 免沙箱破窗**：仅在确实无法在 Seatbelt 内运行（如 `docker.sock`、Keychain 签名、`git push`）时使用，必须经带外审批确认，租约硬上限 **≤15 分钟**，并在 Manager 概览与菜单栏常驻红色一键熔断开关。

## 纵深防护与确定性归因

- **凭据围栏**：在 L0–L2 中强制阻断读写 `~/.ssh`（仅放行公钥与 `known_hosts`）、`~/.aws`、`~/.config/gcloud`、`~/.azure`、`~/.gnupg`、`~/.kube`、`~/.netrc`、`~/.npmrc`、`~/.pypirc`、`~/.cargo/credentials*`、`~/Library/Keychains`、浏览器/密码管理器缓存与 `STATE` 目录；对 `ROOT` 仅拒写以保留运行时读取。
- **Beltdown 与 Git 2.54+ 加固**：沙箱内锁定 `.git/config`、`.git/hooks`、`.gitmodules`、`.vscode`、`.cursor`、`.claude`、`.mcp.json`（含精确字面量 `file-write-unlink` 保护）。宿主侧 Git 调用通过 `GIT_CONFIG_COUNT` 全量覆盖 `core.fsmonitor`、`core.hooksPath`、`core.sshCommand`、`core.pager`、`diff.external`、`protocol.file.allow` 等高危项，拒绝仓库内 `filter.*.clean/process` 与 `hook.*.command`，并拦截非 worktree/submodule 的外部 `.git` 指针。
- **Write-XOR-Execute 与特权套接字封堵**：禁止在 `~/.cache`、`~/Library/Caches` 与可写包缓存内执行二进制；阻断 `/private/var/run/docker.sock`、`mDNSResponder`、OrbStack/Colima/SSH-Agent/launchd `Listeners` 套接字。
- **环境变量清洗**：L0–L3 全级别封杀 `DYLD_*`、`BASH_ENV`、`ZDOTDIR`、`PYTHONSTARTUP`、`GIT_SSH*`、`GIT_ASKPASS`、`SSH_ASKPASS` 与敏感凭据变量；L0–L2 额外剥离 `SSH_AUTH_SOCK`、`DOCKER_HOST`、`GPG_AGENT_INFO`，并禁止子进程覆盖代理变量。`STATE/network-env.json` 仅由本机出口代理作为上游消费，凭据不泄漏给受限子进程。
- **双信道确定性归因**：Aqua Daemon 常驻单个 `/usr/bin/log stream` 进程（逐行拆包解析 `MCP_SB:<exec_id>`）与本机出口代理 403 记录共同写入 `ViolationStore`。无违规记录则判定为 `COMMAND_ERROR`，避免误报；有违规记录则判定为 `SANDBOX_BLOCKED` 并给出最小 `suggested_elevation`。即使退出码为 0，若捕获到 Keychain/SSH 静默拒访仍返回 `sandbox_warning`。

## 带外审批与票据机制

- Tool Schema **不暴露** `dangerouslyDisableSandbox` 开关。模型仅可提交结构化 `elevation`（`scope_type`, `target`, `reason`, `requested_ttl_minutes`）。
- 提权票据绑定规范化参数的 SHA-256 摘要，一次性消费防 TOCTOU 重放；审批时同步等待最多 8 秒（单次提权调用总预算 12 秒，客户端传入 `progressToken` 时每 5 秒推送进度），超时优雅返回 `pending_approval` 与 `ticket_id`（弹窗保持 5 分钟有效）。支持通过 `check_session(ticket_id=..., wait_seconds=...)` 长轮询审批状态（单次最多等待 12 秒，命中批准/拒绝/过期/服务停止即立刻返回）。批准后可二选一重试（`elevation` 与 `approval_ticket_id` 互斥，不可同时传）：传 `approval_ticket_id` 时去掉 `elevation`，或省略 `approval_ticket_id` 以完全相同参数（含原 `elevation`）重新调用自动复用已批准票据；若调用超时丢失 `ticket_id`，可调用无参 `check_session()` 或 `workspace_info` 查看 `approvals` 找回。
- 用户拒绝后同时写入会话级与跨会话（同工作区、同参数哈希、5 分钟窗口内）拒绝指纹，直接返回 `user_denied_final`（`retryable: false`），切断换进程或重复提权循环。

## 隔离安装与升级

```bash
shasum -a 256 -c SHA256SUMS
python3.12 -IB scripts/install-local.py --offline --prefix "$HOME/.local/share/gemini-bridge-local-v1.2.0"
B="$HOME/.local/share/gemini-bridge-local-v1.2.0/bridge"
"$B" import-v110 "$HOME/.local/share/gemini-bridge-local-v1.1.0" --json
"$B" enable
"$B" daemon install
"$B" daemon start
"$B" doctor --json
```

新增 Owner CLI 命令：
- `bridge workspace set-ro-exec <name> <on|off>`
- `bridge workspace set-sandbox <name> [--preset <p> ...] [--clear-presets] [--allow-localhost <on|off>]`
- `bridge sandbox status | leases | grant | revoke | revoke-all`
- `bridge approval list | approve | deny`
- `bridge import-v110 <prefix>`（保留 `import-v100` 与 `import-v090`）

## 边界说明

- 单机 OS 沙箱用于防误操作与缩小 Prompt Injection / 凭据窃取爆炸半径，不承诺抵御内核漏洞或已信任的恶意仓库。
- 沿用本机 ad-hoc 签名与 Aqua 用户 LaunchAgent，已在 `Info.plist` 补充 `NSLocalNetworkUsageDescription`；若后续需要跨版本无感 TCC / Local Network Privacy 归属链，可结合正式 Developer ID 签名与 `SMAppService` 演进。
- 真实 Gemini Mac 授权弹窗、UE 交互 GUI 视口以及需要联网/Apple 证书的端到端场景需人工复核。
