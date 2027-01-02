# Gemini Bridge Local 1.3.0

在 v1.2.0 本地 Seatbelt 沙箱与带外审批体系基础上，新增开源通用的 **受控 SSHv2 远端模块（`remote`）**，支持 macOS 主控端与局域网 Windows / Linux 算力机（ComfyUI、双向资产传输、无 Shell 模板化任务如 Blender 批处理）的安全协同。

## 核心安全设计

1. **`run_command` 严格保持断网隔离**：绝不在 Seatbelt 中放开 LAN CIDR 或 `ssh`/`scp` 白名单。
2. **进程内 SSHv2（`asyncssh==2.26.0`）+ `h11` 内存流**：零 CLI 参数注入、零 Mac 本机监听 TCP 端口；显式禁用 `~/.ssh/config`、`~/.ssh/known_hosts` 与 `SSH_AUTH_SOCK`。
3. **双密钥分权（`worker` / `sftp`）**：
   - `worker`：连接 `ai_worker`，负责 `direct-tcpip` 回环 HTTP 转发（如 ComfyUI `127.0.0.1:8188`）与 `ForceCommand` 零 Shell 任务分发器（`dispatch.py`，Windows 上绑定 Win32 Job Object `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`，POSIX 上使用独立进程组）。
   - `sftp`：连接 `ai_sftp`，仅限 `ForceCommand internal-sftp` + `ChrootDirectory`，无转发、无 Shell、无 PTY。
4. **通用开源 `hosts.json` Schema（`schema_version: "1.3.0"`）**：支持 `windows` / `linux` / `macos`，严格 `extra="forbid"`，仅通过本机 CLI 或 Manager 配对向导维护；离线锁定 Ed25519 主机指纹（零 TOFU），支持多候选地址并在 `allowed_cidrs` 内校验。
5. **纵深防御**：双端路径消毒（拒绝穿越、编码绕过、ADS、Windows 保留名、符号链接/Junction）、扩展名白名单、ComfyUI L7 路由拒放表与 `/prompt` 工作流静态体检、禁用 HTTP 3xx 重定向、20 MiB 以上流式落盘与快照记录、哈希链审计日志（`logs/remote-audit.jsonl`）、3 次违规自动熔断锁主机、菜单栏一键紧急切断远端（Kill Switch）。
6. **默认 6 个可选 `remote` 工具（无 `remote_exec`）**：
   - Gate 0（只读）：`remote_status`、`remote_list_dir`、`remote_http_get`
   - Gate 1（租约或 Manager 带外审批，离线 Fail-Closed）：`remote_http_action`、`remote_transfer`、`remote_run_task`

## 从 v1.2.0 并存升级

```bash
python3 -IB setup_v130_upgrade.py --import-from-v120 --enable-dcc-3d --replace-app --daemon
```

安装完成后可按需启用远端模块：

```bash
B="$HOME/.local/share/gemini-bridge-local-v1.3.0/bridge"
"$B" module enable remote
"$B" remote init-script win4090 --os windows --cidr 192.168.1.0/24 --preset comfyui_blender
# 在远端主机以管理员/root 运行脚本后，将输出的 GBL-PAIR-V1:... 配对码粘回：
"$B" remote pair "GBL-PAIR-V1:..." --cidr 192.168.1.0/24
"$B" remote test win4090
```
