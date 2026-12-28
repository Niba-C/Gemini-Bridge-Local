# Gemini Bridge Local 0.9.0

面向 Apple Silicon、macOS 14 及以上版本。个人编辑模式保留 20 个已有工具，增加 10 个固定输入结构的 MCP 工具。命令行入口是 `bridge`，Gemini Mac 的 stdio 入口是 `gemini`。

## 启用

使用新目录并行安装。旧项目、策略、历史和旧版连接器不会迁移。安装器默认离线，使用 Python 3.12、uv 和锁定缓存。Manager.app 与离线缓存随开发交付目录提供，源码 ZIP 单独校验。全新安装执行 `bridge doctor` 可通过诊断，此时 `ready=false`，登记项目并启用后才能建立 MCP 连接。

```sh
B="$HOME/.local/share/gemini-bridge-local-v0.9.0/bridge"
"$B" add "$PWD" --name dev --edit --default --scan-tasks
"$B" enable
"$B" project host-mode dev --enable --preset gamedev
"$B" daemon install
"$B" daemon start
"$B" daemon status --json
"$B" command
```

只对可信项目打开宿主模式。默认 `safe_tasks` 只运行已启用的白名单。只读项目需先切换为可编辑才能授予宿主执行权限。权限绑定登记代次，重新登记或切为只读会重置。游戏开发预设开启宿主命令、无头 Blender、实时动作和编辑器 Python，超时 1800 秒，并发上限 2。宿主命令及编辑器脚本具有本机用户权限，工作目录和环境变量过滤不构成进程沙盒。

```sh
"$B" project host-mode dev --enable --no-dcc-python --timeout 900 --max-concurrent 1
"$B" project host-mode dev --show --json
"$B" jobs list --project dev --json
"$B" dcc sessions --json
```

## 开发流程

- `inspect_toolchain` 返回开发工具、引擎、项目特征、权限和服务状态。用 `run_host_command` 提交 argv 或 shell 命令，`poll_job`、`list_jobs` 和 `cancel_job` 可跨连接工作。通过 `@@BRIDGE_PROGRESS {"phase":"build","percent":40}` 报告进度。日志提取按字面匹配，每流在末尾 8 MiB 内检索，返回最多 24 KiB。作业目录保留最近 100 个终态。产物清单按时间和条目数限制，并略过引擎缓存。已知路径仍能直接读取。
- 连接器与守护进程优先使用私有 Unix 套接字。连接不可用时切换至同一安装的私有文件队列。仅宿主进程与编辑器的 127.0.0.1 HTTP 端口通信。关闭 MCP 不会取消后台作业。停用权限只影响新请求，需要即时停止时显式取消作业或停止服务。
- `read_project_image` 默认自动缩放。单个输入文件上限 128 MiB。用 `compose_contact_sheet` 生成 PNG。`inspect_3d_asset` 和 `render_3d_preview` 由 Blender 处理 FBX、GLTF、GLB、OBJ、USD 系列和 BLEND。模型对比使用世界坐标，负间隙是最近面法向估计，开放表面和反向法线会影响结果。若首选渲染引擎失败则回退，输出含实际引擎与逐帧方差。
- 在 UE 项目根目录登记项目，启用 Python Editor Script Plugin，执行 `bridge dcc install-plugin dev --dcc unreal`。项目内自动添加带标记的引导段，可用相同参数的 `uninstall-plugin` 精准移除。Blender 使用 `--dcc blender`，复制输出的 GUI 或后台命令启动。`dcc_sessions` 发现会话，`dcc_live_action` 调用标准动作，`dcc_live_exec` 运行脚本。实时代码在编辑器主线程执行，请避免长时间阻塞。关停编辑器后会话自动过期。
- Manager 采用本机 ad-hoc 签名。旧安装仍可从概览切换，旧版隐藏不适用的项目权限。

## 停用与回退

用 `bridge project host-mode dev --disable` 关闭项目宿主能力。需要回退时先取消运行中的作业，卸载已添加的伴侣脚本，执行 `bridge daemon uninstall`，再将连接器改回原安装路径。新旧版本的状态目录独立。
