# Gemini Bridge Local 1.1.0

该版本面向 Apple Silicon Mac，Manager 最低支持 macOS 14。宿主端需要已安装的 Python 3.12、uv 和可登录的图形用户会话。PDF 首次读取和从源码编译 Manager 需要 Xcode 或可用的 Swift 命令行工具。Blender 与 Unreal Engine 按需使用。

## 隔离安装

在发行 ZIP 解压目录中，先核对随包的 SHA256SUMS。压缩包整体哈希应与交付记录一致。

```bash
shasum -a 256 -c SHA256SUMS
python3.12 -IB scripts/install-local.py --offline --prefix "$HOME/.local/share/gemini-bridge-local-v1.1.0"
B="$HOME/.local/share/gemini-bridge-local-v1.1.0/bridge"
"$B" import-v100 "$HOME/.local/share/gemini-bridge-local-v1.0.0" --json
"$B" enable
"$B" daemon install
"$B" daemon start
"$B" doctor --json
"$B" client-config --json
```

只导入自己信任的登记。从 v1.0.0 导入会校验登记身份、保留权限、标签和默认项。若改用 `"$B" import-v090 "$HOME/.local/share/gemini-bridge-local-v0.9.0"`，旧版的 editable=true 会变为可读写与执行，editable=false 保持只读。不会迁移任务白名单、凭据、日志、旧快照或会话。无需导入时跳过该行，用 Manager 添加目录，或运行下列命令登记当前目录。

```bash
"$B" workspace add "$PWD" --name demo --access read_only --default
"$B" workspace set-access demo workspace
```

在开发交付目录中也可直接运行 `python3.12 -IB setup_v110_upgrade.py --import-from-v100 --daemon`。先附加 `--dry-run` 可以只看计划。新应用安装为 `~/Applications/Gemini Bridge Manager 1.1.0.app`，与原 Manager 分离。安装器不会更改客户端配置。单独解压的后端 ZIP 不依赖开发目录，Manager 作为独立签名应用交付。

## 切换与停用

1. 将 `client-config` 输出的 `gemini` 绝对路径填入 Gemini Mac 本地 MCP 命令栏，参数留空。建议使用独立连接名称，并停用客户端中的旧连接，避免同名工具混用。
2. 在其他 stdio 客户端中将 `claude_desktop.mcpServers` 下的对象合并进已有配置。不要覆盖其他连接。
3. 新建对话或重连，首先调用 `workspace_info`。默认 14 个工具。开启 `bridge module enable dcc_3d` 后可见 20 个。客户端若不支持动态列表通知，请重连。停用后，已有会话也不再有扩展调用权限。
4. 如需切回旧版，在客户端恢复原命令路径并重连。新版可用 `bridge pause` 暂停写入。永久停止新版用 `bridge session kill-all`、`bridge disable` 和 `bridge daemon uninstall`。不必卸载旧服务或删除任何安装目录。

## 调用和恢复边界

- stdio 通过用户私有 Unix 套接字或原子文件队列与 Aqua LaunchAgent 通信。编辑器伴侣沿用仅绑定 127.0.0.1 的带令牌本机回环通道。Bridge 没有远程 MCP、联网认证或隧道。客户端自身的模型处理和用户选择运行的外部程序由各自配置决定。
- 文件工具验证登记根目录身份、权限、符号链接、敏感文件和 Git 内部写保护。创建、修改、复制、移动和删除只记录本次触及的文件。删除优先移入系统废纸篓。若系统拒绝访问或返回跨卷错误，桥接会尝试原子移动到 `STATE/snapshots/trash/<快照编号>/`，返回 `trashed_path` 和 `trash_fallback: "bridge_trash"`。补丁删除和撤销新建也适用。两处都无法移动时保留原件，不会用复制后删除代替。
- 最多保留 200 条操作，去重快照与私有废纸篓合计上限 500 MiB。私有废纸篓在对应记录淘汰时一并清理，或在满 30 天后的下一次快照提交或 `bridge snapshot gc` 时清理。保留的快照仍可从内容副本回滚。单次操作自身超额会中止并恢复原件。系统废纸篓不参与桥接清理。
- 单文件超过 20 MiB 时只记摘要。目录删除达到 200 个文件或总量超过 50 MiB 时仅记元数据。请查看 `snapshot_warning` 和 `undoable`。无法自动撤销时，可在回收前从 `trashed_path` 手动取回原件。
- `bridge dcc install-plugin` 和 `uninstall-plugin` 只接管带标准三段版本号生成标头的伴侣脚本。Unreal 工作区根目录没有 `.uproject` 且三层内仅发现一个工程时，使用该工程的 `Content/Python`。根目录有工程、未检测到工程或检测到多个候选时，使用工作区根目录的 `Content/Python`。
- `bridge snapshot list --json` 列出记录，`bridge snapshot rollback ID` 按记录恢复。磁盘内容已变更时会报告冲突，`--force` 会覆盖现状并尽量保存反向快照。多文件补丁先在内存中校验全部上下文，写入按文件原子提交，遇到 I/O 错误尝试补偿。多文件操作无法提供断电级文件系统事务。
- `run_command` 的起始目录须为授权执行的工作区。宿主命令和编辑器脚本以当前用户权限运行，可以访问工作区外的系统资源。危险命令拦截仅防常见误操作。只为可信工程开放执行权限，保留客户端的写入和执行确认。命令、编辑器和其他进程直接产生的改动没有自动回滚保证。
- `bridge pause` 阻止发起新的写入、执行和终端输入。已有进程继续运行，仍可读取结果和终止进程。`bridge resume` 恢复。`bridge session kill-all` 停止全部终端进程组。常驻服务可以跨 MCP 断线，重启 Daemon 会中断会话。
- Manager 使用本机 ad hoc 签名。签名验收使用 `codesign --verify --strict`。未使用 Developer ID 或联网公证。

## 从旧版本升级

在开发交付目录执行以下命令。v0.9.0 用户将两行中的 `--import-from-v100` 换成 `--import-from-v090`。切换服务前先确认默认工作区和执行权限范围。

~~~bash
python3.12 -IB setup_v110_upgrade.py --import-from-v100 --daemon --dry-run
python3.12 -IB setup_v110_upgrade.py --import-from-v100 --daemon &&
  printf '%s' "$HOME/.local/share/gemini-bridge-local-v1.1.0/gemini" | pbcopy
~~~

升级不改旧安装。v1.1.0 已移除 `--legacy-v090` 的旧工具分派，需切回旧版请直接切换客户端命令路径。下行复制 v1.0.0 的路径，粘贴后重连。v0.9.0 对应同一路径中的旧版本号。

~~~bash
printf '%s' "$HOME/.local/share/gemini-bridge-local-v1.0.0/gemini" | pbcopy
~~~

## 权限与日常开发

- `read_only` 允许读取与检查，`read_write` 增加文件写入、回滚和预览，`workspace` 另允许宿主执行、编辑器热连控制与安装伴侣。降权及暂停后仍可终止失控会话。
- `bridge workspace set-access demo workspace --ttl-minutes 30 --revert-access read_write` 授权执行半小时。可设 1 至 10080 分钟，只能回退到更低档位，缺省为只读。到期即在访问时降权，不会自动杀掉已启动的进程。核对新路径后才使用 `workspace rebind`，旧快照与目录身份不符时不允许回滚。
- 只读 Git 支持 worktree 和子模块。查隐藏配置或被忽略的文件时使用 `include_hidden`、`include_ignored`。只对 `.env.example`、`.env.sample`、`.env.dist`、`.env.schema`、`.env.template` 精确放行，模板中也请勿写入有效口令。
- `workspace_info` 提供客观环境信息和最近三个结束的会话。七个核心变更类工具支持 `request_id`。仅同一守护进程中最近 200 条、15 分钟内的成功结果可复用，已撤销登记的内容不会通过缓存返回。参数改变请换新键。长命令可等待指定模式，保留原始 ANSI，并按需返回清理后的输出。
- `snapshot diff ID --path 文件` 预览，`snapshot rollback ID --path 文件` 局部回滚。`snapshot preview ID` 查看窗口，`snapshot rollback --to-snapshot ID` 反向归并同工作区记录，含指定快照。目录连续改名和文件修改按当前路径归并。目录换成了同名副本或出现其他改动时会报冲突。区间中有跨工作区记录、缺失必要内容时会停止。单次撤销跨工作区移动必须明确指定快照编号且不带工作区限制。命令计数来自仍保留的会话历史。
- Manager 菜单栏支持暂停、恢复和终止全部终端。概览分开显示后台状态和最近 MCP 通信。活动流只在内存中保存最近 100 条，重启后重置。可用 `bridge activity` 查看。菜单栏退出管理器不停止服务。
- `dcc status` 检查伴侣版本。`dcc launch-blender --workspace demo --dry-run` 预览启动参数。仅在编辑器上下文支持时记录 Blender 撤销点或 Unreal 事务，外部文件和未加入事务的对象需另行备份。中文标签复用本机 Swift 辅助程序。两图拼接可添加 `labels` 并打开 `diff_highlight`，平均绝对差使用 0 至 255 的 RGB 尺度，变化比例按差异大于 12 的像素计。

## 代理与复核

代理默认关闭。Manager 用标准输入保存配置，或执行 `bridge network-env set --https-proxy http://localhost:8080 --no-proxy localhost`，用 `network-env show` 查看脱敏结果，`network-env clear` 清除。支持 HTTP_PROXY、HTTPS_PROXY、ALL_PROXY、NO_PROXY 以及对应小写键。仅保存在权限为 0600 的 `state/network-env.json` 中，明文传给新启动的子进程。不要在命令参数中粘贴凭据，注意进程参数、终端历史与外部程序自行记录的数据。

客户端授权弹窗需在 Gemini Mac 中复核。Unreal 的交互 GUI 视口需在编辑器内复核。无头 Blender、UE Commandlet 和 Manager 离屏渲染各有单独的自动化记录。
