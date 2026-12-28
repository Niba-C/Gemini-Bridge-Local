# Gemini Bridge Local 1.1.0 交付报告

**7/7 层通过，共 145 个用例，零跳过、零预期失败、零意外成功。** 完整运行耗时 220.755 秒，含从校验后的 ZIP 禁网安装验收环境。环境为 macOS 27.3 arm64、Python 3.12.14、MCP 1.30.0。

## 自动验收

| 层 | 结果 | 用例 | 耗时（秒） | 关键观测 |
|---|---|---:|---:|---|
| 1 · 工作区与读取 | 通过 | 25 | 17.840 | Git worktree 七个动作、隐藏与忽略规则、模板、权限到期、重绑、双版导入、跨重启 APFS 卷 UUID 迁移、PDFKit、HEIC 和 rg 回退 |
| 2 · 文件与回滚 | 通过 | 40 | 1.754 | 工作区隔离、非空目录原子移动、文本和二进制差异、选择与区间回滚、持久卷 UUID 快照校验、真实 EPERM 降级及故障补偿 |
| 3 · 常驻服务与终端 | 通过 | 26 | 17.137 | 四组 Seatbelt、PTY、进程组清理、代理脱敏与并发去重。Ready 耗时 99 ms |
| 4 · MCP stdio | 通过 | 14 | 24.207 | 同连接 14 → 20 → 14，收到 2 次通知。跨通道重试、CMake 和 npm 失败后修复，退出码 1 → 0 |
| 5 · 3D 与编辑器 | 通过 | 26 | 73.524 | Blender 5.3.0，BLENDER_EEVEE，实机热连。UE 5.9.0 Commandlet 共 12 项检查 |
| 6 · SwiftUI Manager | 通过 | 4 | 56.278 | 129 项 Swift 检查、七张离屏图。启动签名 App 并完成 6 项 CLI 查询，重编译产物一致 |
| 7 · 离线发行与迁移 | 通过 | 10 | 28.198 | 禁网安装 30 个锁定包，39 项包内清单，24 处权限检查。持久卷 UUID 跨 `st_dev` 变更、临时 Aqua、双版迁移与两次重打包通过 |

计数沿用基线口径，独立 UE 探针与 ManagerCoreTests 各算一个用例，内部检查次数不重复累加。基线中旧工具入口、模块热切换和降权急停的预期已按新版规范调整。CMake 修复后显式清理重建，避免系统 Make 在同一秒内复用旧目标文件。

## 独立审阅与修复

首轮 120 个用例全部通过后，由三个独立子代理分别检查文件与权限、终端与 MCP、Manager 与发行。针对发现的问题补充了以下回归测试。三个审阅范围均已复审通过。空目录清理另以 12 组并发探针核对，复审通过的快照模块与 ZIP 内文件哈希一致。上表与哈希对应修复后的整包复验。

- 文件与恢复：跨区同名文件分开撤销，整条跨区回滚需要确认。校验目录身份和内容，支持连续改名、改回原名、隐式父目录和子文件编辑的区间回滚。清理前后检查目录是否仍为空，出现并发新文件则补偿。修复多文件操作中途降权的补偿、嵌套忽略规则、尾换行差异与 stash 敏感路径过滤。
- 终端与 MCP：统一锁顺序，发送输入前重新检查权限。启动后断连或撤销登记不会重复启动或返回已撤销会话的内容。修正分块代理脱敏、ANSI 分页、正则匹配、活动工作区和失败状态。
- 管理与发行：统一迁移预览与导入的校验，核对旧伴侣版本及 UE 实际加载代码，实测中文标签像素差异。中间整包复验暴露 UE 模拟截图分段写入时的竞态。现在查询同一文件句柄并检查大小、身份、PNG 文件头与结束标记，再返回视图。Manager 同步外部授权变化，失联时清除过时的在线状态，为管道会话提供输入。

- 安装复查发现原构建参数 `-no_uuid` 使签名应用在本机启动时被 dyld 拒绝。已恢复链接器生成的 `LC_UUID`，在构建中检查 arm64 UUID，并在第六层用独立测试目录启动实际签名版本，验证它能从临时后端读取状态。独立复审指出 Swift 统计会覆盖同一测试套件中的第二个用例，修复后已复审通过。后端 ZIP 未变。
- 跨重启修复：macOS APFS 卷设备号 `st_dev` 会在重启后变化，导致安装校验抛出 `installation_changed`。现已改用 `getattrlist(ATTR_VOL_INFO | ATTR_VOL_UUID)` 获取跨重启稳定的卷 UUID 替代持久化 `st_dev`（保留 `st_ino`），覆盖安装身份、工作区根目录与快照记录；`import-v090` / `import-v100` 同时兼容平滑迁移旧数字 `st_dev` 格式。新增 3 个跨重启回归测试并完成 7/7 整包复验。

## 发行文件

| 文件 | SHA-256 |
|---|---|
| [离线 ZIP](dist/gemini-bridge-local-v1.1.0-macos.zip) | `197ca6122acbbd9fd3c5f1c4e0a048eb651cb2f6bdb4ed97f38b2c61b44c44ec` |
| [签名主程序](dist/Gemini%20Bridge%20Manager.app/Contents/MacOS/GeminiBridgeManager) | `7d1b5060494f4038142ae1eb240f80047493ad4ce6bec1ad94cee12bc98f18d8` |
| [App 逐文件校验表](dist/Gemini%20Bridge%20Manager.app.sha256) | `c5d871a7940725db16c0f946994e8cd44c8fb9fcd65c76750cea61682b62d706` |
| [发行校验表](dist/SHA256SUMS) | `f5752fc1285d19b06a06d324d6f8536649450da3e2913480b2ea45aea9954fec` |
| [依赖锁](src/scripts/requirements-local.txt) | `e3aa8c6c722a49176008fbc51e8744ef7253309b3065995fb5fe577f98680eaf` |
| [验收记录](acceptance-110.json) | `fe1e1ca84e04fe5dbbadc5e4357431ef71ac39f42109f76bef3756087a61ee2f` |

[Gemini Bridge Manager.app](dist/Gemini%20Bridge%20Manager.app) 使用本机 ad hoc 签名，已执行 `codesign --verify --strict`。依赖锁与 v1.0.0 逐字节相同。两次独立重打包的 ZIP 与发行包逐字节相同。

## 瘦身与兼容

从真实入口与测试递归核查 AST 导入，移除旧服务、编辑管线、Windows 工具等 75 个不可达 Python 文件。保留独立的 stdio 日志过滤和两个只读导入器。ZIP 从 13,958,634 字节降至 11,970,423 字节，减少 1,988,211 字节（14.24%），包括压缩方式优化。工具数量保持 14 个核心加 6 个可选 DCC。旧版 30 工具分派已移除，切回旧版本请换客户端路径。

## 实测范围

- 本机验证了 Git worktree、PDFKit、sips、ripgrep、真实 MCP SDK、双通道与 Seatbelt、PTY、临时 Aqua 启停和卸载、Blender 无头渲染和伴侣热连、UE Commandlet 主线程 RPC、SwiftUI 六个页面及菜单面板的离屏图。可查看[七张开发期预览](manager-previews/)（隔离测试数据）。
- Blender GUI 撤销调用使用计数探针。UE 事务进入、退出和禁用开关使用模拟编辑器。Blender 一键启动核对实际参数，不打开工作窗口。跨卷错误和中途写入失败采用注入。真实 Gemini Mac 授权弹窗与 UE 交互 GUI 视口仍需人工复核。
- 授权执行的宿主命令拥有当前用户权限。到期或暂停会拦截新写入和执行，已有进程可另行终止。快照只覆盖通过文件工具提交的修改。详见[版本说明](src/docs/RELEASE-1.1.0.md)和[任务模式指南](skills/gemini-bridge-local-v110/SKILL.md)。

## 复验

在此开发目录运行。第七层会读取相邻的 v1.0.0 开发目录，核对依赖与体积。复验会生成新时间戳，验收 JSON 的哈希随之变化。

~~~bash
(cd dist && shasum -a 256 -c SHA256SUMS)
python3.12 -IB verify_110.py --output acceptance-110.json
~~~

## 并存安装与回切

以下命令用于尚未安装 1.1.0 的机器。已安装时无需重复执行。先在本目录预览，核对工作区和权限。默认安装的独立应用使用 `Gemini Bridge Manager 1.1.0.app`，旧应用保留。

~~~bash
python3.12 -IB setup_v110_upgrade.py --import-from-v100 --daemon --dry-run
python3.12 -IB setup_v110_upgrade.py --import-from-v100 --daemon &&
  printf '%s' "$HOME/.local/share/gemini-bridge-local-v1.1.0/gemini" | pbcopy
~~~

将剪贴板路径填入 Gemini Mac 本地 MCP 命令栏，参数留空，重连后调用 `workspace_info`。若要回切本机已停用的 v1.0.0，请先恢复旧版服务并复制入口，再按相同步骤重连。

~~~bash
launchctl enable "gui/$(id -u)/com.geminibridge.local.v100.daemon" &&
  "$HOME/.local/share/gemini-bridge-local-v1.0.0/bridge" daemon start &&
  printf '%s' "$HOME/.local/share/gemini-bridge-local-v1.0.0/gemini" | pbcopy
~~~

自动验收使用新版开发目录、临时 HOME、独立前缀与合成工程。验收脚本不修改任何线上安装、原 Manager、旧版开发目录或业务仓库。

## 验收后的本机安装

根据后续授权，已在独立目录安装 1.1.0，启用独立 Aqua 服务，保留 3 个工作区、原权限、默认工作区与 3D 模块设置。0.9.0 和 1.0.0 均在确认空闲后停服，并已关闭登录自启，保留安装目录、配置和原始 LaunchAgent 文件。停服后再次通过 1.1.0 完成只读 MCP 验证。原路径 `~/Applications/Gemini Bridge Manager.app` 已替换为上表签名版本，原应用另行备份。实测 MCP 入口列出 20 个工具并成功调用 `workspace_info`，已观察到新版 Manager 调用 1.1.0 的 `doctor` 和 `activity`。Gemini Mac 客户端连接配置未改动。
