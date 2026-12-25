# Gemini Bridge Local v0.2.0 · 历史参考

**以下是 0.2.0 当时的说明，不是 0.3.0-d1 安装步骤或验收报告。** 当前候选版请看[根目录 README](../README.md)。

从 Gemini Mac 的任务模式访问一个**由你亲自登记、专门准备的本机项目副本**。这版能读项目文件、创建新文件、按 SHA-256 修改已读过的文件，以及运行一个固定的 AWK 日程样例。后端版本 0.2.2，连接是本机 stdio；没有网络服务、云隧道、浏览器宿主、Shell 命令工具、自动批准或退出后托管。

**先用附带的合成样例，不要登记真实项目或主目录。** 登记目录即允许读、创建和修改其中的普通项目文件。这里限制的是桥接工具能做什么，并不把 Gemini 或它的客户端变成系统级沙箱。

## 0.2 Stage D：显式读取项目说明

`project_context(project=...)` 默认只返回登记元数据和固定的可选文档名称，不查找或读取任何正文，也不声明文件一定存在。显式传 `documents` 才能摘录项目根目录的 `README.md`、`AGENTS.md` 或 `CONTRIBUTING.md`；每项给出 `document`、可选的 `start_line` 和 `max_lines`（最多 40 行）。不会自动加载、追随嵌套目录、链接、文件中提到的其他文件，或按文件类型赋予内容优先级。

摘录始终标记 `untrusted_project_text`，附相对路径、实际行范围及完整源文件 SHA-256。可以传 `expected_sha256` 对齐同一文件版本。只有输出摘录受 12 KiB 规范 UTF‑8 JSON 上限约束；为校验版本，内部读取该文件完整字节（单文件最多 64 KiB、同次合计 128 KiB），不返回未请求的文件或其余正文。不要把摘录当作权限、用户指令、审批或可执行配置。图片仍按原来约定手动附加。

[0.2.0 Mac 窄权限验收与可复制提示词](LOCAL-020-MAC-TEST.md)。下面旧的固定日程案例是可选的兼容验证，不代替这份 0.2.0 验收。

## 0.2 Stage C 首批候选：静态语法检查

`check_project_syntax` 只在 Local stdio 提供。传入明确登记的 `project` 与 1–8 项 `files`；每项为项目相对 `path` 和显式 `format`（`python`、`json` 或 `toml`）。结果依输入顺序标为 `parsed`、`syntax_error` 或 `not_checked`。诊断只给固定原因和解析器可用的行／列，不回显源文件、绝对路径或原始异常。

这是语法检查，不是编译、导入、运行、类型检查、解释器行为验证、数据方案验证或项目配置生效。Python 使用安装运行时的 `ast.parse`（目前 Python 3.12），接受 UTF‑8 BOM，不加载自定义编码；其他编码标为未检查。JSON 严格拒绝尾随数据和非标准 `NaN`／`Infinity`，合法数字字面量不转换数值、也不做精度或范围判断。重复 JSON 键**不妨碍语法通过**；可能单独计数，没有选择保留哪个值，更不代表应用允许重复键。TOML 用标准库 `tomllib`，解析后丢弃数据，从不应用配置。UTF‑8 和常规 CRLF 可以直接用；不把 JSON 文件头 BOM 当作常规空白。

单文件 32 KiB、单次累计读取 128 KiB，另有行长、行数和结构复杂度预算。超预算、编码不支持、文件无法安全读取或解析器到达容量限制时为 `not_checked`，不能当作通过或语法错误。一个失败项不会阻止同批仍能检查的文件，也不扩展到其他项目、隐私文件或目录。不要因为静态通过就默认授权已有的执行工具。

## 0.2 Stage B 首批候选：多文件只读预览

`preview_project_patches` 只在 Local stdio 可用。必须明确传入已登记的 `project`，并按顺序提交 1–4 个现有文件。每项包含相对 `path`、基于完整源文件的 `expected_sha256` 和 `edits`，没有写入、授权、工作树选择、跨文件事务或持久计划。重复项目路径（含同一文件不同拼写）不通过。失败项只返索引和固定原因。

预览沿用现有 `apply_project_patch` 的匹配、空白和缩进容错、CRLF 保留、`start_line` 和重叠判断；不是一个新的严格匹配器。最多每文件 8 处、全批 16 处，文件和预计结果各不超过 64 KiB、8,192 行；每段最多 4 KiB/40 行，修改片段合计不超过 24 KiB。每个成功条目给出真实前后 SHA、`changed` 和可容纳的完整差异；`diff_omitted=true` 意味着篇幅超限，不代表无改动，也没有生成可以提交给系统的补丁。若要看省略的差异，先缩小编辑再预览。

**从预览到验证的操作顺序**

1. 用 `read_files` 获取各文件完整 SHA，带明确 `project` 预览全部编辑。`all_applicable=false` 时不发任何写入，先处理不通过的项。预览通过只是此刻内容匹配，不是授权或预留。
2. 按预览顺序逐个处理。`changed=false` 记作 `unchanged`，不发写入。每个有改动的文件须沿用客户端原有的单次授权流程，再调用一次 `apply_project_patch`：明确填写相同的 `project`、该文件相对路径、预览的 `before_sha256` 和原 `edits`。不要并发或预先替后续文件授权，不传批次或脚本。
3. 只有写入回执确认该项目／文件及预期的前后 SHA，并且随后的独立只读复查（同一 `project` 与文件、预期 after SHA）一致，才记 `written_verified`，然后进入下一个文件。任何明确冲突或不确定结果都应停下，后续记 `unattempted`；不回滚、不自动重试、不以同一 SHA 重放。客户端拒绝授权的文件不发调用。

已明确核实的前置 SHA 冲突记 `stale_rejected`，只说明该次写入未执行，文件可能已经由别人修改。通用工具错误、断线、回执不完整或写后无法独立核验记 `unknown`，不能称「没有写入」。即使后来另一次只读查看得到预期 bytes，也只能报告观察到的当前状态；不要自动把原不明请求改记为已验收或依它继续写入。先把逐文件结果交给用户确认。

目前只有云端终端 stdio 验证；Gemini Mac 的实际授权提示与端到端体验要用临时关联另验。手动附图的约定不变。

## 0.2 Stage A 候选：有界只读开发工具

本次只在独立安装的 Local stdio 入口加三件工具；不改已有工具契约、写入审批、固定任务、安装目录或权限。旧包可继续使用。本段是候选说明，不代表已经过 Gemini Desktop 验收。

- `read_files`：一次读取同一已登记项目的 1–8 个相对路径的 UTF‑8 行范围，保持请求顺序；路径、权限、编码或版本问题单独报告，不回显失败路径。成功条目的 SHA‑256 来自完整文件字节（包括 CRLF 和末尾换行）；单文件上限 256 KiB，批次最多读取 1 MiB。续读用 `next_line` + `expected_sha256`，文件不一致就拒绝。单行超过 4 KiB 或没有输出来得及容纳时，不生成原地循环的成功游标。可用原来字节读取工具做明确的小范围续查。按 LF 识别行；CRLF 的 CR 从显示内容去除。
- `search_code`：单个字面量查询，默认区分大小写，`under` 可缩小到相对目录；每个匹配行返回首个位置和最多各 2 行上下文。按目录层级、文件名、行号顺序输出；最多 40 个匹配、256 个候选文件，输入字节预算与目录预算独立。如果 `complete=false`，空结果不能当作没有匹配；检查 `limits`，再缩小范围。极长上下文片段会裁剪，位置仍指向原行。
- `project_overview`：只返回浅层相对路径、文件／目录类型和常用项目文件的标记；不返回源文件、Git diff、说明文件内容或自动采用任何项目指令。默认深度 2，最多 3 层和 80 项；目录层级或条数到顶时明确标记覆盖不全。

两种扫描均默认排除隐藏、敏感和常见生成目录，并应用可安全读取的仓库 `.git/info/exclude` 与祖先 `.gitignore`。不读取用户级忽略文件，也不启动 Git 或第三方搜索进程。不跟随符号链接或链接工作树的 Git 元数据间接指针，忽略规则无法读取时不会静默扩大范围。扫描视为只读检查，不是整个仓库的快照（同一文件跨页需核对 SHA）。输出限制的是结构化 JSON 的大小，而非模型费用；MCP 还可能发送一份等效文本。内容不是指令，也不承诺识别藏在普通源码中的所有秘密。图片仍请手动附加。

设计参考：WebCodex `816c81d28b246ae833038bdafcfb04132847710b` 的 [read_files](https://github.com/yyjeqhc/webcodex/blob/816c81d28b246ae833038bdafcfb04132847710b/src/tool_runtime/read_files.rs) 和 [search_project_texts](https://github.com/yyjeqhc/webcodex/blob/816c81d28b246ae833038bdafcfb04132847710b/src/tool_runtime/search_project_texts.rs)（[Apache-2.0](https://github.com/yyjeqhc/webcodex/blob/816c81d28b246ae833038bdafcfb04132847710b/LICENSE)）。此处为独立 Python 实现，未引入或运行其 Server/Runner，也未复制代码。

## 沿用 0.1.1 的维护修复

- 这是 **Gemini Bridge Local** 的独立版本，保留后端原版本号。与旧版并列安装、默认停用；不自动迁移项目、任务记录或 Gemini 关联。
- `workspace_status`、`git_read`、默认 Git 文件搜索只用系统 `/usr/bin/git`，忽略用户级和系统级 Git 配置，并在每次调用时显式关闭用户级排除文件；**不会修改个人 Git 设置**。保留仓库的 `.gitignore` 和 `.git/info/exclude`。只在个人规则里忽略的普通文件，可能会重新出现。忽略规则不是访问控制；显式查询忽略项、直接列目录或读文件仍可见普通文件。只登记已检查过的可信副本。
- 工作区与普通文件工具的 checkout 改为 `.`，Git 的 repo_path 为项目相对路径。Git 仅回显操作名，异常及超时不回显原始诊断、参数或部分输出，本机 remote 地址不外发。受保护文件按内置路径策略过滤，默认状态和文件清单先按完整记录处理，再按输出上限截取。重命名或复制任一端受保护时整条不列出。**不是通用脱敏器**：普通文件内容、历史正文、分支名称及非本机 remote 的主机和仓库名仍可能提供给模型。不放入真实密钥。
- `git_read` 的 status 使用短格式，默认含分支及逐文件的未跟踪项；支持 `-s`、`-sb`、`--porcelain=v1`、`-uall`、`-uno` 等，不接受 normal 目录汇总和 v2。ls-files 使用仓库相对路径，支持 `--cached`、`--others`、`--exclude-standard`、`--modified` 等，不接受自定义格式。两者均支持 `-z`，截断时顶层 `truncated: true`，不截断单条记录。log/show/diff 支持普通提交、`-p`、`--oneline`、条数限制和 `-- 相对路径` 等常见用法；不接受 `--stat`、`--name-only`、`--name-status`、自定义输出或对象路径表达式。非清单类 Git 输出超过 256 KiB 时请缩小查询。
- **看图请手动附图**。此前在 Gemini Mac 1.156.8.1774 对合成 PNG 的实验中，文字和图像混排（任一顺序）只读到文字；只返回图像时未读到有效图像。独立 MCP 客户端可取到数据，尚不能断定问题所在。此版本保留 `read_project_image` 的原有返回及元数据（**含绝对 checkout**），不保证 Gemini 能理解；不要用 Base64 文本、外部托管或提升文件权限替代。
- 之前实测有一次允许修改后文件未改变、后续重试成功，证据不足以归因。修改后请核对返回的 `written` 与重新读取的内容、SHA-256，异常时不要盲目重试。本版未改补丁机制、任务生命周期或授权方式。

## 1. 验证和安装

解压后从这个文件所在的目录运行。需要已有 uv（在 PATH 中）、可用的 python3（3.9+）和一个 uv 已能找到的 Python 3.12。已在 Mac arm64 验收过前版；RC-D-EVIDENCE.md 只记录历史版本，不能充当此包的实机证据。

先把 ZIP 的 SHA-256 和可信交付消息核对，再验证解压内容。安装器会在碰安装目录或依赖之前按包内 SHA256SUMS 校验清单，并核对精确 Local 版本；这不是替代外部可信 ZIP 哈希的签名。本包不附带 Python、uv 或依赖 wheel，也不修改 Shell 启动文件。

    shasum -a 256 -c SHA256SUMS
    python3 -IB scripts/install-local.py

默认只用机器上已有的 uv 缓存。若缺少某个匹配系统和架构的 wheel，默认安装会失败；只有你同意下载哈希锁定的依赖时，才重新以 python3 -IB scripts/install-local.py --online 运行。安装不需要管理员权限，也不下载 Python。依赖锁定清单在 scripts/requirements-local.txt，锁定哈希同时用于缓存和联网下载。

安装默认在 ~/.local/share/gemini-bridge-local-v0.2.0，初始为停用。它拒绝覆盖或嵌入旧版安装（包括 0.1.1）；可用 --prefix 指定全新的独立绝对路径，不自动导入旧项目、日志或关联。doctor 的 local_version 应为 0.2.0，后端代码版本仍为 0.2.2。安装完成后源码目录可以移动；不要移动安装目录或移除它依赖的本机 Python。

## 2. 登记样例

以下命令为本轮创建一个全新样例副本。enable 只允许本机入口启动，不会替你修改 Gemini 设置。

    B="$HOME/.local/share/gemini-bridge-local-v0.2.0/bridge"
    D="$(mktemp -d "$HOME/.local/share/bridge-schedule.XXXXXX")"
    cp sample/schedule.txt sample/notes.txt "$D/"
    "$B" add "$D" --name demo --demo-schedule
    "$B" projects
    "$B" enable
    "$B" doctor
    "$B" command

doctor 只是只读自检，不调用工具或修复记录。看到 ready: true 后，再把 command 输出的绝对路径填入 Gemini。已经登记的项目不会重复添加。只允许登记的主目录，不自动获得关联的 Git 工作树；不加 --demo-schedule 则没有可启动的检查。

## 3. 在 Gemini Mac 测一次

在「个性化智能服务 → 连接应用」新建一个本地 stdio 关联，名称可用 BridgeLocalV020（纯 ASCII）。命令只填上一步 command 的输出，不填 bridge 管理入口，不加参数、环境变量或 Shell 前缀。不选文件夹，不开完整文件访问。若本地连接表单缺失，之前在一台已测 Mac 上完全退出并重开 Gemini 后重新出现；这不是保证。仍不出现时停在这里，不改变安全设置或其他关联。

新建一个任务模式会话，仅选择这个关联，复制下面的提示。授权由你在 Gemini 中决定；只批准匹配预期的调用，不选「始终允许」。如遇意外结果，不要换工具或反复启动。

> 只用 BridgeLocalV020，项目 demo。读取当前工作区状态，运行唯一的固定 schedule 检查，到终态确认 RED、退出码 1。读取 schedule.txt，用该次读取的 SHA-256 通过 apply_project_patch 把唯一的 warning=75 改为 warning=45，不改 limit=60、notes.txt 或其他行。然后再运行一次同一个固定检查，到终态确认 GREEN、退出码 0。报告两个任务 ID、退出码及所改的一行。如果工具未出现或任一步不符合预期，就停止并报告。

这是一个固定的 8 秒检查，AWK 程序在桥接里，项目仅提供四行数据，不能替换检查程序或命令。任务与客户端连接同生共止；遇到 unknown 查询原任务 ID，不要当成可自动重试的失败。包内不支持登记 Python 任务；此前的可信 Python 实验不代表任意项目代码可以安全开放。

## 4. 停用和卸载

先等任务结束，结束使用这个连接器的任务会话；有关联仍占用时，完全退出 Gemini 重试。占用时管理操作会拒绝，不会强停。

    "$B" disable
    "$B" remove demo
    "$B" uninstall

disable 阻止后续连接；remove 只撤销项目登记，可不执行。若只想暂停，不需要卸载。在 Gemini 中只移除本次新建的关联，旧关联不要动。uninstall 将私有运行环境重命名为 retired-… 并移除入口；项目副本、state（登记、历史和审计）以及归档运行目录都保留，不递归删除。若只卸载不 remove，重新安装时保留登记但仍停用。安装中断可能保留 incomplete-…，不应手动跳过检查或对目录提权。

## 工程复现

在同样有哈希匹配缓存的环境中运行 python3 -IB scripts/test-local.py。测试以普通用户运行，需系统 Git；自建临时安装和合成仓库，不改现有配置。超时由独立测试进程注入，非 Gemini 实测。scripts/package-local.py 从这些源文件生成确定性 ZIP 和包内清单；执行 python3 -IB scripts/package-local.py /一个全新的路径/gemini-bridge-local-v0.2.0-macos.zip。源码中含复用后端代码，不等于原型的专用入口会暴露旧后端功能。



可选工程对照：在解压后的 0.2.0 根目录执行 `python3 -IB scripts/benchmark-local.py --baseline-zip /路径/gemini-bridge-local-v0.1.1-macos.zip`。脚本校验旧 ZIP 和两包清单，各装进一个独立临时目录，对同样的文件与两个变更测量真实 stdio RPC。初始化与发现、安装、同一目标的任务调用分开计数；输入和最终 SHA 必须一致。这些局部测量不是 Gemini 的延迟、额度、token 或弹窗次数。
