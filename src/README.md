# Gemini Bridge Local 1.1.0

Apple Silicon macOS 本地 stdio MCP 连接器。默认 14 个核心工具，按需开启 6 个 3D / DCC 工具。

[安装、切换与恢复](docs/RELEASE-1.1.0.md) · [任务模式操作指南](skills/gemini-bridge-local-v110/SKILL.md)

使用 Python 3.12 和已安装的 uv。解压后先执行 `shasum -a 256 -c SHA256SUMS`，再运行 `python3.12 -IB scripts/install-local.py --offline`。安装默认停用，登记可信目录、启用并启动 Daemon 后才能使用。
