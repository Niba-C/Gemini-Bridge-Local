"""Confidential stdio logging for the local agent."""
import logging
import os
import sys
from pathlib import Path
from mcp import __file__ as _MCP_PACKAGE_FILE


class _LocalMCPLogFilter(logging.Filter):
    # MCP 1.30 also uses logging.warning/debug directly from shared/session.py,
    # creating records named "root"; filter by originating package as well.
    _sdk_root = Path(_MCP_PACKAGE_FILE).parent
    _rejected = (
        "Received exception from stream:", "Failed to validate request:",
        "Message that failed validation:", "Failed to validate notification:",
        "Unhandled exception in receive loop:", "Response ID ", "Tool '",
    )

    def filter(self, record):
        if not (record.name == "mcp" or record.name.startswith("mcp.")
                or Path(record.pathname).is_relative_to(self._sdk_root)):
            return True
        prefix = record.msg if isinstance(record.msg, str) else ""
        kind = ("mcp_protocol_rejected" if prefix.startswith(self._rejected) else
                "mcp_protocol_diagnostic" if record.levelno >= logging.WARNING else
                "mcp_protocol_activity")
        # Python 3.12 handler filters support replacement records. No original
        # message arguments, exception, cached traceback or stack go to a sink.
        return logging.LogRecord("gemini_bridge.local_protocol", record.levelno,
                                 "", 0, kind, (), None)


def configure_stdio_logging(state: Path, *, local_only: bool = False, trial_only: bool = False) -> Path:
    """Route all Python logging exclusively to stderr and a local log file (never stdout)."""
    logs_dir = state / "logs"
    log_path = logs_dir / "stdio.log"
    root_logger = logging.getLogger()
    for handler in list(root_logger.handlers):
        stream = getattr(handler, "stream", None)
        if stream is sys.stdout:
            root_logger.removeHandler(handler)

    if not any(
        isinstance(h, logging.StreamHandler) and getattr(h, "stream", None) is sys.stderr
        for h in root_logger.handlers
    ):
        stderr_handler = logging.StreamHandler(sys.stderr)
        stderr_handler.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s"))
        root_logger.addHandler(stderr_handler)

    if not any(
        isinstance(h, logging.FileHandler) and Path(getattr(h, "baseFilename", "")) == log_path
        for h in root_logger.handlers
    ):
        file_handler = logging.FileHandler(log_path, encoding="utf-8")
        file_handler.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s"))
        root_logger.addHandler(file_handler)
    if os.name != "nt" and log_path.exists():
        os.chmod(log_path, 0o600)

    if local_only:
        guard = _LocalMCPLogFilter()
        for handler in root_logger.handlers:
            if not any(isinstance(f, _LocalMCPLogFilter) for f in handler.filters):
                handler.addFilter(guard)

    if root_logger.level == logging.NOTSET or root_logger.level > logging.INFO:
        root_logger.setLevel(logging.INFO)
    return log_path

