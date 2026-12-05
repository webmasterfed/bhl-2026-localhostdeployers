"""Entry point that JetBrains Air starts (see config/acp.json.example).

Air talks to us over stdin/stdout using JSON-RPC (the ACP protocol).
That means stdout is a private channel: if anything else prints there,
Air receives garbage and the connection breaks. So this file:
  1. keeps the real stdout aside for the ACP writer only,
  2. points sys.stdout at stderr, so stray print() calls are harmless,
  3. sends all logs to data/logs/agent.log and stderr,
  4. starts the ACP server.
"""
import asyncio
import logging
import os
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent


def _setup_paths() -> None:
    # Air may start us from any folder; make imports and relative paths work.
    sys.path.insert(0, str(REPO_ROOT))
    os.chdir(REPO_ROOT)


def _protect_stdout():
    """Return the real stdout (binary) for the protocol; send print() to stderr."""
    protocol_out = sys.stdout.buffer
    sys.stdout = sys.stderr
    return protocol_out


def _setup_logging() -> None:
    log_dir = REPO_ROOT / "data" / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    logging.basicConfig(
        level=os.environ.get("AGENT_LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        handlers=[
            logging.FileHandler(log_dir / "agent.log", encoding="utf-8"),
            logging.StreamHandler(sys.stderr),
        ],
    )


def main() -> None:
    _setup_paths()
    protocol_out = _protect_stdout()
    _setup_logging()
    log = logging.getLogger("run_agent")
    log.info("agent starting, brain=%s", os.environ.get("AGENT_BRAIN", "echo"))

    from interface import acp_server  # imported after stdout is protected

    try:
        asyncio.run(acp_server.main(sys.stdin.buffer, protocol_out))
    except KeyboardInterrupt:
        pass
    finally:
        log.info("agent stopped")


if __name__ == "__main__":
    main()
