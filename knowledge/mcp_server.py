"""MCP server (stdio) exposing the read-only knowledge tools to any MCP/ACP client.

Tools: search_playbooks, get_technique, get_change_notes (same as knowledge.tools.TOOLS).
Transport: newline-delimited JSON-RPC 2.0 on stdin/stdout (MCP stdio transport).
No third-party dependency, works offline. stdout carries protocol messages only; logs go to stderr.

Run:  python knowledge/mcp_server.py        (any working directory)
"""
from __future__ import annotations

import json
import logging
import sys
from pathlib import Path

if __package__ in (None, ""):  # allow `python knowledge/mcp_server.py` from any folder
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from knowledge.tools import TOOLS  # noqa: E402

log = logging.getLogger("knowledge.mcp")

SERVER_INFO = {"name": "aegis-knowledge", "version": "1.0.0"}
SUPPORTED_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")
INSTRUCTIONS = ("Offline security knowledge base: team change notes, incident-response runbooks and "
                "MITRE ATT&CK v20.1. Read-only. Cite results by source_file + section.")
_BY_NAME = {t["name"]: t for t in TOOLS}


def _tool_list() -> list[dict]:
    return [{"name": t["name"], "description": t["description"], "inputSchema": t["parameters"],
             "annotations": {"readOnlyHint": True, "openWorldHint": False}} for t in TOOLS]


def _call_tool(name: str, arguments: dict | None) -> dict:
    tool = _BY_NAME.get(name)
    if tool is None:
        result = {"error": f"unknown tool {name!r}"}
    else:
        allowed = set(tool["parameters"].get("properties", {}))
        kwargs = {k: v for k, v in (arguments or {}).items() if k in allowed}
        try:
            result = tool["fn"](**kwargs)
        except Exception as e:  # tools never raise, but missing required args raise TypeError here
            result = {"error": f"{name} failed: {e}"}
    return {
        "content": [{"type": "text", "text": json.dumps(result, ensure_ascii=False)}],
        "structuredContent": result,
        "isError": "error" in result,
    }


def handle(msg: dict) -> dict | None:
    """Handle one JSON-RPC message. Returns a response dict, or None for notifications."""
    method, msg_id, params = msg.get("method"), msg.get("id"), msg.get("params") or {}
    if msg_id is None:  # notification (e.g. notifications/initialized, notifications/cancelled)
        return None
    if method == "initialize":
        requested = params.get("protocolVersion")
        version = requested if requested in SUPPORTED_VERSIONS else SUPPORTED_VERSIONS[0]
        result = {"protocolVersion": version, "capabilities": {"tools": {"listChanged": False}},
                  "serverInfo": SERVER_INFO, "instructions": INSTRUCTIONS}
    elif method == "ping":
        result = {}
    elif method == "tools/list":
        result = {"tools": _tool_list()}
    elif method == "tools/call":
        result = _call_tool(params.get("name", ""), params.get("arguments"))
    else:
        return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32601, "message": f"method not found: {method}"}}
    return {"jsonrpc": "2.0", "id": msg_id, "result": result}


def serve(stdin=None, stdout=None) -> None:
    stdin = stdin or sys.stdin
    stdout = stdout or sys.stdout
    for line in stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except ValueError:
            resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}}
        else:
            if isinstance(msg, list):  # JSON-RPC batch (older protocol versions)
                resp = [r for r in (handle(m) for m in msg if isinstance(m, dict)) if r is not None] or None
            elif isinstance(msg, dict):
                resp = handle(msg)
            else:
                resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "invalid request"}}
        if resp is not None:
            stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            stdout.flush()


def main() -> int:
    logging.basicConfig(level=logging.INFO, stream=sys.stderr, format="%(levelname)s %(name)s %(message)s")
    for stream in (sys.stdin, sys.stdout):
        try:
            stream.reconfigure(encoding="utf-8", newline="\n")
        except (AttributeError, ValueError):
            pass
    log.info("aegis-knowledge MCP server ready (%d tools)", len(TOOLS))
    serve()
    return 0


if __name__ == "__main__":
    sys.exit(main())
