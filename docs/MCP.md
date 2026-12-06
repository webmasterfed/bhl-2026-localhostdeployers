# Knowledge base over MCP

`knowledge/mcp_server.py` exposes our offline knowledge base as an **MCP server over stdio**.
Any MCP-capable client can then use our knowledge base, including other ACP agents in JetBrains Air (not only ours).
This is the extension point suggested in the task PDF.

| Tool | What it returns |
|---|---|
| `search_playbooks(query, k=3)` | Runbook sections and MITRE ATT&CK entries, each with `source_file` + `section` to cite |
| `get_technique(technique_id)` | MITRE technique: name, description, mitigations (old revoked IDs map to new ones) |
| `get_change_notes(since_minutes=120, path=null)` | What the team wrote down (optional; not used for verdicts) |

- **Read-only.** No tool changes files.
- **No network and no extra Python package.** It is plain JSON-RPC 2.0 over stdin/stdout, and logs go to stderr.
- **Same code as the agent's own tools** (`knowledge.tools.TOOLS`), so answers are identical.

## Register it in a client

Most MCP clients use this shape. Use absolute paths:

```json
{
  "mcpServers": {
    "aegis-knowledge": {
      "command": "C:/path/to/repo/venv/Scripts/python.exe",
      "args": ["C:/path/to/repo/knowledge/mcp_server.py"]
    }
  }
}
```

On Linux/macOS the command is `/path/to/repo/venv/bin/python`. The server works from any working directory.
For JetBrains Air, put the same `command` + `args` into the MCP server section of the Air / `acp.json` configuration.
Air passes MCP servers to ACP agents when it opens a session.

## Quick test without a client

```powershell
'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_technique","arguments":{"technique_id":"T1486"}}}' | python knowledge/mcp_server.py
```

Supported methods: `initialize`, `ping`, `tools/list`, `tools/call`. Supported protocol versions: 2025-06-18, 2025-03-26, 2024-11-05.
