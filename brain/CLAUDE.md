# brain/ (P3)
Plan: brain/PLAN.md. Work only in brain/ (and our 3 files in contracts/fixtures/).
Use AGENT_TOOLS=fake until P2/P4 ship. All LLM/tool calls async
(httpx.AsyncClient for Ollama, asyncio.to_thread for sync tool functions).
Unit tests for validate.py must pass before every commit.
