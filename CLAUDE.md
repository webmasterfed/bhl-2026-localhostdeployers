# Aegis — rules for every Claude Code session
- Read `contracts/CONTRACTS.md` first. It is the law; if anything conflicts, it wins.
- Then read the CLAUDE.md / PLAN.md in the folder you own. Edit only that folder.
- Python 3.11+, cross-platform (Windows/macOS/Linux): pathlib only, no shell-specific code.
- Process B (agent) never prints to stdout — logging to stderr / data/logs only.
- Tools return dicts, never raise; on failure `{"error": "..."}`.
- Use fixtures in contracts/fixtures/ until the real dependency ships.
- Commit small, on your own branch (p1-interface / p2-sensing / p3-brain / p4-knowledge).
