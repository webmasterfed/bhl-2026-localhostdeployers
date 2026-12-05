"""Turn a verdict (00_CONTRACTS.md §6) into a short card for the chat.

The operator is under time pressure, so the card is short and scannable:
colour + verdict first, then one line each for who decided, reason, evidence, sources
and the recommended action.
"""

ICONS = {"SAFE": "🟢", "REVIEW": "🟡", "DANGEROUS": "🔴"}
LEVEL_ICONS = {"green": "🟢", "yellow": "🟡", "red": "🔴"}


def shorten(text: str, limit: int = 60) -> str:
    """Make long evidence readable: `ssh-rsa AAAAB3Nz… root@kali`."""
    text = " ".join(text.split())
    if len(text) <= limit:
        return text
    parts = text.split(" ")
    if len(parts) >= 3:
        short = f"{parts[0]} {parts[1][:8]}… {' '.join(parts[2:])}"
        if len(short) <= limit:
            return short
    return text[: limit - 1] + "…"


def format_source(src: dict) -> str:
    """`knowledge/data/runbooks/x.md § 2. Response · T1098.004`"""
    out = src.get("source_file") or "?"
    section = (src.get("section") or "").lstrip("#").strip()
    if section:
        out += f" § {section}"
    if src.get("technique_id"):
        out += f" · {src['technique_id']}"
    return out


def format_decider(v: dict) -> str:
    """`classifier (0.93)` / `AI agent (3 tool calls)` / `rules`"""
    by = v.get("decided_by")
    score = v.get("classifier_score")
    if by == "classifier":
        return f"classifier ({score:.2f})" if isinstance(score, (int, float)) else "classifier"
    if by == "agent":
        n = v.get("tool_calls")
        return "AI agent" + (f" ({n} tool call{'s' if n != 1 else ''})" if isinstance(n, int) else "")
    return "rules" if by == "rules" else "unknown"


def format_action(action: dict) -> str:
    kind = (action or {}).get("type")
    if kind == "revert_hunks":
        ids = action.get("hunk_ids") or []
        label = "hunk" if len(ids) == 1 else "hunks"
        return f"revert {label} {', '.join(str(i) for i in ids)}"
    if kind == "restore_file":
        return "restore the whole file from backup"
    if kind == "accept":
        return "accept (make this the new baseline)"
    if kind == "ask_human":
        return "review manually"
    return kind or "none"


def render_verdict(v: dict, path: str = None) -> str:
    """Markdown card for one verdict. `path` comes from the alert, if known."""
    icon = ICONS.get(v.get("verdict"), "⚪")
    target = path or v.get("change_id", "")
    lines = [f"\n{icon} **{v.get('verdict', '?')}** · {v.get('confidence', '?')} confidence — `{target}`\n"]
    lines.append(f"- **Decided by:** {format_decider(v)}")
    lines.append(f"- **Reason:** {v.get('reason', '').strip()}")
    for ev in v.get("evidence") or []:
        lines.append(f"- **Evidence:** hunk {ev.get('hunk_id')} · `{shorten(ev.get('text', ''))}`")
    sources = v.get("sources") or []
    lines.append("- **Sources:** " + ("; ".join(format_source(s) for s in sources) if sources else "none"))
    lines.append(f"- **Recommended:** {format_action(v.get('recommended_action'))}")
    return "\n".join(lines) + "\n\n"


def render_alert(level: str, title: str) -> str:
    """`DANGEROUS: ssh/authorized_keys` -> `🔴 **DANGEROUS** — ssh/authorized_keys`"""
    icon = LEVEL_ICONS.get(level, "⚪")
    verdict, _, path = (title or "").partition(": ")
    if path:
        return f"\n{icon} **{verdict}** — `{path}`\n\n"
    return f"\n{icon} **{title}**\n\n"
