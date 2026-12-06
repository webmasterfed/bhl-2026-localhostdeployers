"""Turn a verdict (00_CONTRACTS.md §6) into a short card for the chat.

The operator is under time pressure, so the card is short and scannable:
colour + verdict first, then one line each for who decided, reason, evidence, sources
and the recommended action.
"""

import re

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


def first_sentence(text: str, limit: int = 220) -> str:
    """One sentence for 'What it means'."""
    text = " ".join((text or "").split())
    m = re.search(r"(?<=[.!?])\s", text)
    out = text[: m.start()] if m else text
    return out if len(out) <= limit else out[: limit - 1] + "…"


def technique_of(v: dict) -> str:
    ids = []
    for s in v.get("sources") or []:
        tid = s.get("technique_id")
        if tid and tid not in ids:
            ids.append(tid)
    return ", ".join(ids) or "—"


def format_score(v: dict) -> str:
    score = v.get("classifier_score")
    return f"{score:.2f}" if isinstance(score, (int, float)) else "—"


def render_verdict(v: dict, path: str = None) -> str:
    """Markdown card, same structure for SAFE / REVIEW / DANGEROUS."""
    verdict = v.get("verdict", "?")
    icon = ICONS.get(verdict, "⚪")
    target = path or v.get("change_id", "")
    out = [f"### {icon} {verdict} — `{target}`", "",
           "| | |", "|---|---|",
           f"| **Decided by** | {format_decider(v)} |",
           f"| **Score** | {format_score(v)} |",
           f"| **Technique** | {technique_of(v)} |",
           "",
           f"**What it means:** {first_sentence(v.get('reason', ''))}", ""]
    ev = v.get("evidence") or []
    if ev:
        out.append("**Evidence**")
        out.append("```")
        out += [f"hunk {e.get('hunk_id')}" + (f" (score {e['score']:.2f})" if isinstance(e.get("score"), (int, float)) else "")
                + f": {shorten(e.get('text', ''))}" for e in ev]
        out.append("```")
    else:
        out.append("**Evidence:** none")
    sources = v.get("sources") or []
    if sources:
        out.append("")
        out.append("**Sources**")
        out += [f"- `{s.get('source_file') or '?'}` § {(s.get('section') or '').lstrip('#').strip() or '—'}"
                for s in sources]
    else:
        out += ["", "**Sources:** none"]
    out += ["", f"**Recommended action:** {format_action(v.get('recommended_action'))}"]
    return "\n".join(out) + "\n\n"


def render_alert(level: str, title: str) -> str:
    """`DANGEROUS: ssh/authorized_keys` -> `🔴 **DANGEROUS** — ssh/authorized_keys`"""
    icon = LEVEL_ICONS.get(level, "⚪")
    verdict, _, path = (title or "").partition(": ")
    if path:
        return f"\n{icon} **{verdict}** — `{path}`\n\n"
    return f"\n{icon} **{title}**\n\n"
