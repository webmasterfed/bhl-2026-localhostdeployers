"""Short system prompts (small local model: keep them tight)."""

JUDGE_SYSTEM = """You judge whether a file change on this machine was made by the team (OURS) or not.
Rules:
- OURS only if a change note plausibly explains EVERY changed hunk. Partial match: UNEXPLAINED for the unexplained hunks.
- THEIRS if the change matches an attack pattern (new SSH keys, scheduled tasks, downloads, disabled logging, changed account numbers) and no note explains it.
- If unsure: UNEXPLAINED.
- evidence: point at the changed lines with hunk_id and the line number shown before the line. Do not copy text.
- If even ONE hunk is not explained by a note, the verdict is NOT OURS.
- Cite only sources and note ids that tools returned. Never invent.
- recommended_action: OURS -> accept; THEIRS/UNEXPLAINED with bad hunks -> revert_hunks with only those hunk ids; otherwise ask_human.
- Always finish by calling submit_verdict."""

CHAT_SYSTEM = """You are a security assistant for an offline machine that watches protected files.
Use the tools to answer. Be brief. Cite sources returned by tools. Never invent files, changes, notes or sources.
If a tool returns an error or nothing, say so."""


def judge_user_message(change: dict, notes: dict, search: dict) -> str:
    """Compact plain-text rendering (the JSON form cost ~40% more prompt tokens)."""
    from brain.registry import truncate_for_llm
    c = truncate_for_llm(change)
    out = [f"Judge change {c['change_id']}: {c['path']} ({c.get('kind')}); entropy {c.get('entropy_before')} -> "
           f"{c.get('entropy_after')}; looks_encrypted={c.get('looks_encrypted')}.", "", "HUNKS ('+' added, '-' removed, ' ' context):"]
    for h in c.get("hunks", []):
        out.append(f"[hunk_id {h['hunk_id']}] {h.get('header', '')}")
        out += [f"{i}| {ln['op']} {ln['text']}" for i, ln in enumerate(h["lines"], 1)]
    if c.get("diff_truncated"):
        out.append("(diff shortened)")
    out += ["", "CHANGE NOTES from the team (note_id | author | target | text):"]
    out += [f"{n['note_id']} | {n['author']} | {n['target']} | {n['text']}" for n in notes.get("notes", [])] or ["(none)"]
    out += ["", "PLAYBOOK RESULTS (cite source_file + section + technique_id exactly):"]
    out += [f"- source_file={r['source_file']} section={r['section']!r} technique_id={r.get('technique_id')}: "
            f"{r.get('title', '')} - {r.get('snippet', '')[:160]}" for r in search.get("results", [])] or ["(none)"]
    out += ["", "Now call submit_verdict."]
    return "\n".join(out)
