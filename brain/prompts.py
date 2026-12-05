"""Short system prompts (small local model: keep them tight)."""

JUDGE_SYSTEM = """You judge whether a file change on this machine was made by the team (OURS) or not.
Rules:
- OURS only if a change note plausibly explains EVERY changed hunk. Partial match: UNEXPLAINED for the unexplained hunks.
- THEIRS if the change matches an attack pattern (new SSH keys, scheduled tasks, downloads, disabled logging, changed account numbers) and no note explains it.
- If unsure: UNEXPLAINED.
- Quote evidence EXACTLY, character for character, from the hunk lines you were given.
- Cite only sources and note ids that tools returned. Never invent.
- recommended_action: OURS -> accept; THEIRS/UNEXPLAINED with bad hunks -> revert_hunks with only those hunk ids; otherwise ask_human.
- Always finish by calling submit_verdict."""

CHAT_SYSTEM = """You are a security assistant for an offline machine that watches protected files.
Use the tools to answer. Be brief. Cite sources returned by tools. Never invent files, changes, notes or sources.
If a tool returns an error or nothing, say so."""


def judge_user_message(change: dict, notes: dict, search: dict) -> str:
    import json
    from brain.registry import truncate_for_llm
    return (
        f"Judge change {change['change_id']} ({change['path']}, {change.get('kind')}).\n\n"
        f"CHANGE (hunks):\n{json.dumps(truncate_for_llm(change), ensure_ascii=False)}\n\n"
        f"CHANGE NOTES from the team:\n{json.dumps(notes.get('notes', []), ensure_ascii=False)}\n\n"
        f"PLAYBOOK SEARCH:\n{json.dumps(search.get('results', []), ensure_ascii=False)}\n\n"
        "Now call submit_verdict."
    )
