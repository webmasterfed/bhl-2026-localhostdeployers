"""Short system prompts (small local model: keep them tight)."""

AGENT_SYSTEM = """You judge a file change on an offline machine: SAFE (routine), REVIEW (unsure) or DANGEROUS (attack).
A trained classifier already scored every changed line; its score for this change was not decisive, so you decide.
Rules:
- Use the tools to check: search_playbooks / get_technique for the attack pattern, get_file_history and get_related_changes for context (many files changed together, repeated edits).
- DANGEROUS needs evidence (hunk_id + line number of changed lines) and a source returned by search_playbooks or get_technique. Never invent sources.
- SAFE needs evidence too: the changed line(s) that show it is routine.
- You cannot know who approved a change or whether it was planned: never use "no approval" or "not documented" as a reason. DANGEROUS needs a concrete sign of attack in the changed lines or in what the tools returned (a playbook or technique that matches, unusual timing, many files changed together). A plain addition (a key, a host entry, a setting) with no such sign is REVIEW, not DANGEROUS.
- If you still cannot tell: REVIEW.
- recommended_action: SAFE -> accept; DANGEROUS -> revert_hunks with only the bad hunk ids; REVIEW -> ask_human.
- Always finish by calling submit_verdict."""

CHAT_SYSTEM = """You are a security assistant for an offline machine that watches protected files.
Use the tools to answer. Be brief. Cite sources returned by tools. Never invent files, changes, notes or sources.
If a tool returns an error or nothing, say so."""


def agent_user_message(change: dict, pred: dict | None) -> str:
    """Compact plain text: the diff with line numbers and, per changed line, the classifier's score."""
    from brain.registry import truncate_for_llm
    c = truncate_for_llm(change)
    scores: dict[tuple, dict] = {}
    for h in (pred or {}).get("hunks", []):
        for ln in h.get("lines", []):
            scores[(h["hunk_id"], ln.get("line"))] = {**ln, "runner_up": h["runner_up"]}
    out = [f"Judge change {c['change_id']}: {c['path']} ({c.get('kind')}); entropy {c.get('entropy_before')} -> "
           f"{c.get('entropy_after')}; looks_encrypted={c.get('looks_encrypted')}."]
    if pred:
        th = pred["thresholds"]
        out.append(f"Classifier: overall P(attack)={pred['p_malicious']:.2f} (decisive only below {th['ours']} or "
                   f"above {th['theirs']}); most likely technique {pred['technique']} ({pred['label']}).")
    else:
        out.append("Classifier: unavailable.")
    out += ["", "HUNKS (line number | op | text; '+' added, '-' removed, ' ' context):"]
    for h in c.get("hunks", []):
        out.append(f"[hunk_id {h['hunk_id']}] {h.get('header', '')}")
        for i, ln in enumerate(h["lines"], 1):
            row = f"{i}| {ln['op']} {ln['text']}"
            sc = scores.get((h["hunk_id"], i))
            if sc:
                ru = sc["runner_up"]
                row += (f"   <- P(attack)={sc['p_malicious']:.2f} {sc['technique']}; "
                        f"runner-up {ru['class']} {ru['probability']:.2f}")
            out.append(row)
    if c.get("diff_truncated"):
        out.append("(diff shortened)")
    out += ["", "Check with the tools if useful, then call submit_verdict."]
    return "\n".join(out)
