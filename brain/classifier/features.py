"""Turn a change event (CONTRACTS §3) into model features: one sample per changed line.

A feature is a short string such as "+w:curl" (the added line contains the word curl) or
"chg:enabled:true>false" (a setting went from true to false). Every changed line also gets the
features of its file (path, kind, entropy) and of its hunk (shape, size). Nothing here decides
anything: benign and malicious training examples go through the same code, and the model learns
from data how much each feature counts and for which class.
"""
from __future__ import annotations

import math
import re
from pathlib import PurePosixPath

_IBAN = re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b")
_URL = re.compile(r"\b(?:https?|ftp)://([^\s/:'\"|;)]+)(?::\d+)?([^\s'\"|;)]*)", re.I)
_IP = re.compile(r"\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b")
_B64 = re.compile(r"[A-Za-z0-9+/]{32,}={0,2}(?:…[A-Za-z0-9+/=]*)?")
_HEX = re.compile(r"\b[0-9a-fA-F]{20,}\b")
_EMAIL = re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b")
_TOKEN = re.compile(r"<[a-z_0-9]+>|/dev/tcp|/dev/udp|/dev/null|/dev/shm|[a-z][a-z0-9_]*|\d+|\|\||&&|>>|2>&1|>&|[|;&>`!]|\$\(")
_KV = re.compile(r"""^\s*["']?([A-Za-z_][\w.\-]{0,23}(?: [A-Za-z][\w.\-]{0,23}){0,2})["']?\s*[:=]\s*(.*?)\s*,?\s*$""")
_SEC_YAML = re.compile(r"""^(\s*)["']?([A-Za-z_][\w.\-]*)["']?\s*:\s*\{?\s*$""")
_SEC_INI = re.compile(r"^\s*\[([^\]]+)\]\s*$")
_SSH = re.compile(r"(ssh-(?:rsa|ed25519|dss)|ecdsa-sha2-nistp\d+|sk-ssh-ed25519@openssh\.com)\s+"
                  r"([A-Za-z0-9+/=]{16,}(?:…[A-Za-z0-9+/=]*)?)(?:\s+(.*))?$")
_HOSTS = re.compile(r"^\s*(\d{1,3}(?:\.\d{1,3}){3}|::1|[0-9a-f]*:[0-9a-f:]+)\s+([^#]+)")
_TRUE = {"true", "yes", "on", "enabled", "enable"}
_FALSE = {"false", "no", "off", "disabled", "disable"}

PLACEHOLDERS = {
    "<ip_pub>": "a public IP address", "<ip_priv>": "a private IP address", "<ip_loop>": "a loopback address",
    "<ip_any>": "0.0.0.0", "<ip_link>": "a link-local address", "<iban>": "a bank account number",
    "<url>": "a URL", "<b64>": "a key or base64 blob", "<hex>": "a long hex string", "<num>": "a number",
    "<email>": "an e-mail address", "<empty>": "an empty value",
}


def ip_class(a: str, b: str) -> str:
    a_, b_ = int(a), int(b)
    if a_ == 127:
        return "<ip_loop>"
    if a_ == 0:
        return "<ip_any>"
    if a_ == 10 or (a_ == 172 and 16 <= b_ <= 31) or (a_ == 192 and b_ == 168):
        return "<ip_priv>"
    if a_ == 169 and b_ == 254:
        return "<ip_link>"
    return "<ip_pub>"


def split_ident(s: str) -> list[str]:
    """'auditLog_retention-days' -> ['audit', 'log', 'retention', 'days'] (letters only)."""
    s = re.sub(r"([a-z])([A-Z])", r"\1 \2", s or "")
    return [t for t in re.findall(r"[a-z]+", s.lower()) if len(t) > 1]


def normalize(text: str, found: list | None = None) -> tuple[str, list[str]]:
    """Replace values that vary (IPs, URLs, account numbers, key blobs) by class tokens.
    Returns (lower-case text, extra features about the replaced values). If `found` is given,
    (class, raw value) pairs are appended to it."""
    extras: list[str] = []
    seen = found if found is not None else []

    def sub(cls: str):
        def f(m: re.Match) -> str:
            seen.append((cls, m.group(0).replace(" ", "")))
            return f" {cls} "
        return f

    t = _IBAN.sub(sub("<iban>"), text)

    def url(m: re.Match) -> str:
        host, rest = m.group(1).lower(), m.group(2) or ""
        seen.append(("<url>", m.group(0)))
        ip = _IP.fullmatch(host)
        if ip:
            extras.append(f"url_host:{ip_class(ip.group(1), ip.group(2))}")
        else:
            labels = host.split(".")
            extras.append(f"url_tld:{labels[-1]}")
            extras.extend(f"url_label:{x}" for x in split_ident(".".join(labels[:-1]))[:4])
        ext = PurePosixPath(rest.split("?")[0]).suffix.lower().lstrip(".")
        extras.append(f"url_ext:{ext or 'none'}")
        return " <url> "

    t = _URL.sub(url, t)
    t = _EMAIL.sub(sub("<email>"), t)

    def ip(m: re.Match) -> str:
        cls = ip_class(m.group(1), m.group(2))
        seen.append((cls, m.group(0)))
        return f" {cls} "

    t = _IP.sub(ip, t)
    t = _B64.sub(sub("<b64>"), t)
    t = _HEX.sub(sub("<hex>"), t)
    return t.lower(), extras


def tokens(normed: str) -> list[str]:
    out = []
    for tok in _TOKEN.findall(normed):
        if tok.isdigit():
            tok = tok if tok in ("0", "1") else "<num>"
        out.append(tok)
    return out


def value_norm(val: str) -> str:
    v = val.strip().strip("\"'").strip().rstrip(",").strip("\"'")
    if not v or v in ("{", "[", "[]", "{}", "null", "~"):
        return "<empty>"
    low = v.lower()
    if low in _TRUE:
        return "true"
    if low in _FALSE:
        return "false"
    normed, _ = normalize(v)
    toks = tokens(normed)
    if not toks:
        return "<other>"
    return toks[0][:20]


def parse_kv(text: str) -> tuple[str, str] | None:
    s = text.strip()
    if not s or s.startswith(("#", ";", "//")):
        return None
    m = _KV.match(text)
    if not m or not m.group(2).strip():
        return None
    return m.group(1).strip().lower(), m.group(2)


def _indent(text: str) -> int:
    return len(text) - len(text.lstrip(" \t"))


def section_of(lines: list[dict], idx: int) -> list[str]:
    """Name tokens of the YAML/JSON block or INI section the line at idx belongs to (if visible in the hunk)."""
    ind = _indent(lines[idx]["text"])
    for j in range(idx - 1, -1, -1):
        t = lines[j]["text"]
        m = _SEC_INI.match(t)
        if m:
            return split_ident(m.group(1))
        m = _SEC_YAML.match(t)
        if m and len(m.group(1)) < ind:
            return split_ident(m.group(2))
    return []


def _scope(lines: list[dict], idx: int, key: str | None) -> list[str]:
    """Words that say what a setting is about: its section and its own name.
    'logging:\\n  enabled: false' and 'LOGGING_ENABLED=false' both give ['logging', 'enabled']."""
    out = section_of(lines, idx)
    for t in split_ident(key or ""):
        if t not in out:
            out.append(t)
    return out


def _ssh_feats(text: str, s: str) -> list[str]:
    m = _SSH.search(text)
    if not m:
        return []
    out = [f"{s}ssh:key", f"{s}ssh:type:{m.group(1).split('-')[-1].split('@')[0]}"]
    opts = text[:m.start()].strip()
    for o in re.findall(r"([a-z][a-z-]*)(?==|,|$)", opts.lower()):
        out.append(f"{s}ssh:opt:{o}")
    comment = (m.group(3) or "").strip()
    if not comment:
        out.append(f"{s}ssh:nocomment")
    elif "@" in comment:
        user, host = comment.split("@", 1)
        out += [f"{s}ssh:user:{t}" for t in split_ident(user)[:3]] or [f"{s}ssh:user:<other>"]
        out += [f"{s}ssh:host:{t}" for t in split_ident(host.split(".")[0])[:3]] or [f"{s}ssh:host:<other>"]
        if "." in host:
            out.append(f"{s}ssh:host_tld:{host.rsplit('.', 1)[-1].lower()}")
    else:
        out += [f"{s}ssh:comment:{t}" for t in split_ident(comment)[:3]] or [f"{s}ssh:comment:<other>"]
    return out


def _hosts_feats(text: str, s: str) -> list[str]:
    m = _HOSTS.match(text)
    if not m:
        return []
    ipm = _IP.fullmatch(m.group(1))
    cls = ip_class(ipm.group(1), ipm.group(2)) if ipm else "<ip6>"
    out = [f"{s}hosts:{cls}"]
    for name in m.group(2).split()[:4]:
        labels = name.lower().split(".")
        if len(labels) > 1:
            out.append(f"{s}hosts:tld:{labels[-1]}")
            out.append(f"{s}hosts:{cls}:tld:{labels[-1]}")
        else:
            out.append(f"{s}hosts:{cls}:short")
        out += [f"{s}hosts:name:{t}" for t in split_ident(".".join(labels[:-1]) if len(labels) > 1 else name)[:4]]
    return out


def _bucket(n: int) -> str:
    return "0" if n == 0 else "1" if n == 1 else "2-3" if n <= 3 else "4-10" if n <= 10 else "11+"


def path_features(path: str) -> list[str]:
    p = PurePosixPath(path.lower())
    f = {f"p:{t}" for t in split_ident(str(p))}
    f.add(f"ext:{p.suffix.lstrip('.') or 'none'}")
    return sorted(f)


def file_features(change: dict) -> list[str]:
    f = [f"kind:{change.get('kind', 'modified')}"] + path_features(change.get("path", ""))
    ea, eb = change.get("entropy_after"), change.get("entropy_before")
    if ea is not None:
        f.append(f"ea:{math.floor(float(ea) * 2) / 2:.1f}")
    if ea is not None and eb is not None:
        f.append(f"ed:{max(-4, min(4, round(float(ea) - float(eb))))}")
    if change.get("is_binary"):
        f.append("binary")
    if change.get("looks_encrypted"):
        f.append("enc")
    if not change.get("hunks"):
        f.append("nohunk")
    return f


def _line_feats(lines: list[dict], i: int, path: str, removed_kv: dict, removed_vals: dict) -> list[str]:
    ln = lines[i]
    s = ln["op"]
    text = ln["text"]
    found: list = []
    normed, extras = normalize(text, found)
    toks = tokens(normed)
    f = {f"{s}w:{t}" for t in toks}
    f |= {f"{s}b:{a}_{b}" for a, b in zip(toks, toks[1:])}
    f |= {f"{s}x:{e}" for e in extras}
    if text.strip().startswith("#"):
        f.add(f"{s}comment")
    kv = parse_kv(text)
    key = kv[0] if kv else None
    scope = _scope(lines, i, key)
    f |= {f"{s}sec:{t}" for t in section_of(lines, i)}
    if kv:
        vn = value_norm(kv[1])
        f.add(f"{s}kv:{key}={vn}")
        f.add(f"{s}v:{vn}")
        f |= {f"{s}sv:{t}={vn}" for t in scope}
        if s == "+" and key in removed_kv:
            vo, raw_old = removed_kv[key]
            if vo != vn or raw_old != kv[1].strip():
                f.add(f"chg:{key}:{vo}→{vn}")
                f.add(f"chgv:{vo}→{vn}")
                f |= {f"schg:{t}:{vo}→{vn}" for t in scope}
    if s == "+":
        for cls, raw in found:
            if cls in removed_vals:
                f.add(f"same:{cls}" if raw in removed_vals[cls] else f"pairchg:{cls}")
            else:
                f.add(f"new:{cls}")
    f.update(_ssh_feats(text, s))
    if "hosts" in path.lower():
        f.update(_hosts_feats(text, s))
    return sorted(f)


def hunk_sample(change: dict, hunk: dict, base: list[str]) -> dict:
    """{"hunk_id", "lines": [(index in hunk, text, features)]} for every added/removed line."""
    lines = hunk.get("lines") or []
    removed_kv: dict = {}
    removed_vals: dict = {}
    for i, ln in enumerate(lines):
        if ln["op"] != "-":
            continue
        found: list = []
        normalize(ln["text"], found)
        for cls, raw in found:
            removed_vals.setdefault(cls, set()).add(raw)
        kv = parse_kv(ln["text"])
        if kv:
            removed_kv[kv[0]] = (value_norm(kv[1]), kv[1].strip())
    n_add = sum(1 for ln in lines if ln["op"] == "+")
    n_del = sum(1 for ln in lines if ln["op"] == "-")
    shared = set(base)
    shared.add("shape:" + ("add" if n_add and not n_del else "del" if n_del and not n_add else "replace"))
    shared.add(f"nadd:{_bucket(n_add)}")
    shared.add(f"ndel:{_bucket(n_del)}")
    if change.get("kind") == "modified" and lines and lines[-1]["op"] == "+":
        shared.add("pos:end")
    out = []
    for i, ln in enumerate(lines):
        if ln["op"] == " ":
            continue
        out.append((i, ln["text"], sorted(shared.union(_line_feats(lines, i, change.get("path", ""),
                                                                   removed_kv, removed_vals)))))
    return {"hunk_id": hunk.get("hunk_id"), "lines": out}


def change_samples(change: dict) -> list[dict]:
    """Per hunk, one sample per changed line. A change without hunks (binary or encrypted) is one
    hunk with one file-level sample."""
    base = file_features(change)
    hunks = change.get("hunks") or []
    if not hunks:
        return [{"hunk_id": None, "lines": [(None, "", sorted(set(base)))]}]
    return [hunk_sample(change, h, base) for h in hunks]


CONTEXT_PREFIXES = ("p:", "ext:", "kind:", "ea:", "ed:", "nadd:", "ndel:", "shape:", "pos:")


def is_context(feat: str) -> bool:
    """File/hunk-wide features (path, size, entropy): true of every line in the hunk."""
    return feat.startswith(CONTEXT_PREFIXES)


def describe(feat: str) -> str:
    """A short human-readable name for a feature (for explanations)."""
    def ph(x: str) -> str:
        return PLACEHOLDERS.get(x, x if not x.startswith("<") else x.strip("<>"))

    sign, body = (feat[0], feat[1:]) if feat[:1] in "+-" else ("", feat)
    verb = {"+": "added", "-": "removed", "": ""}[sign]
    kind, _, rest = body.partition(":")
    if kind == "w":
        return f"{verb} word '{ph(rest)}'" if not rest.startswith("<") else f"{verb} {ph(rest)}"
    if kind == "b":
        a, _, b = rest.partition("_")
        return f"{verb} '{ph(a)} {ph(b)}'"
    if kind == "kv":
        k, _, v = rest.partition("=")
        return f"'{k}' set to {ph(v)}"
    if kind == "sv":
        k, _, v = rest.partition("=")
        return f"a '{k}' setting set to {ph(v)}"
    if kind == "v":
        return f"a value set to {ph(rest)}"
    if kind in ("chg", "schg"):
        k, _, ch = rest.partition(":")
        a, _, b = ch.partition("→")
        what = f"'{k}'" if kind == "chg" else f"a '{k}' setting"
        return f"{what} changed from {ph(a)} to {ph(b)}"
    if kind == "chgv":
        a, _, b = rest.partition("→")
        return f"a value changed from {ph(a)} to {ph(b)}"
    if kind == "pairchg":
        return f"{ph(rest)} replaced by a different one"
    if kind == "same":
        return f"{ph(rest)} kept the same"
    if kind == "new":
        return f"new {ph(rest)}"
    if kind == "x":
        k, _, v = rest.partition(":")
        return {"url_host": f"URL that points at {ph(v)}", "url_tld": f"URL on a .{v} domain",
                "url_ext": f"URL to a .{v} file" if v != "none" else "URL", "url_label": f"URL host named '{v}'"}.get(
            k, rest)
    if kind == "ssh":
        k, _, v = rest.partition(":")
        return {"key": f"SSH key {verb}", "type": f"{v} SSH key {verb}", "nocomment": "SSH key without a name",
                "user": f"SSH key for user '{v}'", "host": f"SSH key from host '{v}'",
                "host_tld": f"SSH key from a .{v} host", "opt": f"SSH key option '{v}'",
                "comment": f"SSH key named '{v}'"}.get(k, rest)
    if kind == "hosts":
        parts = rest.split(":")
        if parts[0] in ("tld",):
            return f"hosts entry for a .{parts[1]} name"
        if parts[0] == "name":
            return f"hosts entry named '{parts[1]}'"
        where = ph(parts[0])
        if len(parts) == 1:
            return f"hosts entry pointing at {where}"
        if parts[1] == "short":
            return f"hosts entry: short name on {where}"
        return f"hosts entry: .{parts[-1]} name on {where}"
    if kind == "sec":
        return f"inside the '{rest}' section"
    if kind == "comment":
        return f"{verb} comment line"
    if kind == "p":
        return f"file path contains '{rest}'"
    if kind == "ext":
        return f".{rest} file"
    if kind == "ed":
        return f"entropy changed by {rest} bits/byte"
    if kind == "ea":
        return f"entropy {rest} bits/byte"
    if kind == "kind":
        return f"file {rest}"
    if kind in ("nadd", "ndel"):
        return f"{rest} line(s) {'added' if kind == 'nadd' else 'removed'}"
    return {"enc": "content looks encrypted", "binary": "binary content", "nohunk": "no readable diff",
            "pos:end": "appended at the end of the file", "shape:add": "only added lines",
            "shape:replace": "lines replaced", "shape:del": "only removed lines"}.get(feat, feat)
