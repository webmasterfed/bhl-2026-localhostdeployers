"""Build the 5-minute pitch deck: docs/slides/Aegis_pitch.pptx

Requires python-pptx (pip install python-pptx). Run from anywhere:
    python docs/slides/build_deck.py

Numbers in STATS come from brain/eval_results.md and brain/classifier/MODEL_CARD.md.
Screenshots go on slide 4 (Air) and slide 5 (situation room): set SCREENSHOTS and rebuild,
or replace the dashed placeholders in PowerPoint.
"""
from __future__ import annotations

from pathlib import Path

from lxml import etree
from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_CONNECTOR, MSO_SHAPE
from pptx.enum.dml import MSO_LINE
from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
from pptx.oxml.ns import qn
from pptx.util import Inches, Pt

OUT = Path(__file__).resolve().parent / "Aegis_pitch.pptx"
# Screenshots: set a path and rebuild, or replace the dashed placeholder in PowerPoint.
SCREENSHOTS: dict[str, Path | None] = {
    "air": None,        # slide 4: Air verdict card + approval dialog, e.g. Path(__file__).parent / "air.png"
    "dashboard": None,  # slide 5: situation room (python -m dashboard), 16:9
}

# Measured end to end on the demo laptop (brain/eval_results.md, brain/classifier/MODEL_CARD.md)
STATS = {
    "accuracy": "10/10",     # demo steps judged correctly (eval_demo --all)
    "fast": "≈ 6 s",         # median seconds for rules/classifier cases, approval + action included
    "agent": "≈ 1 min",      # agent cases: 54-67 s
    "classifier": "98.9 %",  # hunk accuracy on held-out 20 %
}

# ---------- palette & type ----------
INK = RGBColor(0x0F, 0x1B, 0x2D)        # dark slides, main text
SLATE = RGBColor(0x47, 0x55, 0x69)      # body text on light
MUTED = RGBColor(0x94, 0xA3, 0xB8)      # captions on dark
CARD = RGBColor(0xF1, 0xF4, 0xF8)       # cards on light
CARD_DK = RGBColor(0x1A, 0x2A, 0x42)    # cards on dark
WHITE = RGBColor(0xFF, 0xFF, 0xFF)
GREEN = RGBColor(0x16, 0xA3, 0x4A)      # SAFE
AMBER = RGBColor(0xF5, 0x9E, 0x0B)      # REVIEW
RED = RGBColor(0xDC, 0x26, 0x26)        # DANGEROUS
INDIGO = RGBColor(0x43, 0x38, 0xCA)     # plain code
RUST = RGBColor(0xB4, 0x45, 0x1B)       # language model
HEAD = "Arial"
BODY = "Calibri"
SYMBOL = "Segoe UI Symbol"

VERDICTS = [("SAFE", GREEN, WHITE), ("REVIEW", AMBER, INK), ("DANGEROUS", RED, WHITE)]


# ---------- helpers ----------
def new_slide(prs, dark: bool, title: str | None, notes: str):
    slide = prs.slides.add_slide(prs.slide_layouts[5])  # "Title Only": keeps a real title for outline/accessibility
    slide.background.fill.solid()
    slide.background.fill.fore_color.rgb = INK if dark else WHITE
    t = slide.shapes.title
    if title is None:
        t._element.getparent().remove(t._element)
    else:
        t.left, t.top, t.width, t.height = Inches(0.6), Inches(0.45), Inches(12.13), Inches(0.95)
        tf = t.text_frame
        tf.text = title
        tf.margin_left = tf.margin_right = 0
        tf.vertical_anchor = MSO_ANCHOR.MIDDLE
        p = tf.paragraphs[0]
        p.alignment = PP_ALIGN.LEFT
        r = p.runs[0]
        r.font.size, r.font.bold, r.font.name = Pt(36), True, HEAD
        r.font.color.rgb = WHITE if dark else INK
    slide.notes_slide.notes_text_frame.text = notes
    return slide


def text(slide, x, y, w, h, paras, size=16, color=SLATE, bold=False, font=BODY, align=PP_ALIGN.LEFT,
         anchor=MSO_ANCHOR.TOP, italic=False, margin=0.0, name=None):
    """paras: str or list of str / list of (text, overrides-dict) runs."""
    box = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    if name:
        box.name = name
    tf = box.text_frame
    tf.word_wrap = True
    tf.vertical_anchor = anchor
    tf.margin_left = tf.margin_right = tf.margin_top = tf.margin_bottom = Inches(margin)
    if isinstance(paras, str):
        paras = [paras]
    for i, para in enumerate(paras):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.alignment = align
        runs = para if isinstance(para, list) else [(para, {})]
        for run_text, o in runs:
            r = p.add_run()
            r.text = run_text
            f = r.font
            f.size = Pt(o.get("size", size))
            f.bold = o.get("bold", bold)
            f.italic = o.get("italic", italic)
            f.name = o.get("font", font)
            f.color.rgb = o.get("color", color)
        if "space_after" in (runs[0][1] if runs else {}):
            p.space_after = Pt(runs[0][1]["space_after"])
    return box


def shape(slide, kind, x, y, w, h, fill=None, line=None, radius=None, dash=False, line_w=1.25, name=None):
    s = slide.shapes.add_shape(kind, Inches(x), Inches(y), Inches(w), Inches(h))
    if name:
        s.name = name
    s.shadow.inherit = False
    if fill is None:
        s.fill.background()
    else:
        s.fill.solid()
        s.fill.fore_color.rgb = fill
    if line is None:
        s.line.fill.background()
    else:
        s.line.color.rgb = line
        s.line.width = Pt(line_w)
        if dash:
            s.line.dash_style = MSO_LINE.DASH
    if radius is not None and kind == MSO_SHAPE.ROUNDED_RECTANGLE:
        s.adjustments[0] = radius
    return s


def label(s, txt, size=16, color=WHITE, bold=True, font=BODY, sub=None, sub_size=12, sub_color=None):
    tf = s.text_frame
    tf.word_wrap = True
    tf.vertical_anchor = MSO_ANCHOR.MIDDLE
    tf.margin_left = tf.margin_right = Inches(0.08)
    tf.margin_top = tf.margin_bottom = Inches(0.02)
    p = tf.paragraphs[0]
    p.alignment = PP_ALIGN.CENTER
    r = p.add_run()
    r.text = txt
    r.font.size, r.font.bold, r.font.name = Pt(size), bold, font
    r.font.color.rgb = color
    for line in ([sub] if isinstance(sub, str) else sub or []):  # sub: str or list of lines
        p2 = tf.add_paragraph()
        p2.alignment = PP_ALIGN.CENTER
        r2 = p2.add_run()
        r2.text = line
        r2.font.size, r2.font.name = Pt(sub_size), BODY
        r2.font.color.rgb = sub_color or color
    return s


def pill(slide, x, y, w, h, txt, fill, fg, size=16):
    s = shape(slide, MSO_SHAPE.ROUNDED_RECTANGLE, x, y, w, h, fill=fill, radius=0.5, name=f"Verdict {txt}")
    return label(s, txt, size=size, color=fg)


def badge(slide, x, y, d, glyph, fill, fg=WHITE, size=22, font=SYMBOL):
    s = shape(slide, MSO_SHAPE.OVAL, x, y, d, d, fill=fill, name="Icon")
    s.text_frame.margin_left = s.text_frame.margin_right = 0
    return label(s, glyph, size=size, color=fg, font=font)


def arrow(slide, x1, y1, x2, y2, color=SLATE, both=False, width=1.75):
    c = slide.shapes.add_connector(MSO_CONNECTOR.STRAIGHT, Inches(x1), Inches(y1), Inches(x2), Inches(y2))
    c.line.color.rgb = color
    c.line.width = Pt(width)
    ln = c.line._get_or_add_ln()
    if both:
        etree.SubElement(ln, qn("a:headEnd")).set("type", "triangle")
    etree.SubElement(ln, qn("a:tailEnd")).set("type", "triangle")
    return c


# ---------- slides ----------
def s1_title(prs):
    s = new_slide(prs, True, None, (
        "Hi, we are team localhostdeployers. This is Aegis: an offline AI agent that answers one question "
        "during a cyberattack: is this file change safe, or an attack?"))
    text(s, 0.8, 1.5, 8, 0.4, "BHL 2026  ·  AI TRACK", size=14, color=MUTED, bold=True)
    text(s, 0.8, 1.95, 11.5, 1.3, "Aegis", size=72, color=WHITE, bold=True, font=HEAD, name="Deck title")
    text(s, 0.8, 3.3, 11.5, 0.8, "Is this file change safe?", size=32, color=WHITE, italic=True)
    text(s, 0.8, 4.15, 11.5, 0.5, "An offline AI agent that guards critical files during a cyberattack",
         size=18, color=MUTED)
    x = 0.8
    for (v, fill, fg), w in zip(VERDICTS, (1.55, 1.75, 2.1)):
        pill(s, x, 5.25, w, 0.55, v, fill, fg)
        x += w + 0.25
    text(s, 0.8, 6.65, 8, 0.4, "Team localhostdeployers", size=14, color=MUTED)


def s2_problem(prs):
    s = new_slide(prs, False, "Attack in progress, network cut", (
        "Picture this: an attack is underway and the network is cut. There is no cloud SOC and no online AI. "
        "Files are changing: some are our own emergency fixes, some are the attacker's. Under time pressure, "
        "nobody knows which is which."))
    cards = [
        ("⊘", "No network", "No cloud SOC, no online AI, no outside help"),
        ("?", "Information chaos", "Our emergency fixes and the attacker's edits look the same"),
        ("⌛", "Time pressure", "Every minute the attacker keeps access counts"),
    ]
    for i, (g, head, body) in enumerate(cards):
        x = 0.6 + i * 4.14
        shape(s, MSO_SHAPE.ROUNDED_RECTANGLE, x, 1.85, 3.85, 3.4, fill=CARD, radius=0.06, name=f"Card {head}")
        badge(s, x + 0.4, 2.25, 0.85, g, RED, size=30)
        text(s, x + 0.4, 3.35, 3.1, 0.5, head, size=22, color=INK, bold=True, font=HEAD)
        text(s, x + 0.4, 3.9, 3.1, 1.2, body, size=16, color=SLATE)
    text(s, 0.6, 5.75, 12.13, 0.6,
         [[("Which changes are safe, and which are an attack?", {"italic": True})]],
         size=24, color=INK, bold=True)


def s3_triage(prs):
    s = new_slide(prs, False, "The cheapest reliable judge for every change", (
        "How does it decide? Every change takes the cheapest path that is still reliable. An encrypted file is "
        "caught by plain rules at once. Everything else goes to a classifier we trained: it scores every changed "
        "line in a quarter of a millisecond. Clearly bad, it is dangerous; clearly fine, it is safe. Only the "
        "unclear middle goes to the local language model, which looks things up in our runbooks, MITRE ATT&CK "
        "and the file's history. Code then validates every claim. And nothing changes until the operator approves. "
        "In our 10-step demo the classifier decided 7 changes, the rules 1 and the agent 2."))
    stages = [
        ("1", "Rules", INDIGO, "File looks encrypted (entropy ≥ 7.5)",
         [[("DANGEROUS", {"color": RED, "bold": True}), (" → restore", {})]], "instant · plain code"),
        ("2", "Classifier", INDIGO, "Scores every changed line",
         [[("≥ 0.85  ", {}), ("DANGEROUS", {"color": RED, "bold": True})],
          [("≤ 0.15  ", {}), ("SAFE", {"color": GREEN, "bold": True})]], "0.25 ms · trained on CPU"),
        ("3", "Agent", RUST, "Unsure: score 0.15 – 0.85",
         [[("Local LLM + runbooks, MITRE, file history", {})]], "≈ 1 min · qwen3.5:4b"),
        ("4", "Validator", INDIGO, "Checks every claim",
         [[("Real diff lines, real sources, else ", {}), ("REVIEW", {"color": RGBColor(0xB4, 0x53, 0x09),
                                                                     "bold": True})]], "plain code"),
    ]
    for i, (n, head, color, body, outcome, speed) in enumerate(stages):
        x = 0.6 + i * 3.1
        shape(s, MSO_SHAPE.ROUNDED_RECTANGLE, x, 1.7, 2.83, 2.65, fill=CARD, radius=0.07, name=f"Stage {head}")
        badge(s, x + 0.25, 1.95, 0.55, n, color, size=17, font=HEAD)
        text(s, x + 0.95, 1.95, 1.8, 0.55, head, size=21, color=INK, bold=True, font=HEAD, anchor=MSO_ANCHOR.MIDDLE)
        text(s, x + 0.25, 2.7, 2.4, 0.6, body, size=15, color=INK, bold=True)
        text(s, x + 0.25, 3.3, 2.4, 0.6, outcome, size=14, color=SLATE)
        text(s, x + 0.25, 3.92, 2.4, 0.35, speed, size=12, color=SLATE, italic=True)
        if i < 3:
            arrow(s, x + 2.86, 3.0, x + 3.07, 3.0, color=SLATE)
    shape(s, MSO_SHAPE.ROUNDED_RECTANGLE, 0.6, 4.7, 12.13, 1.15, fill=INK, radius=0.12, name="Approval")
    badge(s, 0.95, 4.92, 0.7, "✓", GREEN)
    text(s, 1.95, 4.72, 10.6, 1.1, [
        [("Operator approves, ", {"color": WHITE, "bold": True}),
         ("then a backup is taken and only the attacker's hunk is reverted", {"color": WHITE})],
    ], size=20, anchor=MSO_ANCHOR.MIDDLE)
    text(s, 0.6, 6.15, 12.13, 0.5,
         "In our 10-step demo: 7 changes decided by the classifier, 1 by the rules, 2 by the agent",
         size=16, color=SLATE, italic=True)


def screenshot_or_placeholder(s, key, x, y, w, h, title, sub, dark=True):
    path = SCREENSHOTS.get(key)
    if path and Path(path).exists():
        s.shapes.add_picture(str(path), Inches(x), Inches(y), width=Inches(w))
        return
    ph = shape(s, MSO_SHAPE.ROUNDED_RECTANGLE, x, y, w, h, fill=CARD_DK if dark else CARD, line=MUTED,
               radius=0.04, dash=True, name=f"{title} placeholder")
    label(ph, title, size=22, color=WHITE if dark else INK, sub=sub, sub_size=14,
          sub_color=MUTED if dark else SLATE)


def s4_demo(prs):
    s = new_slide(prs, True, "Live demo, Wi-Fi off", (
        "Demo, Wi-Fi off. Step 1: someone changes the web port: green, safe, decided by the classifier. "
        "Step 3: the attacker adds an SSH key: red, dangerous, with the evidence line and the MITRE technique. "
        "I approve, and only that one line is removed. Step 7: ransomware encrypts a document: the rules catch it "
        "and the file is restored from backup. Step 9: a harmless edit and logging switched off in the same file: "
        "only the bad hunk is reverted, the harmless edit stays. If the live demo fails, play the backup video."))
    rows = [("1", "Web port 8080 → 8081", "SAFE", GREEN, WHITE, "classifier 0.00 · accepted"),
            ("3", "Attacker adds an SSH key", "DANGEROUS", RED, WHITE, "classifier 1.00 · line reverted"),
            ("7", "Ransomware encrypts a document", "DANGEROUS", RED, WHITE, "rules · restored from backup"),
            ("9", "Harmless edit + logging off, one file", "DANGEROUS", RED, WHITE, "only the bad hunk reverted")]
    for i, (n, what, v, fill, fg, result) in enumerate(rows):
        y = 1.7 + i * 1.18
        shape(s, MSO_SHAPE.ROUNDED_RECTANGLE, 0.6, y, 5.75, 1.03, fill=CARD_DK, radius=0.1, name=f"Demo step {n}")
        badge(s, 0.83, y + 0.22, 0.6, n, fill, fg, size=17, font=HEAD)
        text(s, 1.68, y + 0.1, 4.6, 0.42, what, size=16, color=WHITE, bold=True)
        pill(s, 1.68, y + 0.57, 1.3 if v == "SAFE" else 1.5, 0.32, v, fill, fg, size=11)
        text(s, 3.35, y + 0.57, 2.95, 0.32, result, size=13, color=MUTED, anchor=MSO_ANCHOR.MIDDLE)
    screenshot_or_placeholder(s, "air", 6.65, 1.7, 6.08, 4.57, "Screenshot: JetBrains Air",
                              "verdict card + approval dialog")
    text(s, 0.6, 6.55, 12.13, 0.4, "Run any step yourself:  python -m knowledge.scenario.run_demo --step N",
         size=13, color=MUTED, font="Consolas")


def s5_room(prs):
    s = new_slide(prs, True, "Situation room: everyone sees the state", (
        "For the room there is a second screen: the situation room. It shows every protected file on a map, "
        "coloured by its latest verdict, a timeline in plain words and the audit log. The banner turns red "
        "while any dangerous change is unresolved and goes back to recovered once it is fixed. It only reads "
        "the database: approvals happen only in Air."))
    screenshot_or_placeholder(s, "dashboard", 0.6, 1.65, 8.0, 4.5, "Screenshot: situation room",
                              "python -m dashboard  ·  http://127.0.0.1:8765")
    mint = RGBColor(0x3E, 0xE6, 0xB0)
    states = [("SYSTEM SECURE", mint, "nothing open"),
              ("THREAT ACTIVE", RED, "a dangerous change is unresolved"),
              ("REVIEW NEEDED", AMBER, "a decision is waiting in Air"),
              ("RECOVERED", mint, "the last threat was fixed")]
    for i, (name, color, sub) in enumerate(states):
        y = 1.65 + i * 0.98
        b = shape(s, MSO_SHAPE.RECTANGLE, 8.95, y, 3.78, 0.5, fill=CARD_DK, line=color, line_w=1.5,
                  name=f"Banner {name}")
        label(b, name, size=15, color=color, font=HEAD)
        text(s, 8.95, y + 0.52, 3.78, 0.36, sub, size=13, color=MUTED, align=PP_ALIGN.CENTER)
    text(s, 8.95, 5.65, 3.78, 0.5, "Read-only · 127.0.0.1 · no internet", size=13, color=WHITE, bold=True,
         align=PP_ALIGN.CENTER)
    text(s, 0.6, 6.4, 12.13, 0.45, "File map of all 41 files  ·  timeline in plain words  ·  audit log drawer",
         size=15, color=MUTED)


def s6_architecture(prs):
    s = new_slide(prs, False, "Three processes, one SQLite file, no network", (
        "Architecture. Three local processes that share only one SQLite file. The watcher is plain code, always "
        "on, with no model: it records diffs, entropy and backups. The agent is started by JetBrains Air and "
        "talks to it over standard input and output, the Agent Client Protocol: it routes each change through "
        "rules, the classifier and, only when needed, the local model, then validates the verdict. The situation "
        "room only reads the database. Nothing goes outside 127.0.0.1."))
    top = [(0.6, 3.0, "Watched files", "demo/protected · 41 files", CARD, MUTED, INK, SLATE),
           (4.4, 4.0, "Operator · JetBrains Air", "cards, Approve / Keep / Reject", WHITE, INK, INK, SLATE),
           (9.2, 3.53, "Second screen", "browser, audience", CARD, MUTED, INK, SLATE)]
    for x, w, head, sub, fill, line, fg, sfg in top:
        b = shape(s, MSO_SHAPE.ROUNDED_RECTANGLE, x, 1.45, w, 0.7, fill=fill, line=line, radius=0.15,
                  line_w=1.0, name=head)
        label(b, head, size=15, color=fg, sub=sub, sub_size=11, sub_color=sfg)
    light = RGBColor(0xE0, 0xE7, 0xFF)
    a = shape(s, MSO_SHAPE.ROUNDED_RECTANGLE, 0.6, 2.45, 3.0, 2.05, fill=INDIGO, radius=0.08, name="Watcher")
    label(a, "Watcher", size=18, sub=["Process A · always on, no LLM", "diff hunks, entropy, backups"],
          sub_size=12, sub_color=light)
    shape(s, MSO_SHAPE.ROUNDED_RECTANGLE, 3.9, 2.45, 5.0, 2.05, line=MUTED, radius=0.05, dash=True, name="Agent")
    text(s, 4.05, 2.5, 4.7, 0.35, "Agent · Process B · run_agent.py, ACP over stdio", size=12, color=SLATE,
         bold=True)
    chips = [("ACP server", "cards, approvals", INDIGO), ("Judge", "routes each change", INDIGO),
             ("Validator", "checks every claim", INDIGO), ("Classifier", "model.json, CPU", INDIGO),
             ("Local LLM", "Ollama, qwen3.5:4b", RUST), ("Tools", "search, history, revert", INDIGO)]
    for i, (head, sub, fill) in enumerate(chips):
        x = 4.05 + (i % 3) * 1.6
        y = 2.9 + (i // 3) * 0.75
        c = shape(s, MSO_SHAPE.ROUNDED_RECTANGLE, x, y, 1.5, 0.62, fill=fill, radius=0.15, name=head)
        label(c, head, size=13, sub=sub, sub_size=9, sub_color=light)
    cc = shape(s, MSO_SHAPE.ROUNDED_RECTANGLE, 9.2, 2.45, 3.53, 2.05, fill=INDIGO, radius=0.08,
               name="Situation room")
    label(cc, "Situation room", size=18, sub=["Process C · read-only page", "127.0.0.1:8765"], sub_size=12,
          sub_color=light)
    db = shape(s, MSO_SHAPE.ROUNDED_RECTANGLE, 0.6, 4.85, 12.13, 0.6, fill=CARD, line=MUTED, radius=0.2,
               line_w=0.75, name="Database")
    label(db, "data/app.db  ·  SQLite: changes, verdicts, audit log", size=15, color=INK)
    arrow(s, 2.1, 2.17, 2.1, 2.43)                       # files -> watcher
    arrow(s, 6.4, 2.17, 6.4, 2.43, both=True)            # operator <-> agent
    arrow(s, 10.96, 2.43, 10.96, 2.17)                   # room -> screen
    arrow(s, 2.1, 4.52, 2.1, 4.83)                       # watcher -> db
    arrow(s, 6.4, 4.52, 6.4, 4.83, both=True)            # agent <-> db
    arrow(s, 10.96, 4.83, 10.96, 4.52)                   # db -> room (read-only)
    data = [("Backups", "known-good copies"), ("Knowledge index", "MITRE ATT&CK + runbooks"),
            ("Model", "qwen3.5:4b, local"), ("Incident report", "/report from the audit log")]
    for i, (head, sub) in enumerate(data):
        d = shape(s, MSO_SHAPE.ROUNDED_RECTANGLE, 0.6 + i * 3.1, 5.72, 2.83, 0.7, fill=CARD, line=MUTED,
                  radius=0.12, line_w=0.75, name=head)
        label(d, head, size=14, color=INK, sub=sub, sub_size=11, sub_color=SLATE)
    for i, (fill, line, txt) in enumerate([(INDIGO, None, "Plain code"), (RUST, None, "Language model"),
                                          (CARD, MUTED, "Local storage, offline")]):
        x = 0.6 + i * 2.6
        shape(s, MSO_SHAPE.ROUNDED_RECTANGLE, x, 6.75, 0.26, 0.26, fill=fill, line=line, radius=0.2,
              line_w=0.75, name="Legend")
        text(s, x + 0.36, 6.69, 2.2, 0.38, txt, size=12, color=SLATE, anchor=MSO_ANCHOR.MIDDLE)


def s7_trust(prs):
    s = new_slide(prs, False, "Why you can trust the verdict", (
        "Why trust a 4-billion-parameter model? We don't take its word for anything. Evidence must be real lines "
        "from the diff, and sources must come from our own tools in the same run, otherwise the verdict becomes "
        "review. The model cannot raise an alarm on its own: it needs a line the classifier also finds suspicious, "
        "and it cannot overturn the classifier. Nothing changes without the operator, with a backup first. "
        "And everything is in a black box that /report turns into an incident report."))
    cards = [("✓", GREEN, "Validated citations",
              "Evidence must be real lines from the diff, sources must come from our tools. If not: REVIEW"),
             ("⚖", AMBER, "No alarm on the LLM's word",
              "An agent DANGEROUS needs a line the classifier scored ≥ 0.5. The LLM can't overturn the classifier"),
             ("◉", INDIGO, "Operator in control",
              "No file changes without Approve and a before/after diff. Backup first, so it can be undone"),
             ("▤", INK, "Black box",
              "Every model and tool call is logged with its arguments. /report writes the incident report")]
    for i, (g, color, head, body) in enumerate(cards):
        x = 0.6 + (i % 2) * 6.17
        y = 1.75 + (i // 2) * 2.5
        shape(s, MSO_SHAPE.ROUNDED_RECTANGLE, x, y, 5.96, 2.0, fill=CARD, radius=0.07, name=f"Card {head}")
        badge(s, x + 0.4, y + 0.42, 0.8, g, color, fg=INK if color == AMBER else WHITE, size=28)
        text(s, x + 1.5, y + 0.38, 4.25, 0.5, head, size=22, color=INK, bold=True, font=HEAD)
        text(s, x + 1.5, y + 0.92, 4.25, 1.05, body, size=16, color=SLATE)


def s8_results(prs):
    s = new_slide(prs, True, "Measured on an ordinary laptop", (
        "Results, measured end to end with the real watcher, the real agent in Air's protocol and the real model: "
        "all 10 demo steps judged correctly. A clear-cut change takes about six seconds including the approval "
        "and the revert; when the agent has to investigate, about a minute. The classifier is 98.9 percent "
        "accurate on held-out changes and 93 percent on names and hosts it never saw. Honest limit: a webhook "
        "pointed at an unknown domain still scores as safe. All of this on an i5 laptop with a 4 GB GPU, offline."))
    stats = [(STATS["accuracy"], "demo steps judged correctly, end to end", GREEN),
             (STATS["fast"], "per clear-cut change, approval included", WHITE),
             (STATS["agent"], "when the agent has to investigate", AMBER),
             (STATS["classifier"], "classifier accuracy on held-out changes", WHITE)]
    for i, (big, small, color) in enumerate(stats):
        x = 0.6 + i * 3.1
        shape(s, MSO_SHAPE.ROUNDED_RECTANGLE, x, 1.85, 2.85, 2.55, fill=CARD_DK, radius=0.08, name=f"Stat {small}")
        text(s, x + 0.25, 2.15, 2.45, 1.1, big, size=44, color=color, bold=True, font=HEAD)
        text(s, x + 0.25, 3.3, 2.4, 1.0, small, size=16, color=MUTED)
    text(s, 0.6, 4.8, 12.13, 0.45,
         "qwen3.5:4b via Ollama  ·  Intel i5-11300H  ·  16 GB RAM  ·  GTX 1650 4 GB  ·  0 network connections",
         size=16, color=WHITE)
    text(s, 0.6, 5.45, 12.13, 0.9, [
        "Classifier on names and hosts it never saw: 93.2 %. Scoring a change takes 0.25 ms.",
        "Known blind spot: a webhook pointed at an unknown domain scores 0.009 (would pass as SAFE).",
    ], size=14, color=MUTED, italic=True)


def s9_data(prs):
    s = new_slide(prs, False, "Built on open knowledge, ready to extend", (
        "Our knowledge: MITRE ATT&CK version 20.1 with 706 techniques, six runbooks we wrote, six thousand "
        "synthetic labelled changes to train the classifier, and a 10-step attack on 41 files with known correct "
        "answers, so we can measure accuracy. Extending it is easy: a new runbook is one markdown file, a new "
        "tool is one entry in a list, a new technique is a dataset entry and a 42-second retrain, and our MCP "
        "server lets any other agent use the same knowledge."))
    text(s, 0.6, 1.55, 5.9, 0.45, "Data, all local", size=20, color=INK, bold=True, font=HEAD)
    for i, (big, small) in enumerate([("706", "MITRE ATT&CK v20.1 techniques"),
                                      ("6", "incident runbooks written by the team"),
                                      ("6,000", "synthetic labelled changes to train the classifier"),
                                      ("10", "step attack on 41 files, with known answers")]):
        y = 2.1 + i * 1.1
        shape(s, MSO_SHAPE.ROUNDED_RECTANGLE, 0.6, y, 5.9, 0.95, fill=CARD, radius=0.1, name=f"Data {small}")
        text(s, 0.85, y + 0.05, 1.75, 0.85, big, size=30, color=INDIGO, bold=True, font=HEAD,
             anchor=MSO_ANCHOR.MIDDLE)
        text(s, 2.6, y + 0.05, 3.75, 0.85, small, size=15, color=SLATE, anchor=MSO_ANCHOR.MIDDLE)
    text(s, 6.83, 1.55, 5.9, 0.45, "Extend", size=20, color=INK, bold=True, font=HEAD)
    for i, (head, small) in enumerate([("New runbook", "drop one .md file, rebuild offline"),
                                       ("New tool", "one entry in a list"),
                                       ("New technique", "add it to the dataset, retrain in 42 s"),
                                       ("MCP server", "any other agent can use our knowledge")]):
        y = 2.1 + i * 1.1
        shape(s, MSO_SHAPE.ROUNDED_RECTANGLE, 6.83, y, 5.9, 0.95, fill=CARD, radius=0.1, name=f"Extend {head}")
        badge(s, 7.08, y + 0.2, 0.55, "+", INDIGO, size=18, font=HEAD)
        text(s, 7.9, y + 0.08, 4.7, 0.42, head, size=17, color=INK, bold=True)
        text(s, 7.9, y + 0.48, 4.7, 0.4, small, size=14, color=SLATE)


def s10_close(prs):
    s = new_slide(prs, True, None, (
        "Safe or an attack: answered offline, on a laptop, with evidence and sources. Thank you, we are happy to take questions."))
    text(s, 0.8, 1.9, 11.7, 1.2, "Safe or attack?", size=60, color=WHITE, bold=True, font=HEAD,
         name="Closing title")
    text(s, 0.8, 3.15, 11.7, 0.7, "Answered offline, with evidence and sources", size=28, color=MUTED, italic=True)
    x = 0.8
    for (v, fill, fg), w in zip(VERDICTS, (1.55, 1.75, 2.1)):
        pill(s, x, 4.3, w, 0.55, v, fill, fg)
        x += w + 0.25
    text(s, 0.8, 5.6, 11.7, 0.6, "Thank you  ·  Questions?", size=24, color=WHITE, bold=True)
    text(s, 0.8, 6.65, 8, 0.4, "Team localhostdeployers", size=14, color=MUTED)


def build(out: Path = OUT) -> Path:
    prs = Presentation()
    prs.slide_width, prs.slide_height = Inches(13.333), Inches(7.5)
    prs.core_properties.title = "Aegis: is this file change safe?"
    prs.core_properties.author = "Team localhostdeployers"
    for make in (s1_title, s2_problem, s3_triage, s4_demo, s5_room, s6_architecture, s7_trust, s8_results,
                 s9_data, s10_close):
        make(prs)
    out.parent.mkdir(parents=True, exist_ok=True)
    prs.save(out)
    return out


if __name__ == "__main__":
    print(build())
