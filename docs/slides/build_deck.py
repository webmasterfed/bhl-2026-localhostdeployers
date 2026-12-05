"""Build the 5-minute pitch deck: docs/slides/Aegis_pitch.pptx

Requires python-pptx (pip install python-pptx). Run from anywhere:
    python docs/slides/build_deck.py

Fill in the measured numbers in STATS below (from brain/eval_results.md) and rebuild.
The UI screenshot goes on slide 4: replace the dashed placeholder in PowerPoint
(or set SCREENSHOT to an image path and rebuild).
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
SCREENSHOT: Path | None = None  # e.g. Path(__file__).parent / "ui.png"

# Measured on the demo laptop: fill in from brain/eval_results.md
STATS = {
    "latency": "⟨x⟩ s",      # median seconds per verdict
    "accuracy": "⟨n⟩/8",     # scenario steps judged correctly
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
    if sub:
        p2 = tf.add_paragraph()
        p2.alignment = PP_ALIGN.CENTER
        r2 = p2.add_run()
        r2.text = sub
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
        "during a cyberattack: was this file change ours or theirs?"))
    text(s, 0.8, 1.5, 8, 0.4, "BHL 2026  ·  AI TRACK", size=14, color=MUTED, bold=True)
    text(s, 0.8, 1.95, 11.5, 1.3, "Aegis", size=72, color=WHITE, bold=True, font=HEAD, name="Deck title")
    text(s, 0.8, 3.3, 11.5, 0.8, "Was this change ours or theirs?", size=32, color=WHITE, italic=True)
    text(s, 0.8, 4.15, 11.5, 0.5, "An offline AI agent that guards critical files during a cyberattack",
         size=18, color=MUTED)
    x = 0.8
    for (v, fill, fg), w in zip(VERDICTS, (1.55, 2.4, 1.75)):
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
         [[("Which changes are ours, and which are theirs?", {"italic": True})]],
         size=24, color=INK, bold=True)


def s3_solution(prs):
    s = new_slide(prs, False, "One verdict for every change", (
        "Aegis watches critical files. When something changes, it compares the change with the team's own "
        "change notes and with security knowledge: our runbooks and MITRE ATT&CK. Then it gives a verdict: "
        "ours, unexplained or theirs, with evidence and sources. If it is theirs, the operator approves and "
        "only the attacker's lines are reverted."))
    steps = [("1", "Detect", "Watcher sees a file change"),
             ("2", "Compare", "with the team's change notes"),
             ("3", "Look up", "runbooks + MITRE ATT&CK")]
    for i, (n, head, body) in enumerate(steps):
        x = 0.6 + i * 3.1
        shape(s, MSO_SHAPE.ROUNDED_RECTANGLE, x, 1.9, 2.7, 2.0, fill=CARD, radius=0.08, name=f"Step {head}")
        badge(s, x + 0.3, 2.15, 0.6, n, INDIGO, size=18, font=HEAD)
        text(s, x + 0.3, 2.9, 2.2, 0.45, head, size=20, color=INK, bold=True, font=HEAD)
        text(s, x + 0.3, 3.35, 2.25, 0.5, body, size=14, color=SLATE)
        arrow(s, x + 2.75, 2.9, x + 3.05, 2.9, color=SLATE)
    for j, (v, fill, fg) in enumerate(VERDICTS):
        pill(s, 9.9, 1.95 + j * 0.65, 2.83, 0.5, v, fill, fg, size=15)
    shape(s, MSO_SHAPE.ROUNDED_RECTANGLE, 0.6, 4.45, 12.13, 1.25, fill=INK, radius=0.12, name="Approval")
    badge(s, 0.95, 4.72, 0.7, "✓", GREEN)
    text(s, 1.95, 4.5, 10.5, 1.15, [
        [("DANGEROUS?  ", {"color": RED, "bold": True}),
         ("The operator approves, then only the attacker's lines are reverted", {"color": WHITE})],
    ], size=20, anchor=MSO_ANCHOR.MIDDLE)
    text(s, 0.6, 6.05, 12.13, 0.5, "The language model wakes up only when something changes",
         size=16, color=SLATE, italic=True)


def s4_demo(prs):
    s = new_slide(prs, True, "Live demo, Wi-Fi off", (
        "Demo, Wi-Fi off. Step 1: Marek changes the web port and writes a note: green, ours. "
        "Step 3: the attacker adds an SSH key: red, theirs, with the exact runbook section cited. "
        "I approve, and only that one line is removed. Step 7: ransomware encrypts a document: red, "
        "the file is restored from backup. If the live demo fails, play the backup video."))
    rows = [("1", "Marek changes the port, writes a note", "SAFE", GREEN, WHITE, "accepted"),
            ("3", "Attacker adds an SSH key", "DANGEROUS", RED, WHITE, "1 line reverted"),
            ("7", "Ransomware encrypts a document", "DANGEROUS", RED, WHITE, "restored from backup")]
    for i, (n, what, v, fill, fg, result) in enumerate(rows):
        y = 1.85 + i * 1.55
        shape(s, MSO_SHAPE.ROUNDED_RECTANGLE, 0.6, y, 5.5, 1.3, fill=CARD_DK, radius=0.1, name=f"Demo step {n}")
        badge(s, 0.85, y + 0.33, 0.64, n, fill, fg, size=18, font=HEAD)
        text(s, 1.75, y + 0.2, 4.2, 0.45, what, size=16, color=WHITE, bold=True)
        pill(s, 1.75, y + 0.72, 1.35 if v == "SAFE" else 1.5, 0.36, v, fill, fg, size=12)
        text(s, 3.4, y + 0.72, 2.6, 0.36, result, size=14, color=MUTED, anchor=MSO_ANCHOR.MIDDLE)
    if SCREENSHOT and Path(SCREENSHOT).exists():
        s.shapes.add_picture(str(SCREENSHOT), Inches(6.5), Inches(1.85), width=Inches(6.23))
    else:
        ph = shape(s, MSO_SHAPE.ROUNDED_RECTANGLE, 6.5, 1.85, 6.23, 4.4, fill=CARD_DK, line=MUTED,
                   radius=0.04, dash=True, name="UI screenshot placeholder")
        label(ph, "UI screenshot", size=22, color=WHITE, sub="JetBrains Air: verdict card + approval",
              sub_size=14, sub_color=MUTED)


def s5_architecture(prs):
    s = new_slide(prs, False, "Plain code always on, the model only on demand", (
        "Architecture. Everything in purple is plain code that runs all the time and costs almost nothing. "
        "The watcher spots changes; the agent loop asks the local model and runs tools: diff, search, revert. "
        "The model, in orange, wakes up only on a trigger. The operator talks to it through ACP inside "
        "JetBrains Air. All data stays local: files, change notes, backups, the audit database and playbooks."))
    # operator
    op = shape(s, MSO_SHAPE.ROUNDED_RECTANGLE, 4.92, 1.45, 3.5, 0.7, fill=WHITE, line=INK, radius=0.15,
               name="Operator")
    label(op, "Operator", size=15, color=INK, sub="asks, decides, approves", sub_size=11, sub_color=SLATE)
    # agent container
    box = shape(s, MSO_SHAPE.ROUNDED_RECTANGLE, 0.6, 2.45, 12.13, 2.95, line=MUTED, radius=0.05, dash=True,
                name="AI agent")
    text(s, 0.8, 2.55, 3.0, 0.35, "AI agent (local)", size=12, color=SLATE, bold=True)
    blocks = {
        "acp": (4.92, 2.62, "ACP server", "chat, approval prompts", INDIGO),
        "watch": (1.0, 3.54, "Watcher", "spots changes", INDIGO),
        "loop": (4.92, 3.54, "Agent loop", "asks LLM, runs tools", INDIGO),
        "tools": (8.84, 3.54, "Tools", "diff, search, revert", INDIGO),
        "llm": (4.92, 4.46, "Local LLM", "wakes only on trigger", RUST),
    }
    for key, (x, y, head, sub, fill) in blocks.items():
        b = shape(s, MSO_SHAPE.ROUNDED_RECTANGLE, x, y, 3.5, 0.64, fill=fill, radius=0.15, name=head)
        label(b, head, size=15, sub=sub, sub_size=11, sub_color=RGBColor(0xE0, 0xE7, 0xFF))
    arrow(s, 6.67, 2.17, 6.67, 2.63, both=True)          # operator <-> ACP
    arrow(s, 6.67, 3.28, 6.67, 3.52, both=True)          # ACP <-> loop
    arrow(s, 4.52, 3.86, 4.9, 3.86)                      # watcher -> loop
    arrow(s, 8.44, 3.86, 8.82, 3.86, both=True)          # loop <-> tools
    arrow(s, 6.67, 4.2, 6.67, 4.44, both=True)           # loop <-> LLM
    arrow(s, 6.67, 5.42, 6.67, 5.66, both=True)          # agent <-> data
    data = [("Files", "watched folder"), ("Change notes", "what the team did"), ("Backups", "clean copies"),
            ("Database", "alerts, audit log"), ("Playbooks", "MITRE, runbooks")]
    for i, (head, sub) in enumerate(data):
        d = shape(s, MSO_SHAPE.ROUNDED_RECTANGLE, 0.6 + i * 2.47, 5.68, 2.23, 0.72, fill=CARD, line=MUTED,
                  radius=0.12, line_w=0.75, name=head)
        label(d, head, size=14, color=INK, sub=sub, sub_size=11, sub_color=SLATE)
    for i, (fill, line, txt) in enumerate([(INDIGO, None, "Plain code"), (RUST, None, "Language model"),
                                          (CARD, MUTED, "Local storage, offline")]):
        x = 0.6 + i * 2.6
        shape(s, MSO_SHAPE.ROUNDED_RECTANGLE, x, 6.72, 0.26, 0.26, fill=fill, line=line, radius=0.2,
              line_w=0.75, name="Legend")
        text(s, x + 0.36, 6.66, 2.2, 0.38, txt, size=12, color=SLATE, anchor=MSO_ANCHOR.MIDDLE)


def s6_trust(prs):
    s = new_slide(prs, False, "Why you can trust the verdict", (
        "Why trust it? First, validated citations: every evidence line must appear in the diff, every source "
        "must come from our tools, otherwise the verdict is downgraded to unexplained. Second, nothing changes "
        "without the operator's approval and a before/after diff. Third, a backup before every action. "
        "Fourth, a black box: every model call and tool call is logged with its arguments."))
    cards = [("✓", GREEN, "Validated citations",
              "Evidence must be in the diff, sources must come from our tools. If not: REVIEW"),
             ("◉", INDIGO, "Operator in control", "No file changes without approval and a before/after diff"),
             ("↺", AMBER, "Backup before every action", "A wrong revert can always be undone"),
             ("▤", INK, "Black box", "Every model call and tool call is logged with its arguments")]
    for i, (g, color, head, body) in enumerate(cards):
        x = 0.6 + (i % 2) * 6.17
        y = 1.75 + (i // 2) * 2.5
        shape(s, MSO_SHAPE.ROUNDED_RECTANGLE, x, y, 5.96, 2.0, fill=CARD, radius=0.07, name=f"Card {head}")
        badge(s, x + 0.4, y + 0.42, 0.8, g, color, fg=INK if color == AMBER else WHITE, size=28)
        text(s, x + 1.5, y + 0.38, 4.2, 0.5, head, size=22, color=INK, bold=True, font=HEAD)
        text(s, x + 1.5, y + 0.92, 4.2, 1.1, body, size=16, color=SLATE)


def s7_laptop(prs):
    s = new_slide(prs, True, "Runs on an ordinary laptop", (
        "It runs on an ordinary laptop: a 4-billion-parameter model on an i5 with 16 GB of RAM and a small 4 GB GPU. "
        "[Fill in from brain/eval_results.md: median seconds per verdict, and how many of the 8 scenario steps "
        "were judged correctly.] And it needs zero network connections."))
    stats = [("4B", "parameter local model", WHITE),
             (STATS["latency"], "per verdict", AMBER),
             (STATS["accuracy"], "attack-scenario steps judged correctly", GREEN),
             ("0", "network connections needed", WHITE)]
    for i, (big, small, color) in enumerate(stats):
        x = 0.6 + i * 3.1
        shape(s, MSO_SHAPE.ROUNDED_RECTANGLE, x, 2.0, 2.85, 2.5, fill=CARD_DK, radius=0.08, name=f"Stat {small}")
        text(s, x + 0.3, 2.35, 2.35, 1.2, big, size=54, color=color, bold=True, font=HEAD)
        text(s, x + 0.3, 3.6, 2.35, 1.1, small, size=16, color=MUTED)
    text(s, 0.6, 5.0, 12.13, 0.5, "qwen3.5:4b via Ollama  ·  Intel i5-11300H  ·  16 GB RAM  ·  GTX 1650 4 GB",
         size=16, color=MUTED)


def s8_data(prs):
    s = new_slide(prs, False, "Built on open knowledge, ready to extend", (
        "Our knowledge: MITRE ATT&CK version 20.1 with 706 techniques, five runbooks we wrote, and a synthetic "
        "8-step attack with known correct answers, so we can measure accuracy. Extending it is easy: a new "
        "runbook is one markdown file, a new tool is one entry in a list, and through our MCP server any agent "
        "in JetBrains Air can use the same knowledge."))
    text(s, 0.6, 1.6, 5.9, 0.45, "Data", size=20, color=INK, bold=True, font=HEAD)
    for i, (big, small) in enumerate([("706", "MITRE ATT&CK v20.1 techniques"),
                                      ("5", "incident runbooks written by the team"),
                                      ("8", "step synthetic attack with known answers")]):
        y = 2.2 + i * 1.3
        shape(s, MSO_SHAPE.ROUNDED_RECTANGLE, 0.6, y, 5.9, 1.1, fill=CARD, radius=0.1, name=f"Data {small}")
        text(s, 0.9, y + 0.1, 1.5, 0.9, big, size=36, color=INDIGO, bold=True, font=HEAD, anchor=MSO_ANCHOR.MIDDLE)
        text(s, 2.4, y + 0.1, 3.9, 0.9, small, size=16, color=SLATE, anchor=MSO_ANCHOR.MIDDLE)
    text(s, 6.83, 1.6, 5.9, 0.45, "Extend", size=20, color=INK, bold=True, font=HEAD)
    for i, (head, small) in enumerate([("New runbook", "drop one .md file, rebuild offline"),
                                       ("New tool", "one entry in a list"),
                                       ("MCP server", "any agent in Air can use our knowledge")]):
        y = 2.2 + i * 1.3
        shape(s, MSO_SHAPE.ROUNDED_RECTANGLE, 6.83, y, 5.9, 1.1, fill=CARD, radius=0.1, name=f"Extend {head}")
        badge(s, 7.08, y + 0.25, 0.6, "+", INDIGO, size=20, font=HEAD)
        text(s, 7.95, y + 0.12, 4.6, 0.45, head, size=18, color=INK, bold=True)
        text(s, 7.95, y + 0.55, 4.6, 0.45, small, size=15, color=SLATE)


def s9_close(prs):
    s = new_slide(prs, True, None, (
        "Ours or theirs: answered offline, in seconds, with sources. Thank you, we are happy to take questions."))
    text(s, 0.8, 1.9, 11.7, 1.2, "Ours or theirs?", size=60, color=WHITE, bold=True, font=HEAD,
         name="Closing title")
    text(s, 0.8, 3.15, 11.7, 0.7, "Answered offline, in seconds, with sources", size=28, color=MUTED, italic=True)
    x = 0.8
    for (v, fill, fg), w in zip(VERDICTS, (1.55, 2.4, 1.75)):
        pill(s, x, 4.3, w, 0.55, v, fill, fg)
        x += w + 0.25
    text(s, 0.8, 5.6, 11.7, 0.6, "Thank you  ·  Questions?", size=24, color=WHITE, bold=True)
    text(s, 0.8, 6.65, 8, 0.4, "Team localhostdeployers", size=14, color=MUTED)


def build(out: Path = OUT) -> Path:
    prs = Presentation()
    prs.slide_width, prs.slide_height = Inches(13.333), Inches(7.5)
    prs.core_properties.title = "Aegis: was this change ours or theirs?"
    prs.core_properties.author = "Team localhostdeployers"
    for make in (s1_title, s2_problem, s3_solution, s4_demo, s5_architecture, s6_trust, s7_laptop, s8_data,
                 s9_close):
        make(prs)
    out.parent.mkdir(parents=True, exist_ok=True)
    prs.save(out)
    return out


if __name__ == "__main__":
    print(build())
