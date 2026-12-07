#!/usr/bin/env python3
"""
boardkit — draw.io "board style" generator (shared with the Performance Pulse topology set).
Pages are built from explicit geometry in Python and rendered to PNG for review. Nothing is hand-placed.

Style: light sheet on a gray canvas; light-gray section panels with bold headings;
flat cards with a bold title and muted body text, left-aligned; one amber accent for
the hero element; thin dark-gray connectors; a navy "in one sentence" banner.
"""
from __future__ import annotations
import html, math, os
from dataclasses import dataclass, field
from xml.sax.saxutils import quoteattr
from PIL import Image, ImageDraw, ImageFont

OUT_DIR = os.path.dirname(os.path.abspath(__file__))

# ---------------------------------------------------------------- theme
FONT = "Helvetica"
CANVAS, SHEET, SHEET_BORDER = "#E8E9EB", "#FBFBFA", "#D4D6DA"
PANEL, PANEL_BORDER = "#EEEFF1", "#E2E4E8"
INK, BODY, MUTED = "#1A1D23", "#4A5568", "#6B7280"
EDGE, EDGE_D, LIFELINE = "#4A5568", "#8A94A6", "#C3C8D0"
NAVY, ACCENT = "#1E2235", "#D9822B"
KIND = {  # kind: (fill, stroke)
    "code":     ("#FFFFFF", "#C5CAD3"),
    "llm":      ("#FBF3E3", "#D9B36A"),
    "data":     ("#EEF3FA", "#9FB4D4"),
    "safety":   ("#FBEDEE", "#D49BA2"),
    "external": ("#F4F5F7", "#BFC5CE"),
    "people":   ("#F1EDF9", "#B3A3D8"),
    "good":     ("#E9F5EC", "#8CC19A"),
    "note":     ("#FFFFFF", "#D5D8DE"),
    "hero":     ("#FBF3E3", ACCENT),
    "banner":   (NAVY, NAVY),
    "badge":    (NAVY, NAVY),
}
CARD_W, CARD_H, COL_GAP, ROW_GAP = 216, 72, 12, 28
PANEL_PAD, PANEL_HEAD = 16, 44

# ---------------------------------------------------------------- model
@dataclass
class Box:
    id: str; x: float; y: float; w: float; h: float; label: str; kind: str
    centered: bool = False; dashed: bool = False; indent: int = 0; font: int = 12
    @property
    def cx(self): return self.x + self.w / 2
    @property
    def cy(self): return self.y + self.h / 2
    @property
    def r(self): return self.x + self.w
    @property
    def b(self): return self.y + self.h
    def port(self, side, frac=0.5):
        return {"left": (self.x, self.y + self.h * frac), "right": (self.r, self.y + self.h * frac),
                "top": (self.x + self.w * frac, self.y), "bottom": (self.x + self.w * frac, self.b)}[side]

@dataclass
class Panel:
    id: str; x: float; y: float; w: float; h: float; title: str; sheet: bool = False
    @property
    def r(self): return self.x + self.w
    @property
    def b(self): return self.y + self.h

@dataclass
class Text:
    id: str; x: float; y: float; w: float; h: float; text: str
    size: float = 11; bold: bool = False; color: str = BODY; bg: str | None = "auto"; align: str = "center"
    rich: list | None = None   # [(segment, bold)] for the page title

@dataclass
class Edge:
    id: str; src: Box | None; src_side: str; src_frac: float
    dst: Box | None; dst_side: str; dst_frac: float
    points: list = field(default_factory=list)
    dashed: bool = False; open_arrow: bool = False; src_pt: tuple | None = None; dst_pt: tuple | None = None
    def poly(self):
        a = self.src_pt or self.src.port(self.src_side, self.src_frac)
        b = self.dst_pt or self.dst.port(self.dst_side, self.dst_frac)
        return [a, *self.points, b]

@dataclass
class Line:
    id: str; x1: float; y1: float; x2: float; y2: float; dashed: bool = True; color: str = LIFELINE

@dataclass
class Page:
    name: str; w: float; h: float = 0
    items: list = field(default_factory=list)
    _n: int = 0
    def nid(self, prefix):
        self._n += 1; return f"{prefix}{self._n}"
    def box(self, x, y, label, kind, w=CARD_W, h=CARD_H, **kw):
        b = Box(self.nid("b"), x, y, w, h, label, kind, **kw); self.items.append(b); return b
    def panel(self, x, y, w, h, title, sheet=False):
        g = Panel(self.nid("g"), x, y, w, h, title, sheet)
        self.items.insert(0 if sheet else sum(isinstance(i, Panel) for i in self.items), g)
        if title:
            self.text(x + PANEL_PAD, y + 10, w - 2 * PANEL_PAD, 24, title, size=14, bold=True, color=INK, bg=None, align="left")
        return g
    def text(self, x, y, w, h, text, **kw):
        t = Text(self.nid("t"), x, y, w, h, text, **kw); self.items.append(t); return t
    def edge(self, src, ss, sf, dst, ds, df, points=(), **kw):
        e = Edge(self.nid("e"), src, ss, sf, dst, ds, df, list(points), **kw); self.items.append(e); return e
    def line(self, x1, y1, x2, y2, **kw):
        l = Line(self.nid("l"), x1, y1, x2, y2, **kw); self.items.append(l); return l
    # --- composites
    def header(self, plain, bold, subtitle):
        self.text(64, 44, self.w - 128, 32, plain + bold, size=22, color=INK, bg=None, align="left", rich=[(plain, False), (bold, True)])
        self.text(64, 80, self.w - 128, 20, subtitle, size=12, color=MUTED, bg=None, align="left")
    def banner(self, y, text):
        self.box(64, y, text, "banner", w=self.w - 128, h=44, font=12)
    def legend(self, y, entries, edges=()):
        x = 64
        self.text(x, y, 60, 20, "Legend", size=11, bold=True, color=INK, bg=None, align="left")
        x += 64
        for kind, label in entries:
            self.box(x, y + 3, "", kind, w=22, h=14)
            tw = 6.6 * len(label) + 16
            self.text(x + 28, y, tw, 20, label, size=11, color=BODY, bg=None, align="left"); x += 28 + tw + 10
        for style, label in edges:
            self.edge(None, "", 0, None, "", 0, src_pt=(x, y + 10), dst_pt=(x + 30, y + 10),
                      dashed=style in ("dashed", "return"), open_arrow=style == "return")
            tw = 6.6 * len(label) + 16
            self.text(x + 36, y, tw, 20, label, size=11, color=BODY, bg=None, align="left"); x += 36 + tw + 10
    def finish(self, content_bottom):
        self.h = content_bottom + 40 + 24
        self.panel(24, 24, self.w - 48, self.h - 48, "", sheet=True)

# ---------------------------------------------------------------- draw.io writer
def box_style(b: Box):
    f, s = KIND[b.kind]
    fc = "#FFFFFF" if b.kind in ("banner", "badge") else INK
    st = (f"rounded=1;arcSize={14 if b.h <= 24 else 8};whiteSpace=wrap;html=1;fontFamily={FONT};fontSize={b.font};"
          f"fontColor={fc};fillColor={f};strokeColor={s};strokeWidth={2 if b.kind == 'hero' else 1};")
    if b.centered or b.kind == "badge":
        st += "align=center;verticalAlign=middle;"
    elif b.kind == "banner":
        st += "align=left;verticalAlign=middle;spacingLeft=10;"
    else:
        st += f"align=left;verticalAlign=top;spacingLeft={10 + b.indent};spacingTop=4;spacingRight=8;"
    if b.dashed: st += "dashed=1;dashPattern=5 4;"
    return st

def box_value(b: Box):
    if b.kind == "banner":
        head, _, rest = b.label.partition("\n")
        return f"<b>{html.escape(head)}</b> {html.escape(rest)}"
    lines = b.label.split("\n"); out = []
    for i, ln in enumerate(lines):
        t = html.escape(ln)
        if i == 0 and len(lines) > 1 and not b.centered: t = f"<b>{t}</b>"
        elif i > 0: t = f"<font style='font-size:11px' color='{BODY}'>{t}</font>"
        out.append(t)
    return "<br>".join(out)

def panel_style(g: Panel):
    if g.sheet: return f"rounded=1;arcSize=2;whiteSpace=wrap;html=1;fillColor={SHEET};strokeColor={SHEET_BORDER};strokeWidth=1;"
    return f"rounded=1;arcSize=6;whiteSpace=wrap;html=1;fillColor={PANEL};strokeColor={PANEL_BORDER};strokeWidth=1;"

def text_bg(p: Page, t: Text):
    if t.bg is None: return "none"
    if t.bg != "auto": return t.bg
    cx, cy = t.x + t.w / 2, t.y + t.h / 2
    for g in p.items:
        if isinstance(g, Panel) and not g.sheet and g.x <= cx <= g.r and g.y <= cy <= g.b: return PANEL
    return SHEET

def text_style(p, t: Text):
    return (f"text;html=1;whiteSpace=wrap;align={t.align};verticalAlign=middle;fontFamily={FONT};fontSize={t.size:g};"
            f"fontColor={t.color};{'fontStyle=1;' if t.bold else ''}strokeColor=none;fillColor={text_bg(p, t)};spacing=1;")

def text_value(t: Text):
    if t.rich: return "".join(f"<b>{html.escape(s)}</b>" if b else html.escape(s) for s, b in t.rich)
    return html.escape(t.text).replace("\n", "<br>")

SIDE = {"left": (0, None), "right": (1, None), "top": (None, 0), "bottom": (None, 1)}
def edge_style(e: Edge):
    c = EDGE_D if e.dashed else EDGE
    s = (f"edgeStyle=none;rounded=0;html=1;strokeColor={c};strokeWidth=1;endArrow={'open' if e.open_arrow else 'classic'};"
         f"endFill={0 if e.open_arrow else 1};endSize=6;fontFamily={FONT};fontSize=11;" + ("dashed=1;dashPattern=6 4;" if e.dashed else ""))
    for who, side, frac, px in (("exit", e.src_side, e.src_frac, e.src), ("entry", e.dst_side, e.dst_frac, e.dst)):
        if px is None: continue
        x, y = SIDE[side]
        s += f"{who}X={frac if x is None else x};{who}Y={frac if y is None else y};{who}Dx=0;{who}Dy=0;{who}Perimeter=0;"
    return s

def page_xml(p: Page, idx: int):
    cells = ['<mxCell id="0"/>', '<mxCell id="1" parent="0"/>']
    def vertex(id_, value, style, x, y, w, h):
        cells.append(f'<mxCell id={quoteattr(id_)} value={quoteattr(value)} style={quoteattr(style)} vertex="1" parent="1">'
                     f'<mxGeometry x="{x:g}" y="{y:g}" width="{w:g}" height="{h:g}" as="geometry"/></mxCell>')
    for it in p.items:
        if isinstance(it, Panel): vertex(it.id, "", panel_style(it), it.x, it.y, it.w, it.h)
        elif isinstance(it, Box): vertex(it.id, box_value(it), box_style(it), it.x, it.y, it.w, it.h)
        elif isinstance(it, Text): vertex(it.id, text_value(it), text_style(p, it), it.x, it.y, it.w, it.h)
        elif isinstance(it, Line):
            st = f"edgeStyle=none;html=1;strokeColor={it.color};strokeWidth=1;endArrow=none;" + ("dashed=1;dashPattern=4 4;" if it.dashed else "")
            cells.append(f'<mxCell id={quoteattr(it.id)} style={quoteattr(st)} edge="1" parent="1"><mxGeometry relative="1" as="geometry">'
                         f'<mxPoint x="{it.x1:g}" y="{it.y1:g}" as="sourcePoint"/><mxPoint x="{it.x2:g}" y="{it.y2:g}" as="targetPoint"/></mxGeometry></mxCell>')
        elif isinstance(it, Edge):
            attrs = (f' source="{it.src.id}"' if it.src else "") + (f' target="{it.dst.id}"' if it.dst else "")
            pts = "".join(f'<mxPoint x="{x:g}" y="{y:g}"/>' for x, y in it.points)
            arr = f'<Array as="points">{pts}</Array>' if pts else ""
            poly = it.poly()
            geo = (f'<mxGeometry relative="1" as="geometry"><mxPoint x="{poly[0][0]:g}" y="{poly[0][1]:g}" as="sourcePoint"/>'
                   f'<mxPoint x="{poly[-1][0]:g}" y="{poly[-1][1]:g}" as="targetPoint"/>{arr}</mxGeometry>')
            cells.append(f'<mxCell id={quoteattr(it.id)} style={quoteattr(edge_style(it))} edge="1" parent="1"{attrs}>{geo}</mxCell>')
    return (f'<diagram id="page{idx}" name={quoteattr(p.name)}><mxGraphModel dx="0" dy="0" grid="1" gridSize="10" guides="1" tooltips="1" '
            f'connect="1" arrows="1" fold="1" page="1" pageScale="1" pageWidth="{p.w:g}" pageHeight="{p.h:g}" math="0" shadow="0" '
            f'background="{CANVAS}"><root>{"".join(cells)}</root></mxGraphModel></diagram>')

def write_drawio(pages, path):
    with open(path, "w", encoding="utf-8") as f:
        f.write('<mxfile host="build_diagrams.py" type="device" version="24.0"><!-- generated from build_diagrams.py: do not hand-edit geometry -->'
                + "".join(page_xml(p, i + 1) for i, p in enumerate(pages)) + "</mxfile>")

# ---------------------------------------------------------------- PNG renderer (Liberation Sans is metric-compatible with Helvetica)
FONT_DIR = "/usr/share/fonts/truetype/liberation"
def F(size, bold=False, S=2):
    return ImageFont.truetype(os.path.join(FONT_DIR, "LiberationSans-Bold.ttf" if bold else "LiberationSans-Regular.ttf"), int(round(size * S)))

def wrap(d, text, font, max_w):
    out = []
    for para in text.split("\n"):
        line = ""
        for w in para.split(" "):
            cand = (line + " " + w).strip()
            if d.textlength(cand, font=font) <= max_w or not line: line = cand
            else: out.append(line); line = w
        out.append(line)
    return out

def arrow_head(d, p, q, color, S, size=6, open_head=False):
    (x1, y1), (x2, y2) = p, q
    ang = math.atan2(y2 - y1, x2 - x1); L, Wd = size * S, size * S * 0.45
    a = (x2 - L * math.cos(ang) + Wd * math.sin(ang), y2 - L * math.sin(ang) - Wd * math.cos(ang))
    b = (x2 - L * math.cos(ang) - Wd * math.sin(ang), y2 - L * math.sin(ang) + Wd * math.cos(ang))
    if open_head: d.line([a, (x2, y2), b], fill=color, width=S)
    else: d.polygon([(x2, y2), a, b], fill=color)

def dashed(d, pts, color, width, S, dash=(6, 4)):
    on, off = dash[0] * S, dash[1] * S
    for (x1, y1), (x2, y2) in zip(pts, pts[1:]):
        L = math.hypot(x2 - x1, y2 - y1)
        if not L: continue
        ux, uy, t = (x2 - x1) / L, (y2 - y1) / L, 0.0
        while t < L:
            e = min(t + on, L); d.line([(x1 + ux * t, y1 + uy * t), (x1 + ux * e, y1 + uy * e)], fill=color, width=width); t += on + off

WARN = []
def render_png(p: Page, path, S=2):
    img = Image.new("RGB", (int(p.w * S), int(p.h * S)), CANVAS); d = ImageDraw.Draw(img); sc = lambda v: v * S
    for it in p.items:
        if isinstance(it, Panel):
            f, s = (SHEET, SHEET_BORDER) if it.sheet else (PANEL, PANEL_BORDER)
            d.rounded_rectangle([sc(it.x), sc(it.y), sc(it.r), sc(it.b)], radius=int((2 if it.sheet else 6) * S), fill=f, outline=s, width=S)
    for it in p.items:
        if isinstance(it, Box):
            f, s = KIND[it.kind]
            d.rounded_rectangle([sc(it.x), sc(it.y), sc(it.r), sc(it.b)], radius=int((7 if it.h > 24 else 4) * S), fill=f,
                                outline=s, width=int((2 if it.kind == "hero" else 1) * S))
            if not it.label: continue
            if it.centered or it.kind == "badge":
                fnt = F(it.font, it.kind == "badge", S); lines = wrap(d, it.label, fnt, sc(it.w - 12))
                lh = fnt.getbbox("Hg")[3] + 2 * S; y = sc(it.cy) - lh * len(lines) / 2
                for ln in lines:
                    d.text((sc(it.cx) - d.textlength(ln, font=fnt) / 2, y), ln, font=fnt, fill="#FFFFFF" if it.kind == "badge" else INK); y += lh
                continue
            if it.kind == "banner":
                head, _, rest = it.label.partition("\n"); fb, fr = F(12, True, S), F(12, False, S)
                y = sc(it.cy) - fb.getbbox("Hg")[3] / 2 - S; x = sc(it.x + 12)
                d.text((x, y), head, font=fb, fill="#FFFFFF"); d.text((x + d.textlength(head + " ", font=fb), y), rest, font=fr, fill="#FFFFFF")
                continue
            raw = it.label.split("\n"); x = sc(it.x + 10 + it.indent); y = sc(it.y + 7); maxw = sc(it.w - 20 - it.indent)
            ft, fbdy = F(it.font, True, S), F(11, False, S)
            for i, ln in enumerate(raw):
                fnt = ft if i == 0 else fbdy; col = INK if i == 0 else BODY
                for sub in wrap(d, ln, fnt, maxw):
                    d.text((x, y), sub, font=fnt, fill=col); y += (17 if i == 0 else 14) * S
            if y > sc(it.b): WARN.append(f"{p.name}: text overflows card '{raw[0][:40]}' by {(y - sc(it.b)) / S:.0f}px")
        elif isinstance(it, Line):
            pts = [(sc(it.x1), sc(it.y1)), (sc(it.x2), sc(it.y2))]
            dashed(d, pts, it.color, S, S, (4, 4)) if it.dashed else d.line(pts, fill=it.color, width=S)
    for it in p.items:
        if isinstance(it, Edge):
            pts = [(sc(x), sc(y)) for x, y in it.poly()]; c = EDGE_D if it.dashed else EDGE
            dashed(d, pts, c, S, S) if it.dashed else d.line(pts, fill=c, width=S, joint="curve")
            arrow_head(d, pts[-2], pts[-1], c, S, open_head=it.open_arrow)
    for it in p.items:
        if isinstance(it, Text):
            if it.rich:
                x = sc(it.x); y = sc(it.y + it.h / 2) - F(it.size, S=S).getbbox("Hg")[3] / 2
                for seg, b in it.rich:
                    fnt = F(it.size, b, S); d.text((x, y), seg, font=fnt, fill=it.color); x += d.textlength(seg, font=fnt)
                continue
            fnt = F(it.size, it.bold, S); lines = wrap(d, it.text, fnt, sc(it.w - 2)); lh = fnt.getbbox("Hg")[3] + 2 * S
            cx, cy = sc(it.x + it.w / 2), sc(it.y + it.h / 2); bg = text_bg(p, it)
            if bg != "none":
                ww = max(d.textlength(l, font=fnt) for l in lines); hh = lh * len(lines)
                x0 = cx - ww / 2 - 3 * S if it.align == "center" else sc(it.x) - 2 * S
                d.rectangle([x0, cy - hh / 2 - S, x0 + ww + 6 * S, cy + hh / 2 + S], fill=bg)
            y = cy - lh * len(lines) / 2
            for ln in lines:
                x = sc(it.x) if it.align == "left" else (sc(it.x + it.w) - d.textlength(ln, font=fnt) if it.align == "right" else cx - d.textlength(ln, font=fnt) / 2)
                d.text((x, y), ln, font=fnt, fill=it.color); y += lh
    img.save(path, optimize=True)

# ---------------------------------------------------------------- shared geometry
W = 1832                      # page width; inner content 64..1768 (1704 wide)
X0, IW = 64, 1704
def cols(x0, n, w=CARD_W, gap=COL_GAP): return [x0 + PANEL_PAD + i * (w + gap) for i in range(n)]
def panel_h(rows, card_h=CARD_H): return PANEL_HEAD + rows * card_h + (rows - 1) * ROW_GAP + PANEL_PAD

