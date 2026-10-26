"""Minimaler PDF-Schreiber für Berichte (ohne Zusatzpakete).

Standardschrift Helvetica mit WinAnsi-Kodierung (Umlaute, €, –, „“), A4 hochkant oder quer, Überschriften,
Absätze mit Zeilenumbruch, Kennzahlen-Kacheln und Tabellen mit Seitenumbruch (Kopfzeile wird wiederholt).
"""

from __future__ import annotations

import time
import zlib

from . import i18n

# Zeichenbreiten von Helvetica (1/1000 pt) für ASCII 32..126 – für Umbruch und Kürzen
_W = [278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556, 556, 556, 556,
      556, 556, 556, 556, 278, 278, 584, 584, 584, 556, 1015, 667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667,
      556, 833, 722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469, 556, 333, 556,
      556, 500, 556, 556, 278, 556, 556, 222, 222, 500, 222, 833, 556, 556, 556, 556, 333, 500, 278, 556, 500, 722,
      500, 500, 500, 334, 260, 334, 584]
_EXTRA = {"ä": 556, "ö": 556, "ü": 556, "Ä": 667, "Ö": 778, "Ü": 722, "ß": 611, "–": 556, "—": 1000, "…": 1000,
          "„": 333, "“": 333, "”": 333, "€": 556, "·": 278, "°": 400}

COLORS = {"crit": (0.80, 0.15, 0.15), "warn": (0.85, 0.50, 0.05), "ok": (0.15, 0.55, 0.25),
          "muted": (0.45, 0.45, 0.45), "text": (0.1, 0.1, 0.1), "accent": (0.12, 0.35, 0.65)}


def text_width(s: str, size: float, bold: bool = False) -> float:
    w = 0
    for ch in s:
        o = ord(ch)
        w += _W[o - 32] if 32 <= o <= 126 else _EXTRA.get(ch, 556)
    return w * size / 1000 * (1.05 if bold else 1.0)


def fit(s: str, width: float, size: float, bold: bool = False) -> str:
    """Text auf Breite kürzen (mit …)."""
    if text_width(s, size, bold) <= width:
        return s
    while s and text_width(s + "…", size, bold) > width:
        s = s[:-1]
    return s + "…"


def wrap(s: str, width: float, size: float, bold: bool = False) -> list[str]:
    lines = []
    for para in str(s).split("\n"):
        line = ""
        for word in para.split(" "):
            cand = f"{line} {word}" if line else word
            if text_width(cand, size, bold) <= width or not line:
                line = cand if text_width(cand, size, bold) <= width else fit(cand, width, size, bold)
            else:
                lines.append(line)
                line = word if text_width(word, size, bold) <= width else fit(word, width, size, bold)
        lines.append(line)
    return lines


def _esc(s: str) -> bytes:
    raw = str(s).encode("cp1252", "replace")
    out = bytearray()
    for b in raw:
        if b in (0x28, 0x29, 0x5C):
            out += b"\\" + bytes([b])
        elif 32 <= b < 127:
            out.append(b)
        else:
            out += b"\\%03o" % b
    return bytes(out)


class PDF:
    def __init__(self, title: str = "", landscape: bool = False, footer: str = ""):
        self.w, self.h = (842, 595) if landscape else (595, 842)
        self.margin = 40
        self.title, self.footer = i18n.t(title), i18n.t(footer)          # Sprache der Anfrage bzw. des Versands
        self.pages: list[list[bytes]] = []
        self.y = 0.0
        self.new_page()

    # -- Grundelemente --------------------------------------------------------

    def new_page(self) -> None:
        self.pages.append([])
        self.y = self.h - self.margin

    def _op(self, s: bytes) -> None:
        self.pages[-1].append(s)

    def text(self, x: float, y: float, s: str, size: float = 9, bold: bool = False,
             color: tuple = COLORS["text"]) -> None:
        r, g, b = color
        self._op(b"BT %.3f %.3f %.3f rg /%s %.1f Tf %.2f %.2f Td (%s) Tj ET" % (
            r, g, b, b"F2" if bold else b"F1", size, x, y, _esc(s)))

    def line(self, x1: float, y1: float, x2: float, y2: float, gray: float = 0.8, width: float = 0.5) -> None:
        self._op(b"%.2f G %.2f w %.2f %.2f m %.2f %.2f l S" % (gray, width, x1, y1, x2, y2))

    def rect(self, x: float, y: float, w: float, h: float, color: tuple = (0.95, 0.95, 0.95)) -> None:
        self._op(b"%.3f %.3f %.3f rg %.2f %.2f %.2f %.2f re f" % (*color, x, y, w, h))

    @property
    def inner(self) -> float:
        return self.w - 2 * self.margin

    def need(self, height: float) -> bool:
        """Seitenumbruch, wenn nicht mehr genug Platz ist. Liefert True bei neuer Seite."""
        if self.y - height < self.margin + 20:
            self.new_page()
            return True
        return False

    # -- Bausteine ------------------------------------------------------------

    def heading(self, s: str, size: float = 16) -> None:
        s = i18n.t(s)
        self.need(size + 14)
        self.y -= size
        self.text(self.margin, self.y, s, size, bold=True, color=COLORS["accent"] if size < 16 else COLORS["text"])
        self.y -= size * 0.6

    def paragraph(self, s: str, size: float = 9, color: tuple = COLORS["text"]) -> None:
        for ln in wrap(i18n.t(s), self.inner, size):
            self.need(size + 3)
            self.y -= size + 3
            self.text(self.margin, self.y, ln, size, color=color)
        self.y -= 4

    def tiles(self, items: list[tuple[str, str, str]]) -> None:
        """Kennzahlen: [(Wert, Beschriftung, Farbschlüssel)]"""
        per_row = 4 if self.w < 700 else 6
        gap = 8
        tw = (self.inner - gap * (per_row - 1)) / per_row
        for i in range(0, len(items), per_row):
            self.need(62)
            top = self.y - 4
            for j, (value, label, color) in enumerate(items[i:i + per_row]):
                x = self.margin + j * (tw + gap)
                self.rect(x, top - 54, tw, 54, (0.96, 0.96, 0.97))
                self.text(x + 8, top - 22, fit(str(value), tw - 16, 16, True), 16, bold=True,
                          color=COLORS.get(color, COLORS["text"]))
                for k, ln in enumerate(wrap(i18n.t(label), tw - 16, 7.5)[:2]):
                    self.text(x + 8, top - 36 - k * 9, ln, 7.5, color=COLORS["muted"])
            self.y = top - 54 - gap
        self.y -= 4

    def table(self, header: list[str], rows: list[list], widths: list[float], size: float = 7.5,
              colors: list[list[str | None]] | None = None, align: list[str] | None = None) -> None:
        """Tabelle; widths sind Anteile (werden auf die Seitenbreite skaliert)."""
        header = [i18n.t(h) for h in header]
        rows = [[i18n.t(v) if isinstance(v, str) else v for v in r] for r in rows]
        total = sum(widths)
        ws = [w / total * self.inner for w in widths]
        align = align or ["l"] * len(header)
        row_h = size + 5

        def draw_header():
            self.rect(self.margin, self.y - row_h, self.inner, row_h, (0.90, 0.92, 0.95))
            x = self.margin
            for h, w, a in zip(header, ws, align):
                self._cell(x, self.y - row_h + 3.5, w, h, size, True, COLORS["text"], a)
                x += w
            self.y -= row_h

        self.need(row_h * 3)
        draw_header()
        for i, row in enumerate(rows):
            if self.need(row_h):
                draw_header()
            if i % 2:
                self.rect(self.margin, self.y - row_h, self.inner, row_h, (0.975, 0.975, 0.975))
            x = self.margin
            for k, (val, w, a) in enumerate(zip(row, ws, align)):
                c = (colors[i][k] if colors and colors[i] and k < len(colors[i]) else None) or "text"
                self._cell(x, self.y - row_h + 3.5, w, "" if val is None else str(val), size, False, COLORS[c], a)
                x += w
            self.y -= row_h
        self.line(self.margin, self.y, self.margin + self.inner, self.y)
        self.y -= 10

    def _cell(self, x, y, w, s, size, bold, color, a):
        s = fit(s, w - 6, size, bold)
        if a == "r":
            x = x + w - 3 - text_width(s, size, bold)
        else:
            x += 3
        self.text(x, y, s, size, bold, color)

    # -- Ausgabe --------------------------------------------------------------

    def output(self) -> bytes:
        n = len(self.pages)
        pages = []
        for i, ops in enumerate(self.pages, 1):
            foot = f"{self.footer} · Seite {i} von {n}" if self.footer else f"Seite {i} von {n}"
            pages.append(ops + [b"BT 0.5 0.5 0.5 rg /F1 7 Tf %.2f %.2f Td (%s) Tj ET" % (
                self.margin, self.margin - 18, _esc(foot))])
        objs: list[bytes] = []

        def add(body: bytes) -> int:
            objs.append(body)
            return len(objs)

        catalog = add(b"")                       # wird unten gefüllt
        pages_id = add(b"")
        f1 = add(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
        f2 = add(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>")
        kids = []
        for ops in pages:
            data = zlib.compress(b"\n".join(ops))
            content = add(b"<< /Length %d /Filter /FlateDecode >>\nstream\n%s\nendstream" % (len(data), data))
            kids.append(add(b"<< /Type /Page /Parent %d 0 R /MediaBox [0 0 %d %d] /Contents %d 0 R "
                            b"/Resources << /Font << /F1 %d 0 R /F2 %d 0 R >> >> >>"
                            % (pages_id, self.w, self.h, content, f1, f2)))
        objs[catalog - 1] = b"<< /Type /Catalog /Pages %d 0 R >>" % pages_id
        objs[pages_id - 1] = b"<< /Type /Pages /Kids [%s] /Count %d >>" % (
            b" ".join(b"%d 0 R" % k for k in kids), len(kids))
        info = add(b"<< /Title (%s) /Producer (syschecker) /CreationDate (D:%s) >>" % (
            _esc(self.title), time.strftime("%Y%m%d%H%M%S").encode()))
        out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offsets = []
        for i, body in enumerate(objs, 1):
            offsets.append(len(out))
            out += b"%d 0 obj\n%s\nendobj\n" % (i, body)
        xref = len(out)
        out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objs) + 1)
        out += b"".join(b"%010d 00000 n \n" % o for o in offsets)
        out += b"trailer\n<< /Size %d /Root %d 0 R /Info %d 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (
            len(objs) + 1, catalog, info, xref)
        return bytes(out)
