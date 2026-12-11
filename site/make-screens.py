#!/usr/bin/env python3
"""site/make-screens.py: draw the website's screenshots.

Replays the demo capture (tests/make-demo-pcap.py, documentation addresses
only) through dnstraf on a pseudo-terminal, once per page. It reads every
screen cell's character and colours back through curses, and writes one SVG
per page in the classic VGA palette. The shipped dnstraf is not changed: its
--snapshot hook is swapped for a colour-aware one in this process only.

Needs Linux or macOS (curses and pty). No root, no network.

    python3 site/make-screens.py [--cols 120] [--rows 32] [OUTDIR]    (default: site/img)
"""
import argparse
import fcntl
import importlib.machinery
import importlib.util
import json
import os
import pty
import struct
import subprocess
import sys
import tempfile
import termios
import time
import traceback
from xml.sax.saxutils import escape, quoteattr

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
PAGES = {
    "monitor": "dnstraf monitor page: live queries and responses, query types by protocol, response codes",
    "stats": "dnstraf statistics page: bandwidth in and out of the DNS port, rates, top requested zones",
    "bytes": "dnstraf bandwidth-by-type page: IP bytes and throughput in and out for each query type",
    "latency": "dnstraf response-time page: percentiles per protocol, distribution, slowest responses",
    "abuse": "dnstraf abuse page: amplification, ANY abuse and random-subdomain findings with suggested actions",
}
VGA = ["#000000", "#aa0000", "#00aa00", "#aa5500", "#0000aa", "#aa00aa", "#00aaaa", "#aaaaaa"]
BRIGHT = ["#555555", "#ff5555", "#55ff55", "#ffff55", "#5555ff", "#ff55ff", "#55ffff", "#ffffff"]
ACS = {"q": "─", "x": "│", "l": "┌", "k": "┐", "m": "└", "j": "┘", "t": "├", "u": "┤", "w": "┬", "v": "┴", "n": "┼"}
BOX = {"─": "lr", "│": "ud", "┌": "rd", "┐": "ld", "└": "ru", "┘": "lu", "├": "udr", "┤": "udl",
       "┬": "lrd", "┴": "lru", "┼": "lrud"}
CW, CH, FS = 9.6, 20, 16          # cell width and height, font size (px)


def load_dnstraf():
    loader = importlib.machinery.SourceFileLoader("dnstraf", os.path.join(ROOT, "dnstraf"))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader("dnstraf", loader))
    loader.exec_module(mod)
    return mod


def grab(self, path):
    """Stand-in for Display.snapshot: every cell with its colours, as JSON."""
    c = self.c
    h, w = self.scr.getmaxyx()
    rows = []
    for y in range(h):
        row = []
        for x in range(w - 1 if y == h - 1 else w):
            cell = self.scr.inch(y, x)
            ch = chr(cell & c.A_CHARTEXT)
            if cell & c.A_ALTCHARSET:
                ch = ACS.get(ch, ch)
            pair = c.pair_number(cell & c.A_COLOR)
            fg, bg = c.pair_content(pair) if pair else (-1, -1)
            fg, bg = (7 if fg < 0 else fg), (0 if bg < 0 else bg)
            if cell & c.A_REVERSE:
                fg, bg = bg, fg
            row.append([ch, fg, bg, bool(cell & c.A_BOLD)])
        rows.append(row)
    with open(path, "w", encoding="utf-8") as f:
        json.dump({"cols": w, "rows": h, "cells": rows}, f)


def capture(pcap, page, out, cols, rows):
    """Run dnstraf on a pseudo-terminal of COLS x ROWS and save the PAGE as JSON."""
    pid, fd = pty.fork()
    if pid == 0:
        code = 1
        try:
            fcntl.ioctl(0, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
            os.environ.update(TERM="xterm-256color", LINES=str(rows), COLUMNS=str(cols))
            mod = load_dnstraf()
            mod.Display.snapshot = grab
            code = mod.main(["--pcap", pcap, "--page", page, "--snapshot", out, "--snapshot-after", "1"]) or 0
        except SystemExit as e:
            code = e.code if isinstance(e.code, int) else 1
        except BaseException:
            traceback.print_exc()
        os._exit(code)
    seen, deadline = b"", time.time() + 60
    while time.time() < deadline:
        try:
            chunk = os.read(fd, 65536)
        except OSError:
            break
        if not chunk:
            break
        seen = (seen + chunk)[-4000:]
    _, status = os.waitpid(pid, 0)
    if os.waitstatus_to_exitcode(status) != 0 or not os.path.exists(out):
        sys.exit("make-screens: dnstraf failed on the %s page:\n%s" % (page, seen.decode("utf-8", "replace")))


def colour(fg, bold):
    return (BRIGHT if bold else VGA)[fg % 8]


def to_svg(data, label):
    cells = data["cells"]
    cols, rows = data["cols"], data["rows"]
    width, height = cols * CW, rows * CH
    out = ['<svg xmlns="http://www.w3.org/2000/svg" xml:space="preserve" viewBox="0 0 %g %d" width="%g" height="%d" '
           'role="img" aria-label=%s>' % (width, height, width, height, quoteattr(label)),
           "<title>%s</title>" % escape(label),
           '<style>text{font-family:"DejaVu Sans Mono","Liberation Mono",Menlo,Consolas,monospace;'
           "font-size:%dpx;white-space:pre}</style>" % FS]
    boxes = {}
    for y, row in enumerate(cells):
        row = row + [[" ", row[-1][1], row[-1][2], False]] * (cols - len(row))   # the last line is one short
        x = 0
        while x < cols:                                      # background runs
            bg, x2 = row[x][2], x
            while x2 < cols and row[x2][2] == bg:
                x2 += 1
            out.append('<rect x="%g" y="%d" width="%g" height="%d" fill="%s"/>' % (x * CW, y * CH, (x2 - x) * CW, CH, VGA[bg % 8]))
            x = x2
        x = 0
        while x < cols:                                      # text runs and box lines
            ch, fg, bg, bold = row[x]
            if ch in BOX:
                cx, cy = x * CW + CW / 2, y * CH + CH / 2
                ends = {"l": "H%g" % (x * CW), "r": "H%g" % ((x + 1) * CW), "u": "V%d" % (y * CH), "d": "V%d" % ((y + 1) * CH)}
                segs = boxes.setdefault(colour(fg, bold), [])
                for e in BOX[ch]:                            # centre of the cell out to each edge it touches
                    segs.append("M%g %g%s" % (cx, cy, ends[e]))
                x += 1
                continue
            x2 = x
            while x2 < cols and row[x2][0] not in BOX and (row[x2][1], row[x2][3]) == (fg, bold):
                x2 += 1
            text = "".join(c[0] for c in row[x:x2])
            lead = len(text) - len(text.lstrip(" "))
            body = text.strip(" ")
            if body:
                out.append('<text x="%g" y="%g" fill="%s" textLength="%g" lengthAdjust="spacingAndGlyphs">%s</text>'
                           % ((x + lead) * CW, y * CH + CH * 0.75, colour(fg, bold), len(body) * CW, escape(body)))
            x = x2
    for col, segs in boxes.items():
        out.append('<path d="%s" stroke="%s" stroke-width="1.5" fill="none"/>' % (" ".join(segs), col))
    out.append("</svg>")
    return "\n".join(out) + "\n"


def main():
    p = argparse.ArgumentParser(description="Draw the website's dnstraf screenshots as SVG.")
    p.add_argument("outdir", nargs="?", default=os.path.join(HERE, "img"))
    p.add_argument("--cols", type=int, default=120)
    p.add_argument("--rows", type=int, default=32)
    args = p.parse_args()
    os.makedirs(args.outdir, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        pcap = os.path.join(tmp, "demo.pcap")
        subprocess.run([sys.executable, "-I", os.path.join(ROOT, "tests", "make-demo-pcap.py"), pcap],
                       check=True, stdout=subprocess.DEVNULL)
        for page, label in PAGES.items():
            js = os.path.join(tmp, page + ".json")
            capture(pcap, page, js, args.cols, args.rows)
            with open(js, encoding="utf-8") as f:
                data = json.load(f)
            svg = os.path.join(args.outdir, page + ".svg")
            with open(svg, "w", encoding="utf-8") as f:
                f.write(to_svg(data, label))
            print("wrote %s (%dx%d)" % (svg, data["cols"], data["rows"]))


if __name__ == "__main__":
    main()
