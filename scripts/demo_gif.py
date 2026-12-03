#!/usr/bin/env python3
"""Render the README demo GIF from a colored `aurorlinux demo` transcript.

    ./aurorlinux demo --esp -Q --color > /tmp/demo.txt
    python3 scripts/demo_gif.py /tmp/demo.txt docs/demo.gif "aurorlinux demo --esp"

Requires Pillow. Uses sample data only (the `demo` command audits nothing).
"""
import re
import sys

from PIL import Image, ImageDraw, ImageFont

COLS, ROWS = 100, 30
FONT_SIZE = 13
PAD = 14
TITLE_H = 26

BG = (13, 17, 23)
FG = (201, 209, 217)
PALETTE = {
    "30": (13, 17, 23), "31": (255, 99, 99), "32": (86, 211, 100), "33": (240, 196, 25),
    "34": (88, 166, 255), "35": (219, 118, 241), "36": (57, 197, 207), "37": (230, 237, 243),
    "94": (121, 192, 255), "90": (125, 133, 144),
}
DIM = (139, 148, 158)
ANSI = re.compile(r"\x1b\[([0-9;]*)m")


def parse(path):
    raw = open(path, "rb").read().decode("utf-8", "replace")
    raw = raw.replace("\r\n", "\n").replace("\r", "").replace("\x04", "").replace("\x08", "")
    raw = "\n".join(l for l in raw.split("\n") if l.strip() != "^D")
    lines = []
    for line in raw.split("\n"):
        segs, color, bg, pos = [], FG, None, 0
        for m in ANSI.finditer(line):
            if m.start() > pos:
                segs.append((line[pos:m.start()], color, bg))
            codes = [c for c in m.group(1).split(";") if c]
            if not codes or codes == ["0"]:
                color, bg = FG, None
            for c in codes:
                if c == "0":
                    color, bg = FG, None
                elif c in PALETTE:
                    color = PALETTE[c] if not (c == "37" and "0" in codes) else DIM
                elif c == "43":
                    bg = PALETTE["33"]
            pos = m.end()
        segs.append((line[pos:], color, bg))
        lines.append(segs)
    while lines and not "".join(s[0] for s in lines[-1]).strip():
        lines.pop()
    while lines and not "".join(s[0] for s in lines[0]).strip():
        lines.pop(0)
    return lines


def text_of(segs):
    return "".join(s[0] for s in segs)


def main():
    src, out, cmd = sys.argv[1], sys.argv[2], sys.argv[3]
    font = ImageFont.truetype("/System/Library/Fonts/Menlo.ttc", FONT_SIZE)
    cw = font.getlength("M")
    lh = int(FONT_SIZE * 1.35)
    W = int(PAD * 2 + cw * COLS)
    H = TITLE_H + PAD * 2 + lh * ROWS
    lines = parse(src)
    # End on the attack-path summary (the highlight); the full warning list is long.
    for i, segs in enumerate(lines):
        if text_of(segs).strip().startswith(("Advertencias (", "Warnings (")):
            lines = lines[:i]
            break

    def frame(visible, prompt_text, cursor):
        im = Image.new("RGB", (W, H), BG)
        d = ImageDraw.Draw(im)
        d.rectangle([0, 0, W, TITLE_H], fill=(22, 27, 34))
        for i, c in enumerate([(255, 95, 86), (255, 189, 46), (39, 201, 63)]):
            d.ellipse([12 + i * 20, 8, 24 + i * 20, 20], fill=c)
        d.text((W / 2 - font.getlength("AurorLinux — demo") / 2, 6), "AurorLinux — demo", font=font, fill=DIM)
        rows = [[("$ ", PALETTE["32"], None), (prompt_text + ("█" if cursor else ""), FG, None)]] + visible
        rows = rows[-ROWS:]
        y = TITLE_H + PAD
        for segs in rows:
            x = PAD
            for txt, color, bg in segs:
                if not txt:
                    continue
                wpx = font.getlength(txt)
                if bg:
                    d.rectangle([x, y - 1, x + wpx, y + lh - 3], fill=bg)
                d.text((x, y), txt, font=font, fill=color)
                x += wpx
            y += lh
        return im

    frames, durations = [], []
    for i in range(0, len(cmd) + 1):  # typing the command
        frames.append(frame([], cmd[:i], True))
        durations.append(70 if i < len(cmd) else 500)
    shown, pending = [], 0
    for idx, segs in enumerate(lines):  # each line appears in order, Lynis-style pacing
        shown.append(segs)
        t = text_of(segs)
        if t.startswith("[+]"):
            dur = 420
        elif t.strip().startswith("- ") and "[ " in t:
            dur = 140
        elif "=====" in t or "#####" in t:
            dur = 160
        else:
            dur = 45
        # batch fast filler lines into the next frame (smaller GIF, same feel)
        nxt = text_of(lines[idx + 1]) if idx + 1 < len(lines) else ""
        if dur == 45 and idx + 1 < len(lines) and not nxt.startswith("[+]") and pending < 3:
            pending += 1
            continue
        pending = 0
        frames.append(frame(shown, cmd, False))
        durations.append(dur)
    durations[-1] = 6000
    # Fixed palette: theme colors plus 50% blends with the background, so text
    # stays crisp and every status keeps its exact color across frames.
    base = [BG, FG, DIM, (22, 27, 34), (255, 95, 86), (255, 189, 46), (39, 201, 63)] + list(PALETTE.values())
    colors = []
    for c in base:
        if c not in colors:
            colors.append(c)
    for c in list(colors[1:]):
        colors.append(tuple((a + b) // 2 for a, b in zip(c, BG)))
    flat = [v for c in colors for v in c]
    flat += [0] * (768 - len(flat))
    pimg = Image.new("P", (1, 1))
    pimg.putpalette(flat)
    pal = [f.quantize(palette=pimg, dither=Image.Dither.NONE) for f in frames]
    pal[0].save(out, save_all=True, append_images=pal[1:], duration=durations, loop=0, optimize=True, disposal=1)
    print(f"{out}: {len(frames)} frames, {W}x{H}")


if __name__ == "__main__":
    main()
