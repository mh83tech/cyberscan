"""Draw assets/how-it-works.gif. Needs Pillow and ffmpeg: python3 assets/make_gif.py"""
import os
import subprocess
import tempfile

from PIL import Image, ImageDraw, ImageFont

W, H, S, FPS = 960, 540, 2, 20
BG, INK, DIM, LINE, CARD = "#0d1117", "#f0f6fc", "#8b949e", "#30363d", "#161b22"
RED, GREEN, AMBER, BLUE = "#ff6b6b", "#3fb950", "#e3b341", "#58a6ff"
HERE = os.path.dirname(os.path.abspath(__file__))


def font(size, bold=False, mono=False):
    f = ImageFont.truetype("/System/Library/Fonts/%s.ttf" % ("SFNSMono" if mono else "SFNS"), size * S)
    try:
        f.set_variation_by_name("Bold" if bold else "Regular")
    except (OSError, ValueError):
        pass
    return f


F = {k: font(*v) for k, v in {"title": (32, True), "body": (20,), "bold": (20, True), "small": (16,), "sbold": (16, True),
                              "mono": (17, False, True), "huge": (46, True)}.items()}


def ease(t, start, length=0.45):
    x = max(0.0, min(1.0, (t - start) / length))
    return 1 - (1 - x) ** 3


def mix(a, b, k):
    pa, pb = [[int(c[i:i + 2], 16) for i in (1, 3, 5)] for c in (a, b)]
    return "#%02x%02x%02x" % tuple(round(x + (y - x) * k) for x, y in zip(pa, pb))


class Frame:
    def __init__(self):
        self.im = Image.new("RGB", (W * S, H * S), BG)
        self.d = ImageDraw.Draw(self.im)

    def text(self, x, y, s, f="body", color=INK, k=1.0, anchor="la", bg=BG):
        if k > 0.02:
            self.d.text((x * S, (y + (1 - k) * 10) * S), s, font=F[f], fill=mix(bg, color, k), anchor=anchor)

    def box(self, x, y, w, h, fill=CARD, line=LINE, k=1.0, r=12, width=2):
        if k > 0.02:
            self.d.rounded_rectangle([x * S, y * S, (x + w) * S, (y + h) * S], r * S, mix(BG, fill, k), mix(BG, line, k),
                                     width * S)

    def line(self, x1, y1, x2, y2, color, width=3):
        self.d.line([x1 * S, y1 * S, x2 * S, y2 * S], fill=color, width=width * S)

    def dot(self, x, y, r, color):
        self.d.ellipse([(x - r) * S, (y - r) * S, (x + r) * S, (y + r) * S], fill=color)


def problem(f, t):
    f.text(60, 50, "An app you trust updates itself.", "title", k=ease(t, 0))
    f.box(60, 130, 400, 330, k=ease(t, 0.2))
    f.text(84, 150, "Trusted app", "bold", k=ease(t, 0.3), bg=CARD)
    f.text(436, 153, "signed", "small", GREEN, ease(t, 0.3), "ra", CARD)
    for i, name in enumerate(("main.js", "icon.png", "fonts.woff2")):
        f.box(84, 195 + i * 58, 352, 46, "#21262d", k=ease(t, 0.4 + i * 0.12), r=8)
        f.text(102, 208 + i * 58, name, "mono", DIM, ease(t, 0.4 + i * 0.12), bg="#21262d")
    k = ease(t, 1.5)
    f.box(84, 369 + (1 - k) * 30, 352, 46, "#3d1f24", RED, k, 8)
    f.text(102, 382 + (1 - k) * 30, "????????.bin", "mono", RED, k, bg="#3d1f24")
    f.text(500, 200, "This time it adds a file", "body", k=ease(t, 1.7))
    f.text(500, 230, "nobody can open.", "bold", RED, ease(t, 1.7))
    f.text(500, 300, "Still signed. Not known malware.", "body", DIM, ease(t, 2.5))
    f.text(500, 330, "Easy to miss.", "body", DIM, ease(t, 2.5))


def scan(f, t):
    f.text(60, 50, "Cloakwatch checks what changed.", "title", k=ease(t, 0))
    f.text(60, 96, "Every day at 9am. Then it exits.", "body", DIM, ease(t, 0.2))
    rows = [("main.js", "readable"), ("icon.png", "real image"), ("fonts.woff2", "real font"), ("????????.bin", "encrypted, no label")]
    beam = 150 + 280 * max(0.0, min(1.0, (t - 0.6) / 2.2))
    for i, (name, verdict) in enumerate(rows):
        y, bad = 150 + i * 70, i == 3
        seen = beam > y + 40 or t > 2.8
        color = (RED if bad else GREEN) if seen else LINE
        f.box(60, y, 840, 56, "#3d1f24" if bad and seen else CARD, color, ease(t, 0.1), 10)
        fill = "#3d1f24" if bad and seen else CARD
        f.text(84, y + 17, name, "mono", RED if bad and seen else INK, ease(t, 0.1), bg=fill)
        if seen:
            f.text(876, y + 16, verdict, "bold", color, anchor="ra", bg=fill)
    if 0.6 < t < 2.8:
        f.line(48, beam, 912, beam, BLUE, 3)
    f.text(60, 456, "You get one alert, in plain English. No list of names needed.", "body", k=ease(t, 3.0))


def layers(f, t):
    f.text(60, 40, "Then each layer covers a different attack.", "title", k=ease(t, 0))
    f.text(76, 98, "ATTACK", "sbold", DIM, ease(t, 0.2))
    f.text(560, 98, "WHO CATCHES IT", "sbold", DIM, ease(t, 0.2))
    rows = [("Hidden code in an update", "Cloakwatch", "alerts you", AMBER),
            ("Unknown app sends data out", "LuLu", "asks first, can block", GREEN),
            ("Program adds itself to startup", "BlockBlock", "asks first, can block", GREEN),
            ("Mic or camera turns on", "OverSight", "alerts you", AMBER),
            ("Unwanted incoming connection", "Mac firewall", "blocks", GREEN)]
    for i, (attack, tool, action, color) in enumerate(rows):
        y, start = 126 + i * 68, 0.4 + i * 0.75
        f.box(60, y, 370, 54, "#2a1a1e", "#5c2b31", ease(t, start), 10)
        f.text(80, y + 16, attack, "body", k=ease(t, start), bg="#2a1a1e")
        k = ease(t, start + 0.15, 0.4)
        if k > 0.02:
            f.line(430, y + 27, 430 + 114 * k, y + 27, RED, 3)
            f.dot(430 + 114 * k, y + 27, 6, RED)
        k = ease(t, start + 0.45)
        f.box(544, y, 356, 54, CARD, color, k, 10)
        f.text(564, y + 16, tool, "bold", k=k, bg=CARD)
        f.text(882, y + 18, action, "small", color, k, "ra", CARD)
    f.text(60, 478, "All free and open source, except Apple's firewall. Does not replace CrowdStrike or antivirus.", "small", DIM, ease(t, 4.3))


def house(f, t):
    f.text(60, 40, "It checks your home network too.", "title", k=ease(t, 0))
    f.text(60, 86, "TVs, Rokus and Amazon devices can report on you.", "body", DIM, ease(t, 0.2))
    blocked = t > 3.2
    f.box(420, 170, 150, 220, CARD, GREEN if blocked else LINE, ease(t, 0.3))
    f.text(495, 255, "Router", "bold", k=ease(t, 0.3), anchor="ma", bg=CARD)
    if blocked:
        f.text(495, 285, "filter on", "small", GREEN, ease(t, 3.2), "ma", CARD)
    for i, (name, dest) in enumerate((("Smart TV", "what you watch"), ("Roku", "usage logs"), ("Echo, Fire TV", "device metrics"))):
        y, start = 150 + i * 90, 0.5 + i * 0.3
        f.box(60, y, 230, 58, CARD, LINE, ease(t, start), 10)
        f.text(82, y + 17, name, "body", k=ease(t, start), bg=CARD)
        k = ease(t, start + 0.8, 0.6)
        if k > 0.02:
            f.line(290, y + 29, 290 + 130 * k, y + 29, RED, 3)
        if not blocked and k > 0.98:
            k2 = ease(t, start + 1.4, 0.5)
            f.line(570, y + 29, 570 + 100 * k2, y + 29, RED, 3)
        color = GREEN if blocked else RED
        f.box(670, y, 230, 58, CARD if blocked else "#3d1f24", color, ease(t, start + 1.5), 10)
        f.text(690, y + 17, "blocked" if blocked else dest, "body", color, ease(t, start + 1.5), bg=CARD if blocked else "#3d1f24")
    f.text(60, 450, "It finds open trackers and shows you the router setting to block them.", "body", k=ease(t, 3.5))
    f.text(60, 482, "Blocks known trackers, not every one.", "small", DIM, ease(t, 3.8))


def finish(f, t):
    f.text(480, 110, "Cloakwatch", "huge", k=ease(t, 0), anchor="ma")
    f.text(480, 178, "See what your apps are hiding.", "body", DIM, ease(t, 0.2), "ma")
    f.box(290, 240, 380, 64, "#1f6f33", GREEN, ease(t, 0.5), 12)
    f.text(480, 259, "Start Cloakwatch", "bold", k=ease(t, 0.5), anchor="ma", bg="#1f6f33")
    f.text(480, 336, "One click. One yes. You approve each tool with macOS.", "body", k=ease(t, 0.9), anchor="ma")
    f.text(480, 400, "Runs on your Mac. Uploads nothing. One command to undo.", "body", DIM, ease(t, 1.2), "ma")
    f.text(480, 452, "It cannot catch everything. Keep your antivirus.", "small", DIM, ease(t, 1.5), "ma")


def main():
    with tempfile.TemporaryDirectory() as tmp:
        n = 0
        for draw, seconds in ((problem, 4.6), (scan, 5.0), (layers, 7.6), (house, 6.4), (finish, 4.4)):
            for i in range(int(seconds * FPS)):
                f = Frame()
                draw(f, i / FPS)
                f.im.resize((W, H), Image.LANCZOS).save("%s/%04d.png" % (tmp, n))
                n += 1
        out = os.path.join(HERE, "how-it-works")
        src = ["ffmpeg", "-y", "-loglevel", "error", "-framerate", str(FPS), "-i", tmp + "/%04d.png"]
        subprocess.run(src + ["-vf", "split[a][b];[a]palettegen=max_colors=128[p];[b][p]paletteuse=dither=none:diff_mode=rectangle",
                              out + ".gif"], check=True)
        subprocess.run(src + ["-c:v", "libx264", "-pix_fmt", "yuv420p", "-crf", "18", "-movflags", "+faststart", out + ".mp4"], check=True)
        print(n, "frames", os.path.getsize(out + ".gif") // 1024, "KB gif", os.path.getsize(out + ".mp4") // 1024, "KB mp4")


if __name__ == "__main__":
    main()
