"""Draw assets/how-it-works.gif and .mp4 in CyberScan's own look, from the app's icon and screens in this repo.
Needs Pillow and ffmpeg: python3 assets/make_gif.py"""
import os
import subprocess
import tempfile

from PIL import Image, ImageDraw, ImageFilter, ImageFont

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
W, H, S, FPS = 960, 540, 2, 15
INK, DIM, LIME, RED, DARK = (242, 251, 247), (176, 214, 202), (214, 243, 106), (255, 122, 107), (8, 40, 34)
TOP, BOTTOM, GLOW = (24, 118, 94), (5, 30, 27), (60, 190, 150)


def font(size, bold=False):
    f = ImageFont.truetype("/System/Library/Fonts/SFNS.ttf", size * S)
    try:
        f.set_variation_by_name("Bold" if bold else "Regular")
    except (OSError, ValueError):
        pass
    return f


F = {"hero": font(56, True), "title": font(36, True), "body": font(21), "bold": font(21, True), "small": font(16), "pill": font(16, True),
     "mono": font(17)}


def ease(t, start, length=0.5):
    x = max(0.0, min(1.0, (t - start) / length))
    return 1 - (1 - x) ** 3


def background():
    size = (W * S, H * S)
    mask = Image.linear_gradient("L").resize(size)
    bg = Image.composite(Image.new("RGB", size, BOTTOM), Image.new("RGB", size, TOP), mask)
    glow = Image.new("L", size, 0)
    ImageDraw.Draw(glow).ellipse([560 * S, -260 * S, 1220 * S, 300 * S], 110)
    glow = glow.filter(ImageFilter.GaussianBlur(150 * S))
    bg = Image.composite(Image.new("RGB", size, GLOW), bg, glow)
    return bg.convert("RGBA")


def window(name, width):
    """A screen of the app as a rounded window with a soft shadow, ready to paste."""
    im = Image.open(os.path.join(HERE, "screens", name + ".webp")).convert("RGBA")
    h = round(im.height * width / im.width)
    im = im.resize((width * S, h * S), Image.LANCZOS)
    mask = Image.new("L", im.size, 0)
    ImageDraw.Draw(mask).rounded_rectangle([0, 0, im.width - 1, im.height - 1], 14 * S, 255)
    im.putalpha(mask)
    pad = 30 * S
    size = (im.width + 2 * pad, im.height + 2 * pad)
    shadow = Image.new("L", size, 0)
    ImageDraw.Draw(shadow).rounded_rectangle([pad, pad + 10 * S, pad + im.width, pad + im.height + 10 * S], 14 * S, 150)
    out = Image.new("RGBA", size, (0, 0, 0, 0))
    out.putalpha(shadow.filter(ImageFilter.GaussianBlur(14 * S)))
    out.alpha_composite(im, (pad, pad))
    return out, pad // S


def icon(size):
    im = Image.open(os.path.join(ROOT, "app", "icon.png")).convert("RGBA")
    im = im.crop(im.getchannel("A").getbbox())
    return im.resize((size * S, size * S), Image.LANCZOS)


BG = background()
SHOT = 590
WINDOWS = {n: window(n, SHOT) for n in ("start", "overview", "shield", "shield-on", "agents")}
ICON, ICON_SMALL = icon(120), icon(84)


class Frame:
    def __init__(self, fade):
        self.im = BG.copy()
        self.ov = Image.new("RGBA", self.im.size, (0, 0, 0, 0))
        self.d = ImageDraw.Draw(self.ov)
        self.fade = fade

    def text(self, x, y, s, f="body", color=INK, k=1.0, anchor="la"):
        k *= self.fade
        if k > 0.02:
            self.d.text((x * S, (y + (1 - k) * 10) * S), s, font=F[f], fill=color + (int(255 * k),), anchor=anchor)

    def box(self, x, y, w, h, fill=(255, 255, 255), alpha=26, k=1.0, r=10, line=None):
        k *= self.fade
        if k > 0.02:
            self.d.rounded_rectangle([x * S, y * S, (x + w) * S, (y + h) * S], r * S, fill + (int(alpha * k),),
                                     None if line is None else line + (int(255 * k),), 2 * S)

    def pill(self, x, y, s, k=1.0):
        w = self.d.textlength(s, font=F["pill"]) / S + 28
        self.box(x, y, w, 30, LIME, 255, k, 15)
        self.text(x + 14, y + 6, s, "pill", DARK, k)

    def paste(self, im, x, y, k=1.0):
        k *= self.fade
        if k > 0.02:
            if k < 0.99:
                im = im.copy()
                im.putalpha(im.getchannel("A").point(lambda v: int(v * k)))
            self.im.alpha_composite(im, (int(x * S), int(y * S)))

    def screen(self, name, t, start, x=330):
        im, pad = WINDOWS[name]
        k = ease(t, start, 0.6)
        self.paste(im, x - pad + (1 - k) * 30, (H - im.height / S) / 2 + 2, k)

    def done(self):
        self.im.alpha_composite(self.ov)
        return self.im.convert("RGB").resize((W, H), Image.LANCZOS)


def intro(f, t):
    t += 2.0  # the first frame is the title card, already drawn: it is what shows before the GIF plays
    k = ease(t, 0.1, 0.7)
    f.paste(ICON, 480 - 60, 70 + (1 - k) * 16, k)
    f.text(480, 222, "CyberScan", "hero", k=ease(t, 0.5), anchor="ma")
    f.text(480, 306, "See what your apps are hiding.", "body", DIM, ease(t, 0.9), "ma")
    f.text(480, 340, "Stop the tracking in one press.", "bold", LIME, ease(t, 1.2), "ma")
    f.text(480, 440, "Free and open source  ·  for your Mac and your AI agents", "small", DIM, ease(t, 1.6), "ma")


def problem(f, t):
    f.text(60, 70, "An app you trust", "title", k=ease(t, 0))
    f.text(60, 114, "updates itself.", "title", k=ease(t, 0.1))
    f.text(60, 190, "Still signed. Not known malware.", "body", DIM, ease(t, 0.5))
    f.text(60, 222, "But this time it adds a file", "body", k=ease(t, 1.9))
    f.text(60, 254, "nobody can open.", "bold", RED, ease(t, 1.9))
    f.text(60, 330, "CyberScan opens every app and", "body", k=ease(t, 3.0))
    f.text(60, 362, "tells you what changed.", "bold", LIME, ease(t, 3.0))
    f.box(520, 110, 380, 320, k=ease(t, 0.2), r=14)
    f.text(544, 132, "Trusted app", "bold", k=ease(t, 0.3))
    f.text(876, 135, "signed", "small", LIME, ease(t, 0.3), "ra")
    for i, name in enumerate(("main.js", "icon.png", "fonts.woff2")):
        f.box(544, 176 + i * 56, 332, 44, (255, 255, 255), 22, ease(t, 0.4 + i * 0.12), 8)
        f.text(562, 188 + i * 56, name, "mono", DIM, ease(t, 0.4 + i * 0.12))
    k = ease(t, 1.5)
    f.box(544, 344 + (1 - k) * 30, 332, 44, RED, 60, k, 8, RED)
    f.text(562, 356 + (1 - k) * 30, "????????.bin", "mono", RED, k)


def scan(f, t):
    f.pill(50, 120, "1  Scan", ease(t, 0))
    f.text(50, 170, "One scan.", "title", k=ease(t, 0.1))
    for i, line in enumerate(("Apps, AI agents, startup", "items, malware and your", "Mac's own protections.")):
        f.text(50, 230 + i * 30, line, "body", DIM, ease(t, 0.3 + i * 0.08))
    f.text(50, 340, "Plain words. Most", "bold", k=ease(t, 2.2))
    f.text(50, 370, "important first.", "bold", k=ease(t, 2.2))
    f.screen("start", t, 0.2)
    if t > 2.0:
        f.screen("overview", t, 2.0)


def shield(f, t):
    f.pill(50, 110, "2  Shield", ease(t, 0))
    f.text(50, 160, "One press.", "title", k=ease(t, 0.1))
    for i, line in enumerate(("Turns off data sharing", "in your AI tools, blocks", "the trackers in your apps,", "turns on the firewall.")):
        f.text(50, 220 + i * 30, line, "body", DIM, ease(t, 0.3 + i * 0.08))
    f.text(50, 360, "macOS asks for your", "small", DIM, ease(t, 0.9))
    f.text(50, 382, "password once.", "small", DIM, ease(t, 0.9))
    f.screen("shield", t, 0.2)
    if t > 2.6:
        f.screen("shield-on", t, 2.6)


def control(f, t):
    f.pill(50, 120, "3  Stay in control", ease(t, 0))
    f.text(50, 170, "Undo any part.", "title", k=ease(t, 0.1))
    for i, line in enumerate(("Every change is in History.", "See what your AI agents", "may do, and guard them.")):
        f.text(50, 230 + i * 30, line, "body", DIM, ease(t, 0.3 + i * 0.1))
    f.text(50, 350, "Checks again every day.", "bold", LIME, ease(t, 1.4))
    f.screen("agents", t, 0.2)


def finish(f, t):
    k = ease(t, 0.1, 0.6)
    f.paste(ICON_SMALL, 480 - 42, 80 + (1 - k) * 12, k)
    f.text(480, 190, "CyberScan", "hero", k=ease(t, 0.3), anchor="ma")
    f.text(480, 272, "Runs on your Mac. Uploads nothing. Free and open source.", "body", DIM, ease(t, 0.6), "ma")
    kb = ease(t, 1.0)
    f.box(480 - 120, 320, 240, 52, LIME, 255, kb, 26)
    f.text(480, 334, "Download for Mac", "bold", DARK, kb, "ma")
    f.text(480, 410, "It cannot catch everything. Keep your Mac updated.", "small", DIM, ease(t, 1.5), "ma")


def main():
    with tempfile.TemporaryDirectory() as tmp:
        n = 0
        for draw, seconds in ((intro, 3.2), (problem, 5.0), (scan, 4.8), (shield, 5.4), (control, 4.2), (finish, 4.0)):
            for i in range(int(seconds * FPS)):
                t = i / FPS
                f = Frame(1 - ease(t, seconds - 0.35, 0.35) if draw is not finish else 1.0)
                draw(f, t)
                f.done().save("%s/%04d.png" % (tmp, n))
                n += 1
        out = os.path.join(HERE, "how-it-works")
        src = ["ffmpeg", "-y", "-loglevel", "error", "-framerate", str(FPS), "-i", tmp + "/%04d.png"]
        subprocess.run(src + ["-vf", "scale=800:-1:flags=lanczos,split[a][b];[a]palettegen=max_colors=160:stats_mode=full[p];"
                              "[b][p]paletteuse=dither=bayer:bayer_scale=5:diff_mode=rectangle",
                              out + ".gif"], check=True)
        subprocess.run(src + ["-c:v", "libx264", "-pix_fmt", "yuv420p", "-crf", "18", "-movflags", "+faststart", out + ".mp4"], check=True)
        print(n, "frames", os.path.getsize(out + ".gif") // 1024, "KB gif", os.path.getsize(out + ".mp4") // 1024, "KB mp4")


if __name__ == "__main__":
    main()
