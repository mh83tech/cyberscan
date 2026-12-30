"""Launch video: assets/launch.mp4 (1920x1080, 30 fps), in CyberScan's look.
Reuses the drawing helpers in make_gif.py. Needs Pillow and ffmpeg: python3 assets/make_launch.py"""
import os
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import make_gif as g  # noqa: E402

HERE = g.HERE
FPS = 30
REPO = "github.com/outsourc-e/cyberscan"
AGENT = "Read SKILL.md at github.com/outsourc-e/cyberscan and secure my Mac"


def ease(t, start, length=0.5):
    return g.ease(t, start, length)


def pop(t, start, length=0.55):
    """Ease out with a small overshoot, for things that land."""
    x = max(0.0, min(1.0, (t - start) / length))
    return 1 + 2.2 * (x - 1) ** 3 + 1.2 * (x - 1) ** 2 if x < 1 else 1.0


def radar(f, cx, cy, r, t, alpha=1.0):
    """The icon's radar, drawn live: rings and a turning lime sweep."""
    d, S = f.d, g.S
    for i, rr in enumerate((r, r * 0.62, r * 0.26)):
        k = ease(t, 0.1 + i * 0.12) * alpha * f.fade
        d.ellipse([(cx - rr) * S, (cy - rr) * S, (cx + rr) * S, (cy + rr) * S], outline=(255, 255, 255, int(60 * k)), width=int(5 * S))
    a = (t * 110) % 360 - 90
    k = ease(t, 0.3) * alpha * f.fade
    d.pieslice([(cx - r) * S, (cy - r) * S, (cx + r) * S, (cy + r) * S], a, a + 58, fill=g.LIME + (int(235 * k),))
    for i in range(1, 9):
        d.pieslice([(cx - r) * S, (cy - r) * S, (cx + r) * S, (cy + r) * S], a - i * 7, a - i * 7 + 7, fill=g.LIME + (int(60 * k * (1 - i / 9)),))
    d.ellipse([(cx - 16) * S, (cy - 16) * S, (cx + 16) * S, (cy + 16) * S], fill=(242, 251, 247, int(255 * k)))


def typed(s, t, start, cps=26):
    n = max(0, int((t - start) * cps))
    return s[:n], n < len(s)


# Scenes take (f, t) and draw on the 960x540 canvas used by make_gif; frames are rendered at 2x = 1920x1080.

def s_hook(f, t):
    f.text(480, 150, "We live in interesting times.", "title", g.DIM, ease(t, 0.2), "ma")
    f.text(480, 236, "A frontier, publicly traded company", "title", k=ease(t, 1.3), anchor="ma")
    f.text(480, 284, "shipped hidden code that fingerprints", "title", k=ease(t, 1.6), anchor="ma")
    f.text(480, 332, "your computer.", "title", g.RED, ease(t, 1.9), "ma")
    f.text(480, 420, "No warning. No permission.", "body", g.DIM, ease(t, 3.0), "ma")


def s_file(f, t):
    g.problem(f, t)


def s_why(f, t):
    f.text(480, 190, "This is why", "title", g.DIM, ease(t, 0.1), "ma")
    k = pop(t, 0.6)
    f.text(480, 240, "open source must win.", "hero", g.LIME, min(1, k), "ma")
    f.text(480, 360, "You should be able to see what runs on your own machine.", "body", k=ease(t, 1.6), anchor="ma")


def s_brand(f, t):
    radar(f, 480, 175, 95, t)
    f.text(480, 300, "CyberScan", "hero", k=ease(t, 0.6), anchor="ma")
    f.text(480, 384, "See what your apps are hiding. Stop the tracking in one press.", "body", g.DIM, ease(t, 1.0), "ma")


def s_three(f, t):
    items = (("Scan every app", "for hidden, encrypted and tracking code"),
             ("Secure your Mac", "firewall, AI tool data sharing, trackers blocked"),
             ("Watch your network", "TVs and speakers that report on you"))
    for i, (head, sub) in enumerate(items):
        k = ease(t, 0.2 + i * 0.5)
        x = 80 + i * 280
        f.box(x, 150 + (1 - k) * 20, 250, 220, k=k, r=18)
        f.text(x + 24, 180 + (1 - k) * 20, "0%d" % (i + 1), "pill", g.LIME, k)
        f.text(x + 24, 222 + (1 - k) * 20, head, "bold", k=k)
        for j, line in enumerate(wrap(sub, 26)):
            f.text(x + 24, 262 + j * 26 + (1 - k) * 20, line, "small", g.DIM, k)
    f.text(480, 430, "All on your Mac. Nothing uploaded.", "bold", g.LIME, ease(t, 2.2), "ma")


def wrap(s, n):
    out, line = [], ""
    for w in s.split():
        if len(line) + len(w) + 1 > n:
            out.append(line)
            line = w
        else:
            line = (line + " " + w).strip()
    return out + [line]


def s_scan(f, t):
    g.scan(f, t)


def s_shield(f, t):
    g.shield(f, t)


def s_agents(f, t):
    g.control(f, t)


def s_agent(f, t):
    f.text(480, 110, "Or just tell your agent.", "title", k=ease(t, 0.1), anchor="ma")
    k = ease(t, 0.5)
    f.box(110, 190, 740, 150, (0, 0, 0), 120, k, 16, (255, 255, 255))
    f.text(140, 214, "Claude Code  ·  Codex  ·  Cursor", "small", g.DIM, k)
    shown, typing = typed(AGENT, t, 1.0)
    cut = AGENT.index(" and ") + 1
    cursor = "" if (not typing and int(t * 2) % 2) else "_"
    if len(shown) > cut:
        f.text(140, 258, "> " + shown[:cut], "mono", g.INK, k)
        f.text(158, 290, shown[cut:] + cursor, "mono", g.INK, k)
    elif shown:
        f.text(140, 258, "> " + shown + cursor, "mono", g.INK, k)
    f.text(480, 384, "It scans, explains what it finds in plain words,", "body", g.DIM, ease(t, 3.6), "ma")
    f.text(480, 414, "and asks you before it changes anything.", "body", g.DIM, ease(t, 3.8), "ma")


def s_end(f, t):
    radar(f, 480, 140, 70, t + 3)
    f.text(480, 236, "CyberScan", "hero", k=ease(t, 0.2), anchor="ma")
    f.text(480, 318, "Free. Open source. Notarized by Apple.", "body", g.DIM, ease(t, 0.5), "ma")
    kb = ease(t, 0.9)
    w = 500
    f.box(480 - w / 2, 366, w, 60, g.LIME, 255, kb, 30)
    f.text(480, 382, REPO, "bold", g.DARK, kb, "ma")
    f.text(480, 470, "It cannot catch everything. Keep your Mac updated.", "small", g.DIM, ease(t, 1.6), "ma")


SCENES = ((s_hook, 4.6), (s_file, 5.0), (s_why, 3.6), (s_brand, 3.4), (s_three, 4.4), (s_scan, 4.8), (s_shield, 5.4), (s_agents, 4.2),
          (s_agent, 6.0), (s_end, 5.0))


def frames(tmp):
    n = 0
    for draw, seconds in SCENES:
        for i in range(int(seconds * FPS)):
            t = i / FPS
            fade_in = ease(t, 0, 0.3) if draw is not s_hook else 1.0
            fade_out = 1 - ease(t, seconds - 0.35, 0.35) if draw is not s_end else 1.0
            f = g.Frame(min(fade_in, fade_out))
            draw(f, t)
            f.im.alpha_composite(f.ov)
            f.im.convert("RGB").save("%s/%05d.png" % (tmp, n))
            n += 1
    return n


def main():
    with tempfile.TemporaryDirectory() as tmp:
        n = frames(tmp)
        src = ["ffmpeg", "-y", "-loglevel", "error", "-framerate", str(FPS), "-i", tmp + "/%05d.png"]
        wide = os.path.join(HERE, "launch.mp4")
        enc = ["-c:v", "libx264", "-preset", "slow", "-pix_fmt", "yuv420p", "-crf", "18", "-movflags", "+faststart"]
        subprocess.run(src + enc + [wide], check=True)
        print(n, "frames,", round(n / FPS, 1), "s,", os.path.getsize(wide) // 1024, "KB")


if __name__ == "__main__":
    main()
