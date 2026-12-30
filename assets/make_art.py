"""Turn artwork drawn on black into small see-through images for the window: python3 assets/make_art.py SOURCE_DIR (needs Pillow)"""
import os
import sys

from PIL import Image, ImageChops, ImageMath

OUT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "app", "art")
NAMES = ("overview", "apps", "agents", "startup", "protection", "network", "malware", "logs", "packages")
SIZE = 720


def cut_out(im):
    """Black becomes transparent; glass stays partly see-through. Colour is divided back out so edges do not go dark."""
    r, g, b = im.convert("RGB").resize((SIZE, SIZE), Image.LANCZOS).split()
    peak = ImageChops.lighter(ImageChops.lighter(r, g), b)
    alpha = peak.point(lambda v: 0 if v < 10 else min(255, int((v - 10) * 2.6)))

    def restore(channel):
        return ImageMath.lambda_eval(lambda x: x["convert"](x["min"](x["c"] * 255 / x["max"](x["a"], 1), 255), "L"), c=channel, a=alpha)
    return Image.merge("RGBA", (restore(r), restore(g), restore(b), alpha))


os.makedirs(OUT, exist_ok=True)
for name in NAMES:
    path = os.path.join(OUT, name + ".webp")
    cut_out(Image.open(os.path.join(sys.argv[1], "sweep-%s.png" % name))).save(path, "WEBP", quality=86, method=6)
    print(name, os.path.getsize(path) // 1024, "KB")
