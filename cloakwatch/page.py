"""Turn the text report into one offline web page. Everything is escaped; nothing is loaded from the internet."""
import html
import re

STYLE = """
:root{color-scheme:light dark;--bg:#f6f7f9;--card:#fff;--ink:#14181f;--dim:#5b6472;--line:#dfe3e8;--red:#c62f2f;--green:#1d7f3b;--amber:#9a6200;--code:#eef1f4}
@media(prefers-color-scheme:dark){:root{--bg:#0d1117;--card:#161b22;--ink:#f0f6fc;--dim:#9aa4b0;--line:#30363d;--red:#ff7b7b;--green:#4cc766;--amber:#e3b341;--code:#21262d}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.55 -apple-system,system-ui,sans-serif}
main{max-width:920px;margin:0 auto;padding:40px 20px 80px}h1{font-size:32px;margin:0 0 4px}h2{font-size:21px;margin:0 0 10px}h3{font-size:17px;margin:20px 0 6px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin:24px 0}
.stat,section{background:var(--card);border:1px solid var(--line);border-radius:12px}.stat{padding:16px}.stat b{display:block;font-size:30px;line-height:1.2}
.stat span{color:var(--dim);font-size:14px}.bad b{color:var(--red)}.warn b{color:var(--amber)}.good b{color:var(--green)}
section{padding:22px 24px;margin:14px 0}ul{padding-left:20px;margin:8px 0}li{margin:6px 0}p{margin:8px 0}
code{background:var(--code);border-radius:5px;padding:1px 5px;font:13px ui-monospace,monospace;overflow-wrap:anywhere}a{color:inherit}.dim{color:var(--dim)}
"""


def inline(text):
    parts = re.split(r"(`[^`]*`)", text)
    for i, part in enumerate(parts):
        safe = html.escape(part)
        if i % 2:
            parts[i] = "<code>%s</code>" % safe[1:-1]
        else:
            safe = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", safe)
            parts[i] = re.sub(r"\[([^\]]+)\]\((https://[^)\s]+)\)", r'<a href="\2" rel="noreferrer">\1</a>', safe)
    return "".join(parts)


def body(text):
    out, in_list, in_section = [], False, False
    for line in text.splitlines():
        item = re.match(r"\s*- (.*)", line)
        if in_list and not item:
            out.append("</ul>")
            in_list = False
        if item:
            if not in_list:
                out.append("<ul>")
                in_list = True
            out.append("<li>%s</li>" % inline(item.group(1)))
        elif line.startswith("### "):
            out.append("<h3>%s</h3>" % inline(line[4:]))
        elif line.startswith("## "):
            out.append(("</section>" if in_section else "") + "<section><h2>%s</h2>" % inline(line[3:]))
            in_section = True
        elif line.startswith("# "):
            out.append("<h1>%s</h1>" % inline(line[2:]))
        elif line.strip():
            out.append("<p>%s</p>" % inline(line))
    return "\n".join(out) + ("</ul>" if in_list else "") + ("</section>" if in_section else "")


def render(text, stats):
    """stats: list of (number, label, is this a problem when above zero)."""
    cards = "".join('<div class="stat %s"><b>%d</b><span>%s</span></div>' % (
        "" if kind == "info" else "good" if not n else kind, n, html.escape(label)) for n, label, kind in stats)
    first, _, rest = text.partition("\n## ")
    return ('<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">'
            '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'">'
            "<title>Cloakwatch report</title><style>%s</style></head><body><main>%s<div class=\"cards\">%s</div>%s</main></body></html>\n"
            % (STYLE, body(first), cards, body("## " + rest) if rest else ""))
