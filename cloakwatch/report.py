"""The shareable report: one offline page, action items first. All text is escaped and nothing loads from the internet."""
import html
import os

from .findings import AREAS

NAME = os.environ.get("CLOAKWATCH_NAME", "Cloakwatch")
LABEL = {"fix": "Act on this", "review": "Decide", "info": "Good to know"}
STYLE = """
:root{color-scheme:light;--ink:#10231e;--dim:#54675f;--line:#dbe4e0;--bg:#f3f7f5;--fix:#b3261e;--review:#8a5300;--info:#2b6251}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.55 -apple-system,system-ui,sans-serif}
header{background:#0b3d35;color:#fff;padding:44px 24px 40px}header>div,main{max-width:880px;margin:0 auto}
header p{margin:0;color:#b9d8cf}h1{font-size:34px;line-height:1.15;margin:6px 0 10px;letter-spacing:-.015em;text-wrap:balance}
main{padding:28px 24px 80px}h2{font-size:22px;margin:38px 0 12px}
.item{background:#fff;border:1px solid var(--line);border-radius:12px;padding:18px 20px;margin:12px 0;display:grid;grid-template-columns:26px 1fr;gap:4px 12px;break-inside:avoid}
.item input{width:18px;height:18px;margin:4px 0 0;accent-color:#17664a}.item h3{font-size:17px;line-height:1.35;margin:0}.item p{margin:6px 0 0;color:var(--dim)}
.item .todo{color:var(--ink)}.tag{font-size:13px;font-weight:600}.fix{color:var(--fix)}.review{color:var(--review)}.info{color:var(--info)}
details{margin-top:8px;color:var(--dim)}summary{cursor:pointer}code{display:block;font:13px/1.5 ui-monospace,monospace;overflow-wrap:anywhere;color:var(--ink);margin-top:4px}
table{width:100%;border-collapse:collapse;background:#fff;border:1px solid var(--line);border-radius:12px;font-size:14px}td,th{text-align:left;padding:8px 12px;border-top:1px solid var(--line);overflow-wrap:anywhere}th{border:0}
.done{color:var(--info);font-weight:600}@media print{header{background:#fff;color:#000;padding:0 0 12px}header p{color:#333}details{display:none}}
"""
LIMITS = ("What an encrypted file does, or whether it ever ran or sent anything.",
          "Code that is hidden without encryption, or downloaded later.",
          "What an AI agent does while it works, or settings kept inside a single project folder.",
          "Live attacks as they happen. Keep your antivirus and updates on.")


def esc(text):
    return html.escape(str(text))


def next_step(f):
    """Point at the button when there is one, so the report does not hand out homework."""
    if f["members"] or set(f["actions"]) - {"reveal", "ignore"}:
        return "One click in %s takes care of it." % esc(NAME)
    return esc(f["todo"]) if f["level"] != "info" else ""


def card(f):
    names = dict(AREAS)
    more = "".join("<code>%s</code>" % esc(e) for e in f["evidence"])
    more += "".join("<code>%s: %s</code>" % (esc(m["label"]), esc(m.get("done") or m["file"])) for m in f["members"])
    done = f.get("done")
    return ('<div class="item"><input type="checkbox" aria-label="Done"%s><div><span class="tag %s">%s, %s</span><h3>%s</h3><p>%s</p>'
            '<p class="todo">%s</p>%s</div></div>') % (
        " checked" if done else "", f["level"], LABEL[f["level"]], esc(names[f["area"]]), esc(f["title"]), esc(f["what"]),
        '<span class="done">%s</span>' % esc(done) if done else next_step(f),
        "<details><summary>Details</summary>%s</details>" % more if more else "")


def headline(result):
    live = [f for f in result["findings"] if not f["ignored"] and not f.get("done")]
    fix, review = (sum(f["level"] == level for f in live) for level in ("fix", "review"))
    if fix:
        return "%d thing%s to act on, %d to decide" % (fix, "" if fix == 1 else "s", review)
    return "%d thing%s to decide" % (review, "" if review == 1 else "s") if review else "Nothing needs your attention"


def render(result):
    live = [f for f in result["findings"] if not f["ignored"]]
    out = ['<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">'
           '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'">'
           "<title>%s report</title><style>%s</style></head><body>" % (esc(NAME), STYLE),
           "<header><div><p>%s, %s</p><h1>%s</h1><p>%s</p></div></header><main>" % (
               esc(result["scope_name"]), esc(result["at"]), esc(headline(result)),
               esc("%d apps and tools checked on this Mac. This file has not been uploaded anywhere." % len(result["checked"])))]
    if result["notes"]:
        out += ["<p>%s</p>" % esc(n) for n in result["notes"]]
    todo = [f for f in live if f["level"] != "info"]
    if todo:
        out += ["<h2>Action items</h2>"] + [card(f) for f in todo]
    if result["changes"]:
        out += ["<h2>What app updates changed</h2>"] + ["<p>%s</p>" % esc(c) for c in result["changes"]]
    info = [f for f in live if f["level"] == "info"]
    if info:
        out += ["<h2>Good to know</h2>"] + [card(f) for f in info]
    if result.get("exposure"):
        out.append("<h2>What any app can learn about this Mac without asking</h2><p>IDs are masked here. macOS has no switch to hide most of these.</p><table>")
        out += ["<tr><td>%s</td><td>%s</td></tr>" % (esc(e["what"]), esc(e["value"])) for e in result["exposure"]] + ["</table>"]
    if result["checked"]:
        out.append("<h2>Everything checked</h2><table><tr><th>Name</th><th>Version</th><th>Signed by</th><th>Result</th></tr>")
        out += ["<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>" % tuple(esc(c[k]) for k in ("name", "version", "signer", "result"))
                for c in result["checked"]] + ["</table>"]
    out += ["<h2>What this cannot see</h2><ul>"] + ["<li>%s</li>" % esc(x) for x in LIMITS] + ["</ul></main></body></html>\n"]
    return "".join(out)
