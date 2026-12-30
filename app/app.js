"use strict";
// Draws the window. All text goes in as text, never as HTML, because app names come from other people's software.
const AREAS = [["apps", "Apps"], ["agents", "AI agents"], ["startup", "Startup items"], ["protection", "Protection"],
  ["packages", "Packages"], ["network", "Home network"], ["malware", "Malware"], ["logs", "Activity logs"]];
const LEVEL = { fix: "Act on this", review: "Decide", info: "Good to know" };
const INTRO = {
  apps: "See what your apps are hiding.",
  agents: "Know what your AI agents can do.",
  startup: "Control what runs without you.",
  protection: "Close the gaps in your Mac's defenses.",
  packages: "Find developer tools with known problems. Names and versions go to OSV.dev.",
  network: "Stop TVs and speakers from tracking you.",
  malware: "Find and remove known threats.",
  logs: "See who used your mic, camera and screen.",
};
const ACTIONS = {
  quit: ["Quit app", "quiet", "Quit this app?", "It will be asked to close normally, so you can save your work.", "Quit app"],
  trash: ["Move to Trash", "danger", "Move this app to the Trash?", "Nothing is deleted for good. You can put it back from History.", "Move to Trash"],
  trash_file: ["Move to Trash", "danger", "Move this file to the Trash?", "Nothing is deleted for good. You can put it back from History.", "Move to Trash"],
  startup_off: ["Turn off", "danger", "Turn this off?", "It stops now and won't start again. If something you use depends on it, that will stop working. You can turn it back on from History.", "Turn off"],
  fix: ["Fix this setting", "solid", "Change this setting?", "Your current settings file is saved first. You can undo this from History.", "Change setting"],
  firewall: ["Turn on", "solid", "Turn on the Mac firewall?", "It blocks unexpected incoming connections. macOS will ask for your password.", "Turn on"],
  dns: ["Block trackers", "solid", "Block known trackers on this Mac?", "This Mac will use AdGuard's free address lookup. AdGuard will see the site names it looks up.", "Block trackers"],
  guard: ["Turn on guard", "solid", "Turn on the Claude Code guard?", "Claude Code will ask you before it opens saved logins, runs code straight from the internet, deletes your home folder and similar steps. Agents you leave running alone may stop and wait there. It catches common risks, not every one.", "Turn on"],
  router: ["Block for the whole house", "solid", "Open your router's page?", "The two addresses to paste are copied for you. Your router will ask for its own password.", "Copy and open"],
  block: ["Block it", "solid", "Block this for every app?", "This Mac will refuse to connect to that company. macOS will ask for your password. If a sign-in stops working, undo it from History.", "Block it"],
  stop: ["Stop it", "danger", "Stop this program?", "It is closed now. Unsaved work in it could be lost.", "Stop it"],
  update: ["Update it", "solid", "Update this now?", "The newest version is installed with its own updater. This can't be undone from here.", "Update"],
  trash_folder: ["Move to Trash", "danger", "Move this to the Trash?", "Nothing is deleted for good. You can put it back from History.", "Move to Trash"],
  filevault: ["Turn on", "solid"], gatekeeper: ["Turn on", "solid"], access: ["Allow access", "solid"],
  reveal: ["Show in Finder", "quiet"], ignore: ["Ignore", "quiet"],
};
const POINTS = {
  protect: [["agents", "Data sharing off"], ["protection", "Trackers blocked"], ["history", "Undo any part"]],
  overview: [["agents", "AI agents"], ["apps", "Apps and startup items"], ["malware", "Malware"]],
  apps: [["apps", "Hidden files"], ["logs", "Device tracking"], ["history", "Changes after updates"]],
  agents: [["protection", "Permissions"], ["startup", "Hooks and add-ons"], ["logs", "Hidden instructions"]],
  startup: [["startup", "Startup items"], ["network", "Programs online now"], ["history", "Turn off, and undo"]],
  protection: [["protection", "Firewall"], ["logs", "Disk encryption"], ["network", "Tracker blocking"]],
  packages: [["packages", "npm and Python tools"], ["apps", "Editor extensions"], ["malware", "Malicious versions"]],
  network: [["network", "Devices at home"], ["logs", "TV and Amazon trackers"], ["protection", "Whole-home blocking"]],
  malware: [["apps", "Apps"], ["packages", "Downloads"], ["startup", "Startup items"]],
  logs: [["agents", "Mic and camera"], ["apps", "Screen recording"], ["malware", "Apple's malware reports"]],
};
const ICONS = {
  overview: "M12 3a9 9 0 1 0 9 9M12 12l6.500-6.500M12 7.500a4.500 4.500 0 1 0 4.500 4.500",
  protect: "M12 3l7.500 3v5.500c0 4.500-3 7.800-7.500 9.500-4.500-1.700-7.500-5-7.500-9.500V6zM8.500 12l2.500 2.500 4.500-5",
  apps: "M4 4h6.500v6.500H4zM13.500 4H20v6.500h-6.500zM4 13.500h6.500V20H4zM13.500 13.500H20V20h-6.500z",
  agents: "M5 9h14v10H5zM12 9V5M12 5h.01M9 13.500v1M15 13.500v1M2.500 13v3M21.500 13v3",
  startup: "M12 3v8M6.500 6.500a8 8 0 1 0 11 0",
  protection: "M12 3l7.500 3v5.500c0 4.500-3 7.800-7.500 9.500-4.500-1.700-7.500-5-7.500-9.500V6z",
  packages: "M12 3l8 4.500v9L12 21l-8-4.500v-9zM4 7.500l8 4.500 8-4.500M12 12v9",
  network: "M4 11l8-7 8 7M6 9.500V20h12V9.500M9.500 15.500a3.500 3.500 0 0 1 5 0M12 18h.01",
  malware: "M8 9a4 4 0 0 1 8 0v6a4 4 0 0 1-8 0zM8 12H3.500M20.500 12H16M8 8L5 5.500M16 8l3-2.500M8 16l-3 2.500M16 16l3 2.500",
  logs: "M6 4h12v16H6zM9 9h6M9 12.500h6M9 16h3.500",
  history: "M4 12a8 8 0 1 0 2.500-5.800M4 4.500v3.500h3.500M12 8v4.500l3 1.800",
};
const STEPS = { full: ["apps", "agents", "startup", "protection", "logs", "malware"], agents: ["apps", "agents"], claude: ["apps", "agents"] };
const STAGE = [[/malware/i, "malware"], [/agent/i, "agents"], [/startup/i, "startup"], [/protection/i, "protection"], [/logs/i, "logs"]];
const $ = id => document.getElementById(id);
let state = { result: null, history: [], alerts: [], watch: "off" }, view = "overview", open = null, busy = null, progress = null, looked = null;

function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k === "on") node.addEventListener("click", v);
    else if (k in node && typeof v !== "string") node[k] = v;
    else node.setAttribute(k, v);
  }
  node.append(...children.filter(c => c !== null && c !== undefined && c !== false));
  return node;
}

const SVG = "http://www.w3.org/2000/svg";
function svg(tag, props, ...children) {
  const node = document.createElementNS(SVG, tag);
  for (const [k, v] of Object.entries(props)) node.setAttribute(k, v);
  node.append(...children);
  return node;
}
const icon = key => svg("svg", { viewBox: "0 0 24 24", "aria-hidden": "true" }, svg("path", { d: ICONS[key] }));
const art = key => el("div", { class: "art" }, el("img", { src: `art/${key === "protect" ? "protection" : key}.webp`, alt: "" }));
// Delay each card a little more than the one before it.
const stagger = nodes => { nodes.forEach((n, i) => n.style.setProperty("--i", Math.min(i, 10))); return nodes; };

// Requests to the engine
let next = 1;
const waiting = new Map();
window.receive = (id, message) => {
  const job = waiting.get(id);
  if (!job) return;
  if (message.event === "result") { waiting.delete(id); job.resolve(message.data); }
  else if (message.event === "error") { waiting.delete(id); job.reject(new Error(message.text)); }
  else if (job.tell) job.tell(message);
};
function engine(cmd, args = {}, tell = null) {
  const id = next++;
  const promise = new Promise((resolve, reject) => waiting.set(id, { resolve, reject, tell }));
  (window.testEngine || window.webkit.messageHandlers.engine).postMessage({ id, cmd, args });
  promise.id = id;
  return promise;
}

let toastTimer;
function toast(text, { bad = false, undo = null } = {}) {
  const box = $("toast");
  box.className = bad ? "on bad" : "on";
  box.replaceChildren(el("span", {}, text), undo ? el("button", { on: () => undoChange(undo) }, "Undo") : "");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { box.className = ""; }, bad ? 9000 : 7000);
}
function ask(title, text, yes) {
  const box = $("ask");
  box.querySelector("h2").textContent = title;
  box.querySelector("p").textContent = text;
  const [no, ok] = box.querySelectorAll("button");
  ok.textContent = yes;
  return new Promise(resolve => {
    no.onclick = () => box.close("no");
    ok.onclick = () => box.close("yes");
    box.onclose = () => resolve(box.returnValue === "yes");
    box.returnValue = "no";
    box.showModal();
  });
}

async function refresh() { state = await engine("status"); draw(); }
async function job(cmd, args, title) {
  if (busy) return;
  const promise = engine(cmd, args, m => { progress = { done: 0, total: 0, ...m, step: (STAGE.find(([test]) => m.event === "stage" && test.test(m.name)) || [])[1] || "apps" }; drawProgress(); });
  busy = { id: promise.id, title, theme: cmd === "sweep" ? (args.scope === "full" ? "overview" : "agents") : cmd, steps: cmd === "sweep" ? STEPS[args.scope] : [] };
  progress = { name: "Starting", done: 0, total: 0, step: "apps" };
  draw();
  try {
    const result = await promise;
    busy = null;
    state.result = result;
    open = null;
    draw();
    await refresh();
  } catch (e) {
    busy = null;
    draw();
    toast(e.message, { bad: true });
  }
}
const sweep = scope => job("sweep", { scope }, { full: "Sweeping your Mac", claude: "Checking Claude", agents: "Checking your AI agents" }[scope]);

let changing = false;
async function change(work) {
  if (changing || busy) return;
  changing = true;
  draw();
  try { return await work(); }
  catch (e) { toast(e.message, { bad: true }); }
  finally { changing = false; draw(); }
}
async function act(finding, action, member = null) {
  const [, , title, text, yes] = ACTIONS[action];
  if (title && !(await ask(title, `${member ? member.label : finding.title}. ${text}`, yes))) return;
  await change(async () => {
    const done = await engine("act", { id: finding.id, action, member: member && member.id });
    await refresh();
    toast(done.text, { undo: done.undo ? state.history[0].n : null });
  });
}
const undoChange = n => change(async () => {
  const done = await engine("undo", { n });
  await refresh();
  toast(done.text);
});
const setWatch = mode => change(async () => {
  state.watch = (await engine("watch", { mode })).watch;
  toast({ off: "Routine is off.", daily: "It will check every day at 9am.", allday: "It will check every hour, and when an app changes." }[state.watch]);
});

const live = area => (state.result ? state.result.findings : []).filter(f => !f.ignored && !f.done && (!area || f.area === area));
const count = (rows, level) => rows.filter(f => f.level === level).length;
const plural = (n, one, many) => `${n} ${n === 1 ? one : many}`;
function areaState(area) {
  if (!state.result || !state.result.areas.includes(area)) return ["none", "Not checked"];
  const fix = count(live(area), "fix"), review = count(live(area), "review");
  if (fix) return ["fix", `${fix} to act on`];
  return review ? ["review", `${review} to decide`] : ["clear", "Clear"];
}

function when(at) {
  const [y, m, d, h, min] = at.split(/\D/).map(Number), then = new Date(y, m - 1, d, h, min), today = new Date();
  const days = Math.round((new Date(today.getFullYear(), today.getMonth(), today.getDate()) - new Date(y, m - 1, d)) / 864e5);
  const day = days === 0 ? "today" : days === 1 ? "yesterday" : then.toLocaleDateString("en-US", { month: "short", day: "numeric" });
  return `${day} at ${then.toLocaleTimeString("en-US", { hour: "numeric", minute: "2-digit" })}`;
}
const list = names => (names.length < 2 ? names.join("") : `${names.slice(0, -1).join(", ")} and ${names[names.length - 1]}`);

function drawNav() {
  const item = (key, label, badge = "", level = "") => el("button", { on: () => go(key), disabled: Boolean(busy), ...(view === key ? { "aria-current": "page" } : {}) },
    icon(key), el("span", {}, label), badge ? el("span", { class: `count ${level}` }, String(badge)) : null);
  $("nav").replaceChildren(item("overview", "Overview"), item("protect", "Protect me", stillOpen().length || "", "fix"),
    ...AREAS.map(([key, label]) => {
      const fix = count(live(key), "fix");  // the same number the overview tile shows
      return item(key, label, fix || count(live(key), "review") || "", fix ? "fix" : "");
    }),
    el("div", { class: "bottom" }), item("history", "History"));
}
function go(where) { view = where; open = null; draw(); $("main").scrollTop = 0; }

// A written step is shown only when macOS leaves no button for it.
const handled = f => f.members.length > 0 || f.actions.some(a => ACTIONS[a] && a !== "reveal" && a !== "ignore");
// Safe to do together: each one can be undone, and nothing is closed or removed.
const TOGETHER = ["block", "firewall", "fix"];
const quick = f => f.actions.find(a => TOGETHER.includes(a));
async function fixAll() {
  const todo = live().filter(f => f.level === "fix" && quick(f));
  if (!(await ask(`Fix ${plural(todo.length, "thing", "things")} now?`, `${todo.map(f => `${ACTIONS[quick(f)][0]}: ${f.title}`).join(". ")}. macOS may ask for your password more than once. You can undo each one from History.`, "Fix now"))) return;
  await change(async () => {
    const failed = [];
    for (const f of todo) {
      try { await engine("act", { id: f.id, action: quick(f), member: null }); } catch (e) { failed.push(e.message); }
    }
    await refresh();
    const done = todo.length - failed.length;
    toast(failed.length ? `${done} fixed, ${failed.length} not. ${failed[0]}` : `${plural(done, "thing", "things")} fixed. Undo any of them from History.`, { bad: failed.length > 0 });
  });
}

function row(f) {
  const shown = open === f.id;
  const status = f.done ? el("span", { class: "level done" }, "Done") : f.ignored ? el("span", { class: "level none" }, "Ignored")
    : el("span", { class: `level ${f.level === "info" ? "none" : f.level}` }, LEVEL[f.level]);
  const box = el("div", { class: "item" }, el("button", { "aria-expanded": String(shown), on: () => { open = shown ? null : f.id; draw(); } }, el("b", {}, f.title), status));
  if (!shown) return box;
  const button = (action, member) => el("button", { class: ACTIONS[action][1], disabled: changing, on: () => act(f, action, member) }, ACTIONS[action][0]);
  box.append(el("div", { class: "detail" }, el("p", { class: "what" }, f.what), f.done ? el("p", { class: "todo" }, f.done) : handled(f) || f.level === "info" ? null : el("p", { class: "todo" }, f.todo),
    f.done || f.ignored ? null : el("div", { class: "row" }, ...f.actions.filter(a => ACTIONS[a]).map(a => button(a))),
    ...f.members.map(m => el("div", { class: "member" }, el("span", {}, m.label), m.done ? el("span", { class: "done" }, "Off") : button("startup_off", m))),
    f.evidence.length ? el("div", { class: "evidence" }, ...f.evidence.map(e => el("div", {}, e))) : null));
  return box;
}

const points = key => el("ul", { class: "points" }, ...POINTS[key].map(([sign, label]) => el("li", {}, icon(sign), label)));
const scan = (label, on) => el("button", { class: "scan", on, disabled: changing }, label);
const small = (label, on) => el("button", { class: "quiet", on }, label);
const openReport = () => engine("report").catch(e => toast(e.message, { bad: true }));
// Before the first check: big artwork, what it does, one round button.
const landing = (key, title, text, button, ...extra) => [el("div", { class: "landing" },
  el("div", { class: "hero" }, el("div", {}, el("h1", {}, title), el("p", {}, text), points(key), ...extra), art(key)),
  el("div", { class: "dock" }, button))];
// Every section opens the same way: a title, one short line and three things it covers.
const header = (key, title, text, buttons) => el("div", { class: "hero compact" },
  el("div", {}, el("h1", {}, title), el("p", {}, text), points(key), el("div", { class: "row" }, ...buttons.filter(Boolean))), art(key));

function overview() {
  const r = state.result;
  if (!r) return landing("overview", "Know what's on your Mac", "One scan for apps, AI agents and malware.", scan("Scan", () => sweep("full")));
  const rows = live(), fix = count(rows, "fix"), top = rows.filter(f => f.level === "fix").slice(0, 3), can = rows.filter(f => f.level === "fix" && quick(f)).length;
  const mode = (key, label) => el("button", { "aria-pressed": String(state.watch === key), disabled: changing, on: () => setWatch(key) }, label);
  return [
    header("overview", fix ? `${plural(fix, "thing needs", "things need")} your attention` : "Your Mac looks good", fix ? "Fix them here in a click." : "Nothing urgent was found.",
      [stillOpen().length ? el("button", { class: "solid", on: () => go("protect") }, "Protect me") : null,
        can ? el("button", { class: stillOpen().length ? "quiet" : "solid", disabled: changing, on: fixAll }, can === fix ? "Fix all" : `Fix ${can} now`) : null,
        el("button", { class: can || stillOpen().length ? "quiet" : "solid", on: () => sweep("full") }, "Scan again"), small("Check Claude", () => sweep("claude"))]),
    ...r.notes.map(n => el("p", { class: "note" }, n)),
    ...(top.length ? [el("div", { class: "first" }, ...stagger(top.map(row)))] : []),
    el("div", { class: "tiles" }, ...stagger(AREAS.map(([key, label]) => {
      const [level, words] = areaState(key);
      return el("button", { class: "tile", on: () => go(key) }, el("img", { src: `art/${key}.webp`, alt: "" }), el("strong", {}, label), el("span", { class: level }, words));
    }))),
    el("div", { class: "routine" }, el("span", {}, "Check automatically"), el("div", { class: "segment" }, mode("off", "Off"), mode("daily", "Daily at 9"), mode("allday", "All day")),
      el("span", { class: "last" }, `Last scan ${when(r.at)}`)),
    ...(state.alerts.length ? [el("h2", {}, "Recent alerts"), ...state.alerts.slice(0, 5).map(a => el("p", {}, `${when(a.at)}: ${a.text.replace(/[*`]/g, "")}`))] : []),
  ];
}
// AI agents only: the guard while it is on, and a look inside something before it is installed.
function guardCard() {
  const g = state.guard;
  if (!g || !g.on) return null;
  const off = () => change(async () => { const done = await engine("guard_off"); await refresh(); toast(done.text); });
  return el("div", { class: "card" }, el("div", { class: "split" }, el("div", {}, el("b", {}, "Claude Code guard is on"),
    el("p", {}, g.today ? `It stepped in ${plural(g.today, "time", "times")} today.` : "It has not needed to step in today.")), el("button", { class: "quiet", disabled: changing, on: off }, "Turn off")),
    ...g.stops.slice(0, 4).map(s => el("div", { class: "member" }, el("span", {}, s.why), el("span", { class: s.did === "deny" ? "fix" : "none" }, `${s.did === "deny" ? "Blocked" : "Asked you"} ${when(s.at)}`))));
}
const lookInside = () => change(async () => { const found = await engine("check"); if (found) looked = found; });
function lookedCard() {
  if (!looked) return null;
  const words = { risk: ["fix", "Don't install this yet"], unread: ["review", "Not fully checked"], clear: ["clear", "No known warning signs"] }[looked.verdict];
  return el("div", { class: "card" }, el("div", { class: "split" }, el("div", {}, el("b", {}, looked.name), el("p", {}, `${plural(looked.files, "file", "files")} read. Nothing was run. It finds common tricks, not every one.`)),
    el("span", { class: `level ${words[0]}` }, words[1])), ...looked.found.map(f => el("div", { class: "member" }, el("span", {}, `${f.file}: ${f.text}`), el("span", { class: f.level === "high" ? "fix" : "none" }, { high: "Risk", unread: "Not read", note: "Note" }[f.level]))));
}
function area(key) {
  const label = AREAS.find(a => a[0] === key)[1], checked = state.result && state.result.areas.includes(key);
  const network = async () => {
    if (await ask("Is this your own network?", "This looks at the devices around you, so only run it at home, not at work or on public Wi-Fi.", "Yes, scan it")) job("network", {}, "Checking your home network");
  };
  const run = { network, malware: () => job("malware", {}, "Checking for malware"), packages: () => job("packages", {}, "Checking your packages"), agents: () => sweep("agents") }[key]
    || (() => sweep("full"));
  const extra = key === "agents" ? [small("Check before you install", lookInside)] : [], cards = key === "agents" ? [guardCard(), lookedCard()].filter(Boolean) : [];
  if (!checked) return [...landing(key, label, INTRO[key], scan("Scan", run), ...(extra.length ? [el("div", { class: "row" }, ...extra)] : [])), ...cards];
  const all = state.result.findings.filter(f => f.area === key), current = all.filter(f => !f.ignored), ignored = all.filter(f => f.ignored);
  return [header(key, label, INTRO[key], [el("button", { class: "solid", on: run }, "Scan again"), ...extra]), ...cards,
    el("div", { class: "first" }, ...(current.length ? stagger(current.map(row)) : [el("p", {}, "All clear.")])),
    ...(ignored.length ? [el("h2", {}, "Ignored"), ...ignored.map(row)] : [])];
}
// Protect me: one button for everything that can safely be switched off or blocked.
const VERDICT = { open: ["fix", "Not protected"], partly: ["review", "Partly protected"], cant: ["none", "Can't block"], allowed: ["none", "Allowed by you"], protected: ["clear", "Protected"] };
const guarded = () => state.protect || { on: false, scanned: false, apps: [], costs: [], pages: [] };
function stillOpen() { return [...new Set(guarded().apps.flatMap(a => a.parts.filter(p => p.state === "open").map(p => p.id)))]; }
async function protectMe(only = null) {
  const p = guarded(), ids = only ? [only.id] : stillOpen(), blocks = ids.some(i => i.startsWith("tracker:")), settings = ids.some(i => i.startsWith("setting:"));
  const text = [settings && "Turns off optional data sharing in your AI tools. Restart them afterwards.",
    blocks && "Blocks the trackers found, for the whole Mac. macOS will ask for your password.",
    settings && p.costs.length && !only && `${p.costs.join(". ")}.`,
    "You can undo any part."].filter(Boolean).join(" ");
  if (!(await ask(only ? `Protect this again?` : "Protect this Mac?", text, "Protect me"))) return;
  await change(async () => {
    const done = await engine("protect", only ? { only: only.id } : {});
    await refresh();
    toast(done.text, { bad: done.problems > 0 });
  });
}
async function allowAgain(app, part) {
  if (!(await ask(`Allow this again?`, `${part.text}. ${part.id.startsWith("tracker:") ? "It is unblocked for every app. macOS will ask for your password." : `${app.name} goes back to its old setting.`}`, "Allow"))) return;
  await change(async () => { const done = await engine("allow", { id: part.id }); await refresh(); toast(done.text); });
}
function protectRow(app) {
  const shown = open === `p-${app.name}`, [level, words] = VERDICT[app.verdict];
  const box = el("div", { class: "item" }, el("button", { "aria-expanded": String(shown), on: () => { open = shown ? null : `p-${app.name}`; draw(); } }, el("b", {}, app.name), el("span", { class: `level ${level}` }, words)));
  if (shown) box.append(el("div", { class: "detail" }, ...app.parts.map(p => el("div", { class: "member" },
    el("span", {}, p.state === "cant" ? p.text : `${p.text}: ${{ open: p.id.startsWith("tracker:") ? "can be reached" : "on", protected: p.id.startsWith("tracker:") ? "blocked" : "off", allowed: "allowed by you" }[p.state]}`),
    !p.fixable ? null : p.state === "protected" ? el("button", { class: "quiet", disabled: changing, on: () => allowAgain(app, p) }, "Allow")
      : el("button", { class: "solid", disabled: changing, on: () => protectMe(p) }, p.id.startsWith("tracker:") ? "Block" : "Turn off")))));
  return box;
}
function protectView() {
  const p = guarded(), n = stillOpen().length;
  if (!p.scanned) return landing("protect", "Use your apps without being tracked", "Scan first, then protect everything with one button.", scan("Scan", () => sweep("full")));
  const page = x => el("div", { class: "member" }, el("span", {}, `${x.name}: ${x.text.toLowerCase()}`), el("button", { class: "quiet", on: () => engine("page", { id: x.id }).catch(e => toast(e.message, { bad: true })) }, "Open"));
  return [header("protect", n ? "Stop the tracking in your apps" : "You're protected", n ? `${plural(n, "thing", "things")} can be turned off or blocked now.` : "Everything we can turn off or block is taken care of.",
    [n ? el("button", { class: "solid", disabled: changing, on: () => protectMe() }, "Protect me") : null, el("button", { class: "quiet", on: () => sweep("full") }, "Scan again")]),
    el("div", { class: "first" }, ...stagger(p.apps.map(protectRow))),
    ...(p.pages.length ? [el("h2", {}, "Only you can change these"), ...p.pages.map(page)] : []),
    el("p", { class: "note" }, "What you type to an AI still goes to the company that runs it. Some browsers can go around the blocking.")];
}
function history() {
  return [el("h1", {}, "History"), el("p", {}, "Every change made from this window. Most can be undone."), state.result ? el("div", { class: "row" }, small("Open last report", openReport)) : "", el("h2", {}, state.history.length ? "Changes" : "No changes yet"),
    ...state.history.map(h => el("div", { class: "member" }, el("span", {}, `${when(h.at)}: ${h.text}`),
      h.undone ? el("span", { class: "none" }, "Undone") : el("button", { class: "quiet", disabled: changing, on: () => undoChange(h.n) }, "Undo")))];
}

function scanning() {
  const stop = () => window.webkit.messageHandlers.engine.postMessage({ id: busy.id, cmd: "stop" });
  return [el("div", { class: "scanning" }, art(busy.theme),
    el("div", {}, el("h1", {}, busy.title), el("p", { id: "step" }),
      el("div", { class: "steps" }, ...busy.steps.map(k => el("span", { "data-step": k }, AREAS.find(a => a[0] === k)[1])))),
    el("div", { class: "meter" }, svg("svg", { viewBox: "0 0 108 108", "aria-hidden": "true" }, svg("circle", { cx: 54, cy: 54, r: 50 }), svg("circle", { cx: 54, cy: 54, r: 50, id: "ring" })),
      el("button", { on: stop }, "Stop")))];
}
function drawProgress() {
  const ring = $("ring");
  if (!ring) return;
  const at = Math.max(0, busy.steps.indexOf(progress.step)), n = busy.steps.length;
  // Reading the apps is most of the work; the later steps share the last fifth.
  const part = progress.event === "stage" ? (n ? 0.8 + 0.2 * at / n : 0.5) : progress.total ? 0.8 * progress.done / progress.total : 0.02;
  ring.style.strokeDashoffset = String(314.2 * (1 - part));
  $("step").textContent = progress.event === "stage" || !progress.total ? progress.name : `${progress.done} of ${progress.total}: ${progress.name}`;
  document.querySelectorAll("[data-step]").forEach((node, i) => { node.className = i < at ? "past" : i === at ? "now" : ""; });
}

let theme = "", scene = "";
function paint(next) {
  if (next === theme) return;
  theme = next;
  const layer = el("i", { class: `t-${next}` });
  $("backdrop").append(layer);
  setTimeout(() => { while (layer.previousSibling) layer.previousSibling.remove(); }, 700);
}
function draw() {
  drawNav();
  paint(busy ? busy.theme : view === "protect" ? "protection" : view);
  // Entrance motion plays when the scene changes, not on every redraw.
  const now = busy ? "busy" : `${view} ${state.result ? state.result.at + state.result.areas.length : ""}`;
  $("main").className = `${busy ? "stage" : ""} ${now === scene ? "" : "enter"}`.trim();
  scene = now;
  $("main").replaceChildren(...(busy ? scanning() : view === "overview" ? overview() : view === "history" ? history() : view === "protect" ? protectView() : area(view)));
  if (busy) drawProgress();
}
draw();
refresh().catch(e => toast(e.message, { bad: true }));
