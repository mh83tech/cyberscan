"use strict";
// Draws the window. All text goes in as text, never as HTML, because app names come from other people's software.
const AREAS = [["apps", "Apps"], ["agents", "AI agents"], ["startup", "Startup items"], ["protection", "Protection"],
  ["network", "Home network"], ["malware", "Malware"], ["logs", "Activity logs"]];
const LEVEL = { fix: "Act on this", review: "Decide", info: "Good to know" };
const INTRO = {
  apps: "Files nobody can inspect, makers Apple can't confirm, and what app updates changed.",
  agents: "What Claude Code, Codex, Cursor and others may do without asking, and what runs beside them.",
  startup: "Programs that start on their own or are online right now and need a look.",
  protection: "Switches and free tools that keep unknown programs from getting in or sending data out.",
  network: "Devices on your network, and whether known TV and Amazon trackers can be reached.",
  malware: "Known malware, found with the free ClamAV scanner. It can take a while.",
  logs: "What the Mac's own logs say about your mic, camera and screen, and Apple's malware scanner.",
};
const ACTIONS = {
  quit: ["Quit app", "quiet", "Quit this app?", "It will be asked to close normally, so you can save your work.", "Quit app"],
  trash: ["Move to Trash", "danger", "Move this app to the Trash?", "Nothing is deleted for good. You can put it back from History.", "Move to Trash"],
  trash_file: ["Move to Trash", "danger", "Move this file to the Trash?", "Nothing is deleted for good. You can put it back from History.", "Move to Trash"],
  startup_off: ["Turn off", "danger", "Turn this off?", "It stops now and won't start again. If something you use depends on it, that will stop working. You can turn it back on from History.", "Turn off"],
  fix: ["Fix this setting", "solid", "Change this setting?", "Your current settings file is saved first. You can undo this from History.", "Change setting"],
  firewall: ["Turn on", "solid", "Turn on the Mac firewall?", "It blocks unexpected incoming connections. macOS will ask for your password.", "Turn on"],
  dns: ["Block trackers", "solid", "Block known trackers on this Mac?", "This Mac will use AdGuard's free address lookup. AdGuard will see the site names it looks up.", "Block trackers"],
  lulu: ["Install LuLu", "solid", "Install LuLu?", "It asks you before an unknown app connects out, so expect questions at first. Programs may wait until you answer.", "Install LuLu"],
  blockblock: ["Install BlockBlock", "quiet", "Install BlockBlock?", "It warns you when something adds itself to startup.", "Install BlockBlock"],
  oversight: ["Install OverSight", "quiet", "Install OverSight?", "It warns you when the mic or camera turns on.", "Install OverSight"],
  reveal: ["Show in Finder", "quiet"], ignore: ["Ignore", "quiet"],
};
const POINTS = {
  overview: ["Finds hidden files and altered apps", "Checks what your AI agents are allowed to do", "Shows how to stop or remove what you don't want"],
  apps: ["Spots files nobody can inspect", "Checks that every maker is who they say"],
  agents: ["Shows what each agent can do without asking", "Finds hooks, add-ons and hidden instructions"],
  startup: ["Lists what starts without you", "Turn anything off, and back on later"],
  protection: ["Checks the switches your Mac already has", "Adds free tools that block unknown connections"],
  network: ["Lists the devices around you", "Tests known TV, Roku and Amazon trackers"],
  malware: ["Uses the free ClamAV scanner", "Never deletes anything by itself"],
  logs: ["Shows who used your mic, camera and screen", "Looks back for anything a scan missed"],
};
const ICONS = {
  overview: "M12 3a9 9 0 1 0 9 9M12 12l6.500-6.500M12 7.500a4.500 4.500 0 1 0 4.500 4.500",
  apps: "M4 4h6.500v6.500H4zM13.500 4H20v6.500h-6.500zM4 13.500h6.500V20H4zM13.500 13.500H20V20h-6.500z",
  agents: "M5 9h14v10H5zM12 9V5M12 5h.01M9 13.500v1M15 13.500v1M2.500 13v3M21.500 13v3",
  startup: "M12 3v8M6.500 6.500a8 8 0 1 0 11 0",
  protection: "M12 3l7.500 3v5.500c0 4.500-3 7.800-7.500 9.500-4.500-1.700-7.500-5-7.500-9.500V6z",
  network: "M4 11l8-7 8 7M6 9.500V20h12V9.500M9.500 15.500a3.500 3.500 0 0 1 5 0M12 18h.01",
  malware: "M8 9a4 4 0 0 1 8 0v6a4 4 0 0 1-8 0zM8 12H3.500M20.500 12H16M8 8L5 5.500M16 8l3-2.500M8 16l-3 2.500M16 16l3 2.500",
  logs: "M6 4h12v16H6zM9 9h6M9 12.500h6M9 16h3.500",
  history: "M4 12a8 8 0 1 0 2.500-5.800M4 4.500v3.500h3.500M12 8v4.500l3 1.800",
};
const STEPS = { full: ["apps", "agents", "startup", "protection", "logs"], agents: ["apps", "agents"], claude: ["apps", "agents"] };
const STAGE = [[/agent/i, "agents"], [/startup/i, "startup"], [/protection/i, "protection"], [/logs/i, "logs"]];
const $ = id => document.getElementById(id);
let state = { result: null, history: [], alerts: [], watch: "off", clamav: false }, view = "overview", open = null, busy = null, progress = null;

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
const art = key => el("div", { class: "art" }, el("img", { src: `art/${key}.webp`, alt: "" }));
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

function drawNav() {
  const item = (key, label, badge = "", level = "") => el("button", { on: () => go(key), disabled: Boolean(busy), ...(view === key ? { "aria-current": "page" } : {}) },
    icon(key), el("span", {}, label), badge ? el("span", { class: `count ${level}` }, String(badge)) : null);
  $("nav").replaceChildren(item("overview", "Overview"),
    ...AREAS.map(([key, label]) => {
      const rows = live(key).filter(f => f.level !== "info");
      return item(key, label, rows.length || "", count(rows, "fix") ? "fix" : "");
    }),
    el("div", { class: "bottom" }), item("history", "History"));
}
function go(where) { view = where; open = null; draw(); $("main").scrollTop = 0; }

function row(f) {
  const shown = open === f.id;
  const status = f.done ? el("span", { class: "level done" }, "Done") : f.ignored ? el("span", { class: "level none" }, "Ignored")
    : el("span", { class: `level ${f.level === "info" ? "none" : f.level}` }, LEVEL[f.level]);
  const box = el("div", { class: "item" }, el("button", { "aria-expanded": String(shown), on: () => { open = shown ? null : f.id; draw(); } }, el("b", {}, f.title), status));
  if (!shown) return box;
  const button = (action, member) => el("button", { class: ACTIONS[action][1], disabled: changing, on: () => act(f, action, member) }, ACTIONS[action][0]);
  box.append(el("div", { class: "detail" }, el("p", {}, f.what), el("p", { class: "todo" }, f.done || f.todo),
    f.done || f.ignored ? null : el("div", { class: "row" }, ...f.actions.map(a => button(a))),
    ...f.members.map(m => el("div", { class: "member" }, el("span", {}, m.label), m.done ? el("span", { class: "done" }, "Off") : button("startup_off", m))),
    f.evidence.length ? el("div", { class: "evidence" }, ...f.evidence.map(e => el("div", {}, e))) : null));
  return box;
}

const points = key => el("ul", { class: "points" }, ...POINTS[key].map(p => el("li", {}, p)));
const scan = (label, on) => el("button", { class: "scan", on, disabled: changing }, label);
const small = (label, on) => el("button", { class: "quiet", on }, label);
const openReport = () => engine("report").catch(e => toast(e.message, { bad: true }));
// Before the first check: big artwork, what it does, one round button.
const landing = (key, title, text, button, ...extra) => [el("div", { class: "landing" },
  el("div", { class: "hero" }, el("div", {}, el("h1", {}, title), el("p", {}, text), points(key), ...extra), art(key)),
  el("div", { class: "dock" }, button))];
const header = (key, title, text, ...buttons) => el("div", { class: "hero compact" },
  el("div", {}, el("h1", {}, title), el("p", {}, text), el("div", { class: "row" }, ...buttons)), art(key));

function overview() {
  const r = state.result, quick = [small("Check Claude", () => sweep("claude")), small("Check AI agents", () => sweep("agents"))];
  if (!r) return landing("overview", "Find out what's running on your Mac", "One sweep checks your apps, AI agents, startup items, protection and activity logs. Nothing is changed or uploaded.",
    scan("Scan", () => sweep("full")), el("div", { class: "row" }, ...quick));
  const rows = live(), fix = count(rows, "fix"), review = count(rows, "review");
  const title = fix ? `${plural(fix, "thing", "things")} to act on` : review ? `${plural(review, "thing", "things")} to decide` : "Nothing needs your attention";
  const text = `${r.scope_name}, ${r.at}. ${plural(r.checked.length, "app or tool", "apps and tools")} checked${fix && review ? `, and ${review} more to decide` : ""}.`;
  const mode = (key, label) => el("button", { "aria-pressed": String(state.watch === key), disabled: changing, on: () => setWatch(key) }, label);
  const top = rows.filter(f => f.level !== "info").slice(0, 5);
  return [
    header("overview", title, text, el("button", { class: "solid", on: () => sweep("full") }, "Scan again"), ...quick, small("Open report", openReport)),
    ...(r.notes.length ? [el("h2", {}, "Result"), ...r.notes.map(n => el("p", {}, n))] : []),
    el("div", { class: "tiles" }, ...stagger(AREAS.map(([key, label]) => {
      const [level, words] = areaState(key);
      return el("button", { class: "tile", on: () => go(key) }, el("img", { src: `art/${key}.webp`, alt: "" }), el("strong", {}, label), el("span", { class: level }, words));
    }))),
    el("div", { class: "routine" }, el("span", {}, "Check automatically"), el("div", { class: "segment" }, mode("off", "Off"), mode("daily", "Daily at 9"), mode("allday", "All day"))),
    ...(top.length ? [el("h2", {}, "Start here"), ...stagger(top.map(row))] : []),
    ...(state.alerts.length ? [el("h2", {}, "Recent alerts"), ...state.alerts.slice(0, 5).map(a => el("p", {}, `${a.at}: ${a.text.replace(/[*`]/g, "")}`))] : []),
  ];
}
function area(key) {
  const label = AREAS.find(a => a[0] === key)[1], checked = state.result && state.result.areas.includes(key);
  const network = () => job("network", {}, "Checking your home network");
  const malware = async () => {
    if (state.clamav || await ask("Install ClamAV?", "It is a free, open source malware scanner from Cisco, about 150 MB. macOS will ask for your password.", "Install and scan")) job("malware", {}, "Scanning for malware");
  };
  const run = { network, malware, agents: () => sweep("agents") }[key] || (() => sweep("full"));
  const warning = key === "network" ? " Only run this on your own network, not at work or on public Wi-Fi." : "";
  if (!checked) return landing(key, label, INTRO[key] + warning, scan("Scan", run));
  const all = state.result.findings.filter(f => f.area === key), current = all.filter(f => !f.ignored), ignored = all.filter(f => f.ignored);
  return [header(key, label, INTRO[key] + warning, el("button", { class: "solid", on: run }, "Scan again")),
    el("h2", {}, current.length ? "Found" : "Clear"),
    ...(current.length ? stagger(current.map(row)) : [el("p", {}, "Nothing here needs a look.")]),
    ...(ignored.length ? [el("h2", {}, "Ignored"), ...ignored.map(row)] : [])];
}
function history() {
  return [el("h1", {}, "History"), el("p", {}, "Every change made from this window. Most can be undone."), el("h2", {}, state.history.length ? "Changes" : "No changes yet"),
    ...state.history.map(h => el("div", { class: "member" }, el("span", {}, `${h.at}: ${h.text}`),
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
  paint(busy ? busy.theme : view);
  // Entrance motion plays when the scene changes, not on every redraw.
  const now = busy ? "busy" : `${view} ${state.result ? state.result.at + state.result.areas.length : ""}`;
  $("main").className = `${busy ? "stage" : ""} ${now === scene ? "" : "enter"}`.trim();
  scene = now;
  $("main").replaceChildren(...(busy ? scanning() : view === "overview" ? overview() : view === "history" ? history() : area(view)));
  if (busy) drawProgress();
}
draw();
refresh().catch(e => toast(e.message, { bad: true }));
