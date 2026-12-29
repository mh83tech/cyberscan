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
  const promise = engine(cmd, args, m => { progress = { ...progress, ...m }; drawProgress(); });
  busy = { id: promise.id, title };
  progress = { name: "Starting", done: 0, total: 0 };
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
  const item = (key, label, badge = "", level = "") => el("button", { on: () => go(key), ...(view === key ? { "aria-current": "page" } : {}) },
    label, badge ? el("span", { class: `count ${level}` }, String(badge)) : null);
  $("nav").replaceChildren(item("overview", "Overview"),
    ...AREAS.map(([key, label]) => {
      const rows = live(key).filter(f => f.level !== "info");
      return item(key, label, rows.length || "", count(rows, "fix") ? "fix" : "review");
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

function overview() {
  const rows = live(), fix = count(rows, "fix"), review = count(rows, "review"), r = state.result;
  const title = !r ? "Find out what's running on your Mac" : fix ? `${plural(fix, "thing", "things")} to act on`
    : review ? `${plural(review, "thing", "things")} to decide` : "Nothing needs your attention";
  const text = !r ? "One sweep checks your apps, AI agents, startup items, protection and activity logs. Nothing is changed or uploaded."
    : `${r.scope_name}, ${r.at}. ${plural(r.checked.length, "app or tool", "apps and tools")} checked${fix && review ? `, and ${review} more to decide` : ""}.`;
  const small = (label, on, off) => el("button", { class: "quiet", on, disabled: Boolean(off) }, label);
  const mode = (key, label) => el("button", { "aria-pressed": String(state.watch === key), disabled: changing, on: () => setWatch(key) }, label);
  const top = rows.filter(f => f.level !== "info").slice(0, 5);
  return [
    el("div", { class: "hero" }, el("div", {}, el("h1", {}, title), el("p", {}, text),
      el("div", { class: "row" }, small("Check Claude", () => sweep("claude")), small("Check AI agents", () => sweep("agents")),
        r ? small("Open report", () => engine("report").catch(e => toast(e.message, { bad: true }))) : null)),
    el("button", { class: "sweep", on: () => sweep("full") }, "Sweep")),
    ...(r && r.notes.length ? [el("h2", {}, "Result"), ...r.notes.map(n => el("p", {}, n))] : []),
    el("div", { class: "tiles" }, ...AREAS.map(([key, label]) => {
      const [level, words] = areaState(key);
      return el("button", { class: "tile", on: () => go(key) }, el("strong", {}, label), el("span", { class: level }, words));
    })),
    el("div", { class: "routine" }, el("span", {}, "Check automatically"), el("div", { class: "segment" }, mode("off", "Off"), mode("daily", "Daily at 9"), mode("allday", "All day"))),
    ...(top.length ? [el("h2", {}, "Start here"), ...top.map(row)] : []),
    ...(state.alerts.length ? [el("h2", {}, "Recent alerts"), ...state.alerts.slice(0, 5).map(a => el("p", {}, `${a.at}: ${a.text.replace(/[*`]/g, "")}`))] : []),
  ];
}
function area(key) {
  const label = AREAS.find(a => a[0] === key)[1], checked = state.result && state.result.areas.includes(key);
  const all = state.result ? state.result.findings.filter(f => f.area === key) : [];
  const current = all.filter(f => !f.ignored), ignored = all.filter(f => f.ignored);
  const run = key === "network" ? ["Check this network", () => job("network", {}, "Checking your home network")]
    : key === "malware" ? [state.clamav ? "Scan for malware" : "Install ClamAV and scan", async () => {
      if (state.clamav || await ask("Install ClamAV?", "It is a free, open source malware scanner from Cisco, about 150 MB. macOS will ask for your password.", "Install and scan")) job("malware", {}, "Scanning for malware");
    }] : checked ? null : ["Sweep", () => sweep("full")];
  return [el("h1", {}, label), el("p", {}, INTRO[key]),
    key === "network" ? el("p", {}, "Only run this on your own network, not at work or on public Wi-Fi.") : null,
    run ? el("div", { class: "row", style: "" }, el("button", { class: "solid", on: run[1] }, run[0])) : null,
    el("h2", {}, checked ? (current.length ? "Found" : "Clear") : "Not checked yet"),
    ...current.map(row),
    checked && !current.length ? el("p", {}, "Nothing here needs a look.") : null,
    ...(ignored.length ? [el("h2", {}, "Ignored"), ...ignored.map(row)] : [])].filter(Boolean);
}
function history() {
  return [el("h1", {}, "History"), el("p", {}, "Every change made from this window. Most can be undone."), el("h2", {}, state.history.length ? "Changes" : "No changes yet"),
    ...state.history.map(h => el("div", { class: "member" }, el("span", {}, `${h.at}: ${h.text}`),
      h.undone ? el("span", { class: "none" }, "Undone") : el("button", { class: "quiet", disabled: changing, on: () => undoChange(h.n) }, "Undo")))];
}
function drawProgress() {
  const bar = $("bar");
  if (!bar) return;
  bar.style.transform = `scaleX(${progress.total ? progress.done / progress.total : 0})`;
  $("step").textContent = progress.event === "stage" || !progress.total ? progress.name : `${progress.done} of ${progress.total}: ${progress.name}`;
}
function draw() {
  drawNav();
  if (busy) {
    const stop = () => window.webkit.messageHandlers.engine.postMessage({ id: busy.id, cmd: "stop" });
    $("main").replaceChildren(el("div", { class: "progress" }, el("h1", {}, busy.title), el("p", {}, "You can keep working. Nothing is changed or uploaded."),
      el("div", { class: "bar" }, el("i", { id: "bar" })), el("p", { id: "step" }), el("button", { class: "quiet", on: stop }, "Stop")));
    drawProgress();
    return;
  }
  $("main").replaceChildren(...(view === "overview" ? overview() : view === "history" ? history() : area(view)));
}
draw();
refresh().catch(e => toast(e.message, { bad: true }));
