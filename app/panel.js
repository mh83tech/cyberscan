"use strict";
// The menu bar panel. The app sends numbers while it is open; all names go in as text.
const $ = id => document.getElementById(id);
const say = (what, view = "") => (window.testPanel || window.webkit.messageHandlers.panel).postMessage({ do: what, view });
const plural = (n, one, many) => `${n} ${n === 1 ? one : many}`;
function when(at) {
  const [y, m, d, h, min] = at.split(/\D/).map(Number), then = new Date(y, m - 1, d, h, min), today = new Date();
  const days = Math.round((new Date(today.getFullYear(), today.getMonth(), today.getDate()) - new Date(y, m - 1, d)) / 864e5);
  const day = days === 0 ? "today" : days === 1 ? "yesterday" : then.toLocaleDateString("en-US", { month: "short", day: "numeric" });
  return `${day} at ${then.toLocaleTimeString("en-US", { hour: "numeric", minute: "2-digit" })}`;
}
const speed = b => (b >= 1e6 ? `${(b / 1e6).toFixed(1)} MB/s` : `${Math.round(b / 1e3)} KB/s`);
function bar(id, part, limit) { $(id).style.width = `${Math.min(100, part)}%`; $(id).className = part >= limit ? "high" : ""; }

window.glance = g => {
  $("title").textContent = !g.at ? "Not scanned yet" : g.fix ? `${plural(g.fix, "thing needs", "things need")} your attention` : g.review ? "Nothing urgent" : "Your Mac looks good";
  $("when").textContent = !g.at ? "Run the first scan to see where you stand." : `Last scan ${when(g.at)}`;
  $("top").hidden = !(g.at && g.top && g.fix);
  $("top-text").textContent = g.top || "";
  const names = Object.entries(g.agents);
  $("agents-text").textContent = names.length ? `Running: ${names.map(([n, c]) => (c > 1 ? `${n} (${c})` : n)).join(", ")}` : "None running";
  $("guard-text").textContent = g.guard.on === null ? "Claude Code not found" : !g.guard.on ? "Off" : g.guard.today ? `On, stepped in ${plural(g.guard.today, "time", "times")} today` : "On, quiet today";
  $("line").textContent = g.busiest ? `Busiest now: ${g.busiest.name}, ${g.busiest.cpu}% of one core` : "";
};
window.stats = s => {
  if (s.cpu !== undefined) { $("cpu").textContent = `${s.cpu}% in use${s.heat === "Normal" ? "" : `, ${s.heat.toLowerCase()}`}`; bar("cpu-bar", s.cpu, 85); }
  if (s.memory) { $("memory").textContent = `${s.memory.used.toFixed(1)} of ${Math.round(s.memory.total)} GB`; bar("memory-bar", 100 * s.memory.used / s.memory.total, 90); }
  if (s.disk) { $("disk").textContent = `${Math.round(s.disk.free)} GB free`; bar("disk-bar", 100 * (1 - s.disk.free / s.disk.total), 90); }
  if (s.network) { $("down").textContent = `${speed(s.network.down)} down`; $("up").textContent = `${speed(s.network.up)} up`; }
};
$("top").onclick = () => say("open", "overview");
$("agents").onclick = $("guard").onclick = () => say("open", "agents");
$("scan").onclick = () => say("scan");
$("open").onclick = () => say("open");
$("more").onclick = () => say("settings");
