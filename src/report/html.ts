// report.html: one self-contained file. Inline CSS and JS, no network, no fonts. The data is embedded as JSON
// (every `<` escaped) and the page builds its DOM with textContent only. Every string is masked first.
// With JS off, a plain noscript list of the same problems is shown. One row per root-cause problem.
import { SEVERITY_VALUES, type Finding, type ReportInput } from '../types.js';
import { maskSecrets } from '../secret.js';

import { asText, collapse } from '../text.js';
import { aiAreaOf, buildView, one, type View, type ProblemView } from './render.js';

import { HELP, WHO } from '../config.js';
import type { Severity } from '../types.js';

/** The report page's script: it builds the problem list and detail pane from the embedded JSON with textContent only. */
const JS = String.raw`
var D = JSON.parse(document.getElementById("data").textContent);
var P = D.problems;
var byId = {}; P.forEach(function (p) { byId[p.id] = p; });
var SEV = { critical: "Critical", high: "High", medium: "Medium", low: "Low" };
function $(s) { return document.querySelector(s); }
function el(tag, cls, text) { var e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; }
var filter = "all";
function keep(p) { return filter === "all" || (filter === "first" && p.rank > 0) || (filter === "now" && p.now) || (filter === "you" && p.you); }
function row(key, bar, title, metas, ids) {
  var b = el("button", "row"); b.type = "button"; b.dataset.key = key;
  b.appendChild(el("span", "bar " + bar));
  var body = el("span"); body.appendChild(el("span", "rt", title));
  var m = el("span", "rm");
  metas.forEach(function (x) { m.appendChild(el("span", x[0], x[1])); });
  if (ids) m.appendChild(el("span", "id", key));
  body.appendChild(m); b.appendChild(body);
  b.addEventListener("click", function () { location.hash = encodeURIComponent(key); });
  return b;
}
function problemRow(p) {
  var metas = [];
  if (p.rank) metas.push(["rank", "#" + p.rank]);
  metas.push(["sev " + p.sev, SEV[p.sev]], ["", p.urgency], ["", p.confirmed ? "Confirmed" : "Likely"]);
  return row(p.id, p.sev, p.title, metas, true);
}
function renderList() {
  var list = $("#list"); list.textContent = "";
  list.appendChild(row("overview", "ov", "Overview", [["", "What passed, what was not checked, claims judged"]], false));
  var vis = P.filter(keep);
  var add = function (title, arr) { if (!arr.length) return; list.appendChild(el("div", "group", title)); arr.forEach(function (p) { list.appendChild(problemRow(p)); }); };
  add("Fix these first", vis.filter(function (p) { return p.rank > 0; }).sort(function (a, b) { return a.rank - b.rank; }));
  var rest = vis.filter(function (p) { return !p.rank; });
  var areas = []; rest.forEach(function (p) { if (areas.indexOf(p.area) < 0) areas.push(p.area); });
  areas.forEach(function (a) { add(a, rest.filter(function (p) { return p.area === a; })); });
  if (!vis.length) list.appendChild(el("p", "foot", "Nothing matches this filter."));
  if (D.help) list.appendChild(row("help", "ov", D.help.head, [["", "Where to get help"]], false));
  markCurrent();
}
function key() { try { return decodeURIComponent(location.hash.slice(1)); } catch (e) { return ""; } }
function markCurrent() { var k = key(); document.querySelectorAll(".row").forEach(function (r) { r.setAttribute("aria-current", String(r.dataset.key === k)); }); }
function sec(title, node) { var s = el("section", "sec"); s.appendChild(el("h3", null, title)); s.appendChild(node); return s; }
function ul(items, cls) { var u = el("ul", cls || "plain"); items.forEach(function (x) { u.appendChild(el("li", null, x)); }); return u; }
function select(node) { var r = document.createRange(); r.selectNodeContents(node); var s = getSelection(); s.removeAllRanges(); s.addRange(r); }
function backBtn() {
  var b = el("button", "back", "\u2190 All problems"); b.type = "button";
  b.addEventListener("click", function () { history.pushState("", document.title, location.pathname + location.search); document.body.classList.remove("open"); markCurrent(); });
  return b;
}
function copyBtn(code) {
  var btn = el("button", "copy", "Copy"); btn.type = "button";
  btn.addEventListener("click", function () {
    var done = function () { btn.textContent = "Copied"; setTimeout(function () { btn.textContent = "Copy"; }, 1400); };
    try { navigator.clipboard.writeText(code.textContent).then(done, function () { select(code); }); } catch (e) { select(code); }
  });
  return btn;
}
function renderProblem(p) {
  var d = $("#detail"); d.textContent = ""; d.appendChild(backBtn());
  d.appendChild(el("h2", "dtitle", p.title));
  var meta = el("div", "meta");
  meta.appendChild(el("span", "tag " + p.sev, SEV[p.sev])); meta.appendChild(el("span", "tag", p.urgency)); meta.appendChild(el("span", "tag", p.state));
  if (p.effort && p.rank) meta.appendChild(el("span", "tag", "About " + p.effort.replace(/^about /, "")));
  meta.appendChild(el("span", "tag idt", p.id));
  d.appendChild(meta);
  d.appendChild(sec("What could happen", el("p", "lead", p.why)));
  if (p.locs.length) {
    var w = el("ul", "where");
    p.locs.forEach(function (l) { var li = el("li", null, l.at); if (l.note) li.appendChild(el("span", null, l.note)); w.appendChild(li); });
    d.appendChild(sec(p.locs.length > 1 ? "Where it is (" + p.locs.length + " places)" : "Where it is", w));
  }
  var steps = el("ol", "steps"); p.steps.forEach(function (s) { steps.appendChild(el("li", null, s)); });
  d.appendChild(sec("How to fix it", steps));
  d.appendChild(sec("Who does this", el("p", null, p.who)));
  var box = el("div", "fixbox" + (p.secret && p.kind === "rotate" ? " secret" : ""));
  if (p.kind === "rotate") {
    var pp = el("p", null, "Stanch never edits secrets. " + (p.keys.length ? "These keys need rotating by you, each one separately:" : "Rotate this key yourself."));
    if (p.keys.length) { var k = el("div", "keys"); p.keys.forEach(function (x) { k.appendChild(el("code", null, x)); }); pp.appendChild(k); }
    box.appendChild(pp);
  } else if (p.kind === "confirm") {
    box.appendChild(el("p", null, "Confirm this is a dummy value. Stanch never edits secrets."));
  } else {
    box.appendChild(el("p", null, "Let Claude Code fix this on a separate branch. You review the change before merging."));
    var cmd = el("div", "cmd"); var code = el("code", null, p.cmd);
    cmd.appendChild(code); cmd.appendChild(copyBtn(code)); box.appendChild(cmd);
  }
  d.appendChild(box);
  if (p.evidence.length) {
    var det = el("details", "ev"); det.appendChild(el("summary", null, "Evidence from your code"));
    p.evidence.forEach(function (e) { det.appendChild(el("pre", null, e)); });
    d.appendChild(det);
  }
  if (p.found) d.appendChild(el("div", "found", "Found by " + p.found));
}
function renderOverview() {
  var d = $("#detail"); d.textContent = ""; d.appendChild(backBtn());
  d.appendChild(el("h2", "dtitle", "Overview"));
  D.overview.forEach(function (s) {
    var body = el("div");
    (s.p || []).forEach(function (x) { body.appendChild(el("p", null, x)); });
    if (s.code) { var c = el("div", "codeblock", s.code.join("\n")); body.appendChild(c); }
    (s.p2 || []).forEach(function (x) { body.appendChild(el("p", null, x)); });
    if (s.ul) body.appendChild(ul(s.ul));
    if (s.terms) { var dl = el("dl", "terms"); s.terms.forEach(function (x) { dl.appendChild(el("dt", null, x.term)); dl.appendChild(el("dd", null, x.def)); }); body.appendChild(dl); }
    if (s.fold) { var det = el("details", "ev"); det.appendChild(el("summary", null, s.h)); det.appendChild(body); $("#detail").appendChild(det); }
    else d.appendChild(sec(s.h, body));
  });
}
function renderHelp() {
  var d = $("#detail"); d.textContent = ""; d.appendChild(backBtn());
  d.appendChild(el("h2", "dtitle", D.help.head));
  var body = el("div"); D.help.p.forEach(function (x) { body.appendChild(el("p", null, x)); });
  d.appendChild(body);
  [D.help.you, D.help.human].forEach(function (g) { if (g.items.length) d.appendChild(sec(g.h, ul(g.items))); });
}
function route() {
  var k = key();
  if (k === "help" && D.help) { renderHelp(); document.body.classList.add("open"); }
  else if (k === "overview") { renderOverview(); document.body.classList.add("open"); }
  else if (byId[k]) { renderProblem(byId[k]); document.body.classList.add("open"); }
  else {
    var first = P.filter(function (p) { return p.rank > 0; }).sort(function (a, b) { return a.rank - b.rank; })[0] || P[0];
    if (first) renderProblem(first); else renderOverview();
    document.body.classList.remove("open");
  }
  markCurrent();
}
document.querySelectorAll(".filters button").forEach(function (b) {
  b.addEventListener("click", function () {
    filter = b.dataset.f;
    document.querySelectorAll(".filters button").forEach(function (x) { x.setAttribute("aria-pressed", String(x === b)); });
    renderList();
  });
});
addEventListener("hashchange", route);
renderList(); route();
`;

/** The report page's stylesheet. Light by default, dark through prefers-color-scheme or a data-theme attribute. */
const CSS = `
:root{
  --bg:#f6f7f9;--panel:#ffffff;--ink:#14171f;--mute:#5b6271;--faint:#6f7686;--line:#e3e6ec;--sel:#eef0fb;
  --accent:#3d4fd6;--code:#f1f3f7;
  --crit:#b4232f;--crit-bg:#fdecee;--high:#b45309;--high-bg:#fff4e5;--med:#8a6d00;--med-bg:#fbf6dd;--low:#3b5b8c;--low-bg:#eaf0f9;--ok:#1f7a45;--ok-bg:#e6f4ec;
  --sans:ui-sans-serif,system-ui,-apple-system,"Segoe UI",sans-serif;--mono:ui-monospace,"SFMono-Regular",Menlo,monospace;
}
@media (prefers-color-scheme:dark){:root:not([data-theme="light"]){
  --bg:#0f1115;--panel:#161a21;--ink:#e8eaf0;--mute:#a3a9b8;--faint:#8a91a2;--line:#2a2f3a;--sel:#1e2433;--accent:#8c98ff;--code:#1c212b;
  --crit:#ff7b86;--crit-bg:#3a1a1f;--high:#ffab5c;--high-bg:#3a2714;--med:#e6c84f;--med-bg:#332c12;--low:#8fb3ec;--low-bg:#18253a;--ok:#5fd38f;--ok-bg:#16301f;color-scheme:dark}}
:root[data-theme="dark"]{--bg:#0f1115;--panel:#161a21;--ink:#e8eaf0;--mute:#a3a9b8;--faint:#8a91a2;--line:#2a2f3a;--sel:#1e2433;--accent:#8c98ff;--code:#1c212b;
  --crit:#ff7b86;--crit-bg:#3a1a1f;--high:#ffab5c;--high-bg:#3a2714;--med:#e6c84f;--med-bg:#332c12;--low:#8fb3ec;--low-bg:#18253a;--ok:#5fd38f;--ok-bg:#16301f;color-scheme:dark}
*{box-sizing:border-box}
html,body{min-height:100%}
body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.55 var(--sans);-webkit-font-smoothing:antialiased}
.wrap{max-width:1180px;margin:0 auto;padding-left:max(16px,env(safe-area-inset-left,0px));padding-right:max(16px,env(safe-area-inset-right,0px))}
header.top{padding-block:20px 16px;border-bottom:1px solid var(--line);background:var(--panel)}
.brand{display:flex;align-items:center;gap:10px;font-size:13px;color:var(--mute)}
.brand b{color:var(--ink);font-weight:700;letter-spacing:.01em}
.brand .dot{width:4px;height:4px;border-radius:50%;background:var(--faint)}
.verdict{display:flex;flex-wrap:wrap;align-items:center;gap:12px 16px;margin-top:14px}
.pill{display:inline-flex;align-items:center;gap:8px;font-weight:600;font-size:14px;padding:6px 12px;border-radius:999px;background:var(--crit-bg);color:var(--crit)}
.pill.inconclusive{background:var(--med-bg);color:var(--med)}.pill.go{background:var(--ok-bg);color:var(--ok)}
.pill::before{content:"";width:8px;height:8px;border-radius:50%;background:currentColor}
.headline{font-size:20px;font-weight:600;line-height:1.3;text-wrap:balance;margin:10px 0 0}
.exposed{margin:6px 0 0;color:var(--crit);font-weight:500}
.counts{display:flex;flex-wrap:wrap;gap:8px;margin-top:14px}
.chip{font-size:13px;border:1px solid var(--line);border-radius:6px;padding:3px 9px;color:var(--mute);background:var(--panel);font-variant-numeric:tabular-nums}
.chip b{color:var(--ink);font-weight:600}
.chip.c b{color:var(--crit)}.chip.h b{color:var(--high)}.chip.m b{color:var(--med)}.chip.l b{color:var(--low)}
.filters{display:flex;flex-wrap:wrap;gap:6px;margin-top:16px}
.filters button{font:inherit;font-size:13px;padding:6px 12px;border-radius:6px;border:1px solid var(--line);background:var(--panel);color:var(--mute);cursor:pointer}
.filters button[aria-pressed="true"]{background:var(--ink);color:var(--panel);border-color:var(--ink)}
.filters button:focus-visible,.row:focus-visible,.copy:focus-visible,.back:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
.panes{display:grid;grid-template-columns:minmax(0,400px) minmax(0,1fr);gap:20px;padding-block:20px 24px;align-items:start}
.list{display:flex;flex-direction:column;gap:6px;min-width:0}
.group{font-size:12px;font-weight:600;text-transform:uppercase;letter-spacing:.06em;color:var(--faint);margin:14px 4px 2px}
.group:first-child{margin-top:0}
.row{display:grid;grid-template-columns:4px minmax(0,1fr);gap:12px;text-align:left;width:100%;font:inherit;color:inherit;background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:10px 12px 10px 0;cursor:pointer;overflow:hidden}
.row:hover{border-color:var(--faint)}
.row[aria-current="true"]{background:var(--sel);border-color:var(--accent)}
.bar{border-radius:0 3px 3px 0}
.bar.critical{background:var(--crit)}.bar.high{background:var(--high)}.bar.medium{background:var(--med)}.bar.low{background:var(--low)}.bar.ov{background:var(--accent)}
.rt{font-weight:500;font-size:14px;line-height:1.35;display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;overflow:hidden;overflow-wrap:anywhere}
.rm{display:flex;flex-wrap:wrap;gap:4px 10px;margin-top:4px;font-size:12px;color:var(--mute)}
.rm .id{font-family:var(--mono);font-size:11.5px}
.sev{font-weight:600}.sev.critical{color:var(--crit)}.sev.high{color:var(--high)}.sev.medium{color:var(--med)}.sev.low{color:var(--low)}
.rank{font-size:11px;font-weight:600;color:var(--accent);border:1px solid var(--accent);border-radius:4px;padding:0 5px}
.detail{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:24px 28px 28px;position:sticky;top:16px;max-height:calc(100vh - 32px);overflow:auto;min-width:0}
.back{display:none;font:inherit;font-size:14px;color:var(--accent);background:none;border:0;padding:0 0 12px;cursor:pointer}
.dtitle{font-size:22px;font-weight:600;line-height:1.3;margin:0;text-wrap:balance;overflow-wrap:anywhere}
.meta{display:flex;flex-wrap:wrap;gap:8px;margin-top:12px}
.tag{font-size:12.5px;padding:3px 9px;border-radius:6px;background:var(--code);color:var(--mute)}
.tag.critical{background:var(--crit-bg);color:var(--crit);font-weight:600}.tag.high{background:var(--high-bg);color:var(--high);font-weight:600}.tag.medium{background:var(--med-bg);color:var(--med);font-weight:600}.tag.low{background:var(--low-bg);color:var(--low);font-weight:600}
.tag.idt{font-family:var(--mono)}
.sec{margin-top:22px}
.sec h3{font-size:12px;font-weight:600;text-transform:uppercase;letter-spacing:.07em;color:var(--faint);margin:0 0 6px}
.sec p{margin:0 0 8px;max-width:65ch}
.lead{font-size:16px;line-height:1.55}
.where{list-style:none;margin:0;padding:0;display:flex;flex-direction:column;gap:4px}
.where li{font-family:var(--mono);font-size:13px;background:var(--code);border-radius:5px;padding:4px 8px;overflow-wrap:anywhere}
.where li span{color:var(--faint);font-family:var(--sans);font-size:12px;margin-left:6px}
ol.steps,ul.plain{margin:0;padding-left:20px;display:flex;flex-direction:column;gap:6px;max-width:65ch}
.fixbox{margin-top:22px;border:1px solid var(--line);border-radius:8px;padding:14px 16px;display:flex;flex-wrap:wrap;gap:10px 16px;align-items:center;justify-content:space-between}
.fixbox.secret{border-color:var(--crit);background:var(--crit-bg)}
.fixbox p{margin:0;font-size:13.5px;color:var(--mute);flex:1 1 260px}
.fixbox.secret p{color:var(--ink)}
.cmd{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.cmd code{font-family:var(--mono);font-size:13.5px;background:var(--code);padding:6px 10px;border-radius:6px;overflow-wrap:anywhere}
.copy{font:inherit;font-size:13px;font-weight:600;padding:6px 12px;border-radius:6px;border:0;background:var(--accent);color:#fff;cursor:pointer}
.keys{display:flex;flex-wrap:wrap;gap:6px;margin-top:6px}
.keys code{font-family:var(--mono);font-size:12.5px;background:var(--panel);border:1px solid var(--line);border-radius:5px;padding:2px 7px;overflow-wrap:anywhere}
details.ev{margin-top:22px;border-top:1px solid var(--line);padding-top:14px}
details.ev summary{cursor:pointer;font-size:13px;font-weight:600;color:var(--mute)}
details.ev pre,.codeblock{font-family:var(--mono);font-size:12.5px;background:var(--code);border-radius:6px;padding:10px 12px;white-space:pre-wrap;overflow-wrap:anywhere;margin:10px 0 0}
.found{margin-top:10px;font-size:12.5px;color:var(--faint)}
.terms dt{font-weight:600;margin-top:8px}.terms dd{margin:0;max-width:65ch;color:var(--mute)}
.foot{color:var(--faint);font-size:12.5px;padding-bottom:32px;max-width:70ch}
.ns{padding-block:16px}.ns ul{padding-left:20px}.ns li{margin:6px 0}
@media (max-width:900px){
  .panes{grid-template-columns:minmax(0,1fr)}
  .detail{position:static;max-height:none;display:none;padding:18px}
  body.open .detail{display:block}
  body.open .list{display:none}
  .back{display:inline-block}
}
@media (prefers-reduced-motion:no-preference){.row{transition:border-color .12s,background .12s}}
@media print{body{background:#fff;color:#000}.detail{position:static;max-height:none;border-color:#000}.filters{display:none}}
`;

const ESCAPES: Record<string, string> = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;', '`': '&#96;' };

const SYM = { critical: '!!', high: '!', medium: '~', low: '-' } satisfies Record<Severity, string>;

const CHIP_CLASS = { critical: 'c', high: 'h', medium: 'm', low: 'l' } satisfies Record<Severity, string>;
export const esc = (s: unknown): string => asText(s).replace(/[&<>"'`]/g, (c) => ESCAPES[c] ?? c);
const m = (s: unknown): string => collapse(maskSecrets(asText(s)));
const t = (s: unknown): string => esc(m(s));
const uniq = <T,>(a: T[]): T[] => [...new Set(a)];
const norm = (s: unknown): string => m(s).replace(/[.\s]+$/, '').toLowerCase();

const found = (items: Finding[]): string => uniq(items.flatMap((x) => x.sources).map((s) => (s.startsWith('ai:') ? `AI review (${aiAreaOf(s.slice(3))})` : s.startsWith('scan:') ? 'automatic check' : s))).join(', ');

function stepsFor(p: ProblemView): string[] {
  const g = p.top;
  const own: string[] = [];
  const first = m(p.first);
  const fix = m(g.fix);
  if (first) own.push(first);
  if (fix && norm(fix) !== norm(first)) {
    if (first && norm(fix).startsWith(norm(first))) own[0] = fix;
    else own.push(fix);
  }
  if (p.secret && !p.testOnly) {
    const extra = own.filter((x) => !/rotat/i.test(x));
    return [
      'Rotate the key at the service that issued it. Deleting it from the code does not make it safe.',
      'Check that service\'s logs for use you do not recognise.',
      'If customer data could have been reached, tell the people affected.',
      'Then take the key out of your code and keep it in a server-only setting.',
      ...extra,
    ];
  }
  return own;
}

function problemData(p: ProblemView, rank: number) {
  const multi = p.items.length > 1;
  const seen = new Set<string>();
  const locs: { at: string; note: string }[] = [];
  for (const x of p.items) {
    const at = m(`${x.file}${x.line ? `:${x.line}` : ''}`);
    if (seen.has(at)) continue;
    seen.add(at);
    locs.push({ at, note: multi ? m(x.title) : '' });
  }
  const evidence = uniq(p.items.flatMap((x) => (x.evidences?.length ? x.evidences : [x.evidence])).filter(Boolean).map(one)).slice(0, 8);
  return {
    id: p.id, sev: p.severity, title: m(p.head), area: '', rank,
    urgency: p.urgency, confirmed: p.confidence === 'certain', state: p.state,
    secret: p.secret, kind: p.action.type, cmd: p.action.type === 'fix' ? p.action.text : '',
    now: p.exposed, you: p.who !== WHO.code,
    why: m(p.why), who: m(p.who), effort: m(p.effort), leak: m(p.leak ? p.leak.replace(/^If this leaked: /, '') : ''), unknown: m(p.unknown),
    locs, keys: p.keys.map(m), steps: stepsFor(p).map(m), evidence, found: found(p.items),
  };
}

interface Section { h: string; p?: string[]; p2?: string[]; ul?: string[]; code?: string[]; terms?: { term: string; def: string }[]; fold?: boolean; dev?: boolean }

function overviewData(w: View): Section[] {
  const word: Record<string, string> = { broken: 'Broken', cannot_tell: 'Cannot tell' };
  const s: Section[] = [];
  if (w.light) s.push({ h: 'Light check', p: [m(w.banner)] });
  if (w.verdict === 'inconclusive') s.push({ h: 'This check is not complete', p: ['Stanch could not look at everything, so it cannot say your app is safe. What was missed:'], ul: (w.gaps.length ? w.gaps.slice(0, 12) : ['A likely critical finding could not be confirmed.']).map(m) });
  if (w.doubtful.length) s.push({ h: 'Needs a human look', p: ['Likely critical, but Stanch could not confirm them.'], ul: w.doubtful.map((g) => `${g.file}:${g.line} ${g.title}`).map(m) });
  s.push({ h: 'What passed', p: [w.passed.length ? `No problems found in: ${w.passed.join(', ')}.` : 'Nothing was cleared with certainty.', w.caveat].map(m) });
  s.push({ h: 'Not checked', ul: (w.notChecked.length ? w.notChecked : ['Nothing was skipped.']).map(m) });
  if (w.unread.length) s.push({ h: 'Planned files not read', ul: w.unread.map((u) => `${u.pass}: ${u.files.slice(0, 40).join(', ')}${u.files.length > 40 ? ` and ${u.files.length - 40} more` : ''}`).map(m) });
  if (w.judged.length || w.keptN) {
    s.push({ h: 'Claims and questions judged', ul: [...w.judged.map((j) => `${word[j.outcome]}: ${one(j.text)}`), ...(w.keptN ? [`${w.keptN} other promise${w.keptN > 1 ? 's' : ''} or question${w.keptN > 1 ? 's' : ''} checked and kept.`] : [])] });
  }
  if (w.glossary.length) s.push({ h: 'Words used above', terms: w.glossary.map((x) => ({ term: m(x.term), def: m(x.def) })) });
  if (w.devTools.length) s.push({ h: 'Development tools with updates', fold: true, dev: true, p: ['These tools only run while you build or test. They never reach your live app, so they are not counted as problems.'], ul: w.devTools.map(m) });
  s.push({ h: 'Technical details', fold: true, p: ['Check ids that ran:'], code: (w.checked.length ? w.checked : ['None.']).map(m), p2: ['What was checked, in plain words and internal notes:'], ul: [...(w.checkedPlain.length ? w.checkedPlain : ['Nothing recorded.']), ...(w.notRun.length ? w.notRun : ['Everything ran.'])].map(m) });
  if (w.footer) s.push({ h: 'About this run', p: [m(w.footer)] });
  return s;
}

// `<` is escaped so no string in the data can close the script element or open a tag.
export const embed = (o: unknown): string => JSON.stringify(o).replace(/</g, '\\u003c').replace(/>/g, '\\u003e').replace(/&/g, '\\u0026').replace(/\u2028/g, '\\u2028').replace(/\u2029/g, '\\u2029');

interface HelpItem { id: string; title: string }
const helpList = (heading: string, items: HelpItem[]): string => (items.length ? `<p>${t(heading)}</p><ul>${items.map((x) => `<li>${t(x.id)} ${t(x.title)}</li>`).join('')}</ul>` : '');
const helpLists = (help: View['help']): string => helpList(HELP.you, help.needYou) + helpList(HELP.human, help.needHuman);

function noscriptOverview(w: View): string {
  const sections = overviewData(w).filter((section) => !section.fold || section.dev);
  return sections.map((section) => {
    const body = `${(section.p ?? []).map((x) => `<p>${t(x)}</p>`).join('')}${section.ul ? `<ul>${section.ul.map((x) => `<li>${t(x)}</li>`).join('')}</ul>` : ''}`;
    return section.dev ? `<details><summary>${t(section.h)}</summary>${body}</details>` : `<h3>${t(section.h)}</h3>${body}`;
  }).join('');
}

export function renderHtml(input: ReportInput): string {
  const w = buildView(input);
  const rankOf = new Map<ProblemView, number>(w.top.map((p, i): [ProblemView, number] => [p, i + 1]));
  const areaOf = new Map<ProblemView, string>(w.classes.flatMap((c) => c.problems.map((p): [ProblemView, string] => [p, c.name])));
  const problems = [...w.top, ...w.classes.flatMap((c) => c.problems)].map((p) => ({ ...problemData(p, rankOf.get(p) ?? 0), area: rankOf.has(p) ? '' : areaOf.get(p) }));
  const data = { help: w.help.show ? { head: HELP.head, p: [HELP.free, HELP.person, HELP.runfor].map(m), you: { h: HELP.you, items: w.help.needYou.map((x) => `${x.id} ${x.title}`).map(m) }, human: { h: HELP.human, items: w.help.needHuman.map((x) => `${x.id} ${x.title}`).map(m) } } : null, closing: m(HELP.one), verdict: w.verdict, headline: w.headline, now: w.openNow, counts: w.counts, problems, overview: overviewData(w) };
  const cls = w.verdict.replace(' ', '');
  const chips = SEVERITY_VALUES.map((k) => `<span class="chip ${CHIP_CLASS[k]}"><b>${w.counts[k]}</b> ${k}</span>`).join('');
  const plain = problems.map((p) => `<li><span class="sev ${esc(p.sev)}">${SYM[p.sev]} ${t(p.sev)}</span> ${t(p.title)} [${t(p.id)}]</li>`).join('');
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="light dark"><title>Stanch report: ${t(w.label)}</title><style>${CSS}</style></head><body>
<header class="top"><div class="wrap">
<div class="brand"><b>Stanch</b><span class="dot"></span><span>Launch check report</span></div>
<div class="verdict"><span class="pill ${esc(cls)}">${t(w.label)}</span></div>
<h1 class="headline" id="headline">${t(w.headline)}</h1>
${w.exposure ? `<p class="exposed" id="exposed">${t(w.exposure)}</p>` : ''}
<div class="counts" id="counts">${chips}</div>
<div class="filters" role="group" aria-label="Filter problems"><button type="button" data-f="all" aria-pressed="true">All</button><button type="button" data-f="first" aria-pressed="false">Fix first</button><button type="button" data-f="now" aria-pressed="false">Open right now (${w.openNow})</button><button type="button" data-f="you" aria-pressed="false">Needs you, not code</button></div>
</div></header>
<main class="wrap">
<noscript><style>.filters,.panes{display:none}</style><div class="ns"><h2>Problems</h2><ol class="plainlist" style="list-style:none;padding:0">${plain || '<li>None.</li>'}</ol>${noscriptOverview(w)}${w.help.show ? `<h3>${t(HELP.head)}</h3>${[HELP.free, HELP.person, HELP.runfor].map((x) => `<p>${t(x)}</p>`).join('')}${helpLists(w.help)}` : ''}</div></noscript>
<div class="panes"><nav class="list" id="list" aria-label="Problems"></nav><article class="detail" id="detail" aria-live="polite"></article></div>
<p class="foot">${t(w.caveat)}</p>
${w.help.show ? '' : `<p class="foot" id="closing">${t(HELP.one)}</p>`}
</main>
<script type="application/json" id="data">${embed(data)}</script>
<script>${JS}</script>
</body></html>
`;
}
