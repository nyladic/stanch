// report.html: one static page, readable with no script. Inline CSS, no network, no fonts, native <details> for the folds.
// Every string is masked first, then escaped. One row per root-cause problem, grouped by urgency.
import type { Finding, ReportInput, ReportMeta } from '../types.js';
import { maskSecrets } from '../secret.js';
import { asText, collapse } from '../text.js';
import { isInvalidKey } from './plain.js';
import { aiAreaOf, buildView, one, coverageCells, COVERAGE_HEAD, type View, type ProblemView } from './render.js';
import { HELP } from '../config.js';

const DEFAULT_OBJECTIVE = 'Find what must be fixed before real customers use the app';

const GROUPS = [
  { name: 'Do today', note: 'Fix these before anything else. Each one is open to anyone right now or close to it.' },
  { name: 'Before launch', note: 'Fix these before real customers use the app.' },
  { name: 'Soon', note: 'Worth fixing in the first weeks after launch.' },
  { name: 'When you can', note: 'Small risks. Fix them when you are in that code.' },
] as const;

const SEVERITY_WORD = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low' } as const;

// One column on a plain system font, one accent colour, no colour per severity.
const CSS = `
:root{--ink:#0d0d0d;--muted:#555;--line:#e2e2de;--bg:#fbfbfa;--accent:#3d4fd6}
@media (prefers-color-scheme: dark){:root{--ink:#f0f0ec;--muted:#a6a6a1;--line:#2a2a28;--bg:#0f0f0e;--accent:#8b98ff;color-scheme:dark}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
.wrap{max-width:44rem;margin:0 auto;padding:3rem 1.25rem 4rem}
.brand{font-size:.8rem;letter-spacing:.08em;text-transform:uppercase;color:var(--muted);margin:0 0 .5rem}
h1{font-size:1.6rem;margin:0 0 1.25rem;font-weight:600;overflow-wrap:anywhere}
table{border-collapse:collapse;width:100%;font-size:.95rem;margin-bottom:2rem}
td{padding:.35rem 0;border-bottom:1px solid var(--line);vertical-align:top;overflow-wrap:anywhere}
td:first-child{color:var(--muted);width:8.5rem}
table.cov{font-size:.85rem;margin-bottom:1rem}
table.cov th{text-align:left;font-weight:600;padding:.35rem .5rem .35rem 0;border-bottom:1px solid var(--line)}
table.cov td{padding:.35rem .5rem .35rem 0}
table.cov td:first-child{color:var(--ink);width:auto}
.verdict{border-left:3px solid var(--accent);padding:.25rem 0 .25rem 1rem;margin:0 0 2.5rem}
.verdict .big{font-size:1.35rem;font-weight:600;margin:0}
.verdict p{margin:.35rem 0 0}
.muted,.meta,.note{color:var(--muted)}
h2{font-size:1.1rem;margin:2.5rem 0 .25rem;font-weight:600}
h2 .n{color:var(--muted);font-weight:400;margin-left:.35rem}
h3{font-size:1rem;margin:1.5rem 0 .25rem}
.note{margin:0 0 1rem;font-size:.95rem}
.list{padding-left:1.4rem;margin:0}
.item{padding:.75rem 0;border-bottom:1px solid var(--line)}
.item p{margin:0}
.title{font-weight:600;overflow-wrap:anywhere}
.item .do{margin-top:.2rem}
.do span{color:var(--accent);font-weight:600;margin-right:.25rem}
.item .meta{font-size:.85rem;margin-top:.2rem;overflow-wrap:anywhere}
details{margin-top:.35rem;font-size:.95rem}
summary{cursor:pointer;color:var(--muted);font-size:.85rem}
details p,details ol,details ul{margin:.5rem 0 0}
code{font:.85em ui-monospace,SFMono-Regular,Menlo,monospace;overflow-wrap:anywhere}
footer{margin-top:3rem;padding-top:1rem;border-top:1px solid var(--line);font-size:.9rem;color:var(--muted)}
@media print{body{background:#fff;color:#000}details::details-content{content-visibility:visible;display:block}details>*:not(summary){display:block}}
`;

const ESCAPES: Record<string, string> = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;', '`': '&#96;' };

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
  if (p.secret && !p.testOnly && !p.items.every(isInvalidKey)) {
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

interface Section { table?: { head: string[]; rows: string[][] }; h: string; p?: string[]; p2?: string[]; ul?: string[]; code?: string[]; terms?: { term: string; def: string }[]; fold?: boolean; dev?: boolean }

function overviewData(w: View): Section[] {
  const word: Record<string, string> = { broken: 'Broken', cannot_tell: 'Cannot tell' };
  const s: Section[] = [];
  if (w.light) s.push({ h: 'Light check', p: [m(w.banner)] });
  if (w.recheckLines.length) s.push({ h: 'Re-check', p: w.recheckLines.map(m) });
  if (w.verdict === 'inconclusive') s.push({ h: 'This check is not complete', p: ['Stanch could not look at everything, so it cannot say your app is safe. What was missed:'], ul: (w.gaps.length ? w.gaps.slice(0, 12) : ['A likely critical finding could not be confirmed.']).map(m) });
  if (w.doubtful.length) s.push({ h: 'Needs a human look', p: ['Likely critical, but Stanch could not confirm them.'], ul: w.doubtful.map((g) => `${g.file}:${g.line} ${g.title}`).map(m) });
  s.push({ h: 'What passed', p: [w.passed.length ? `No problems found in: ${w.passed.join(', ')}.` : 'Nothing was cleared with certainty.', w.caveat].map(m) });
  s.push({ h: 'Not checked', ul: (w.notChecked.length ? w.notChecked : [w.nothingSkippedLine]).map(m) });
  if (w.byHand.length) s.push({ h: 'Check by hand', p: ['Stanch could not check these itself. Each is a short job for you, and none of them changes the verdict.'].map(m), ul: w.byHand.map(m) });
  if (w.coverage) {
    const cov = w.coverage;
    s.push({ h: 'What was read, by language', p: ['Rule-checked means plain code rules ran. AI-reviewed means an AI pass may read the file, with no parser behind it, so quality varies. Deep means route and sign-in rules for a named framework matched here.'], table: { head: COVERAGE_HEAD, rows: cov.languages.map(coverageCells) } });
    if (cov.notRead.length) s.push({ h: 'Files not read', p: ['No AI pass read these source files.'], ul: [...cov.notRead.slice(0, 40).map((e) => `${e.file}: ${e.why}`), ...(cov.notRead.length > 40 ? [`and ${cov.notRead.length - 40} more`] : [])].map(m) });
  }
  if (w.unread.length) s.push({ h: 'Planned files not read', ul: w.unread.map((u) => `${u.pass}: ${u.files.slice(0, 40).join(', ')}${u.files.length > 40 ? ` and ${u.files.length - 40} more` : ''}`).map(m) });
  if (w.judged.length || w.keptN) {
    s.push({ h: 'Claims and questions judged', ul: [...w.judged.map((j) => `${word[j.outcome]}: ${one(j.text)}`), ...(w.keptN ? [`${w.keptN} other promise${w.keptN > 1 ? 's' : ''} or question${w.keptN > 1 ? 's' : ''} checked and kept.`] : [])] });
  }
  if (w.glossary.length) s.push({ h: 'Words used above', terms: w.glossary.map((x) => ({ term: m(x.term), def: m(x.def) })) });
  if (w.devTools.length) s.push({ h: 'Development tools with updates', fold: true, dev: true, p: ['These tools only run while you build or test. They never reach your live app, so they are not counted as problems.'], ul: w.devTools.map(m) });
  if (w.noted.length) s.push({ h: 'Noted, not counted', fold: true, p: ['Stanch saw these and explains each one. They are not counted as problems and do not change the verdict.'], ul: w.noted.map(m) });
  s.push({ h: 'Technical details', fold: true, p: ['Check ids that ran:'], code: (w.checked.length ? w.checked : ['None.']).map(m), p2: ['What was checked, in plain words and internal notes:'], ul: [...(w.checkedPlain.length ? w.checkedPlain : ['Nothing recorded.']), ...(w.notRun.length ? w.notRun : [w.ranLine])].map(m) });
  if (w.footer || w.runLines.length) s.push({ h: 'About this run', p: [...w.runLines, ...(w.footer ? [w.footer] : [])].map(m) });
  return s;
}
const list = (items: string[]): string => (items.length ? `<ul>${items.map((x) => `<li>${t(x)}</li>`).join('')}</ul>` : '');
const paragraphs = (items: string[] = []): string => items.map((x) => `<p>${t(x)}</p>`).join('');
const plural = (n: number, noun: string): string => `${n} ${noun}${n === 1 ? '' : 's'}`;

/** The first place a problem is seen, then how many more share it. */
function whereOf(places: string[]): string {
  const [first, ...more] = places;
  if (first === undefined) return '';
  return more.length ? `${first} and ${more.length} more` : first;
}

function locationsOf(p: ProblemView): { at: string; note: string }[] {
  const multi = p.items.length > 1;
  const seen = new Set<string>();
  const locs: { at: string; note: string }[] = [];
  for (const x of p.items) {
    const at = m(`${x.file}${x.line ? `:${x.line}` : ''}`);
    if (seen.has(at)) continue;
    seen.add(at);
    locs.push({ at, note: multi ? m(x.title) : '' });
  }
  return locs;
}

function renderProblem(p: ProblemView): string {
  const steps = stepsFor(p);
  const locs = locationsOf(p);
  const evidence = uniq(p.items.flatMap((x) => (x.evidences?.length ? x.evidences : [x.evidence])).filter(Boolean).map(one)).slice(0, 8);
  const meta = [SEVERITY_WORD[p.severity], whereOf(locs.map((l) => l.at)), m(p.effort), p.id].filter(Boolean).join(' · ');
  const leak = p.leak ? `<p><b>If it was already used.</b> ${t(p.leak.replace(/^If this leaked: /, ''))}</p>` : '';
  const help = p.action.type === 'fix' ? `<p><b>Let Stanch help.</b> Run <code>${t(p.action.text)}</code> in Claude Code.</p>` : '';
  const keys = p.keys.length ? `<p><b>Keys to rotate, each one separately</b></p><ul>${p.keys.map((k) => `<li><code>${t(k)}</code></li>`).join('')}</ul>` : '';
  const seen = evidence.length ? `<p><b>What we saw</b> (secrets masked)</p><ul>${evidence.map((x) => `<li><code>${t(x)}</code></li>`).join('')}</ul>` : '';
  return `<li class="item" id="${t(p.id)}">
<p class="title">${t(p.head)}</p>
<p class="do"><span>Do this</span> ${t(steps[0] ?? '')}</p>
<p class="meta">${esc(meta)}</p>
<details><summary>Details</summary>
<p><b>Why it matters.</b> ${t(p.why)}</p>
<p><b>Who fixes it.</b> ${t(p.who)}</p>
<p><b>Steps</b></p><ol>${steps.map((x) => `<li>${esc(x)}</li>`).join('')}</ol>
${leak}${help}
${keys}
<p><b>Where</b></p><ul>${locs.map((l) => `<li><code>${esc(l.at)}</code>${l.note ? ` ${esc(l.note)}` : ''}</li>`).join('')}</ul>
${seen}
<p class="meta">${t(p.state)}. Found by ${t(found(p.items))}.</p>
</details>
</li>`;
}

function renderGroup(name: string, note: string, problems: ProblemView[]): string {
  if (!problems.length) return '';
  return `<section><h2>${esc(name)} <span class="n">${problems.length}</span></h2><p class="note">${esc(note)}</p><ol class="list">${problems.map(renderProblem).join('\n')}</ol></section>`;
}

function renderVerdict(w: View, hasToday: boolean): string {
  const open = w.openNow
    ? `${plural(w.openNow, 'problem')} ${w.openNow === 1 ? 'leaves' : 'leave'} customer data, keys or accounts open to anyone today.${hasToday ? ' Start with <b>Do today</b> below.' : ''}`
    : w.total
      ? 'Stanch found nothing confirmed that is open to anyone today. The problems below still need fixing.'
      : `${t(w.headline)}.`;
  const c = w.counts;
  const counts = w.total ? `<p class="muted">${plural(w.total, 'problem')} in all. ${c.critical} critical, ${c.high} high, ${c.medium} medium, ${c.low} low.</p>` : '';
  return `<div class="verdict">
<p class="big">${t(w.label)}</p>
<p>${open}</p>
${counts}
</div>`;
}

function renderFixFirst(w: View): string {
  const { items, more, none } = w.fixFirst;
  if (none) return w.verdict === 'inconclusive' ? '' : '<p class="muted">No critical or high problems were found.</p>';
  const rows = items.map((x) => `<li><b>${t(x.title)}</b>${x.file ? ` in <code>${t(x.file)}</code>` : ''}. First: ${t(x.first)}</li>`).join('');
  return `<section class="first"><h3>Fix these first</h3><ol class="list">${rows}</ol><p class="note">${more ? `${more} more critical or high problem${more > 1 ? 's are' : ' is'} listed below.` : 'All critical or high problems are in this list. Every other problem is listed below.'}</p></section>`;
}

function renderSection(s: Section): string {
  const terms = s.terms ? `<dl>${s.terms.map((x) => `<dt>${t(x.term)}</dt><dd>${t(x.def)}</dd>`).join('')}</dl>` : '';
  const code = s.code ? `<ul>${s.code.map((x) => `<li><code>${t(x)}</code></li>`).join('')}</ul>` : '';
  const table = s.table ? `<table class="cov"><thead><tr>${s.table.head.map((x) => `<th>${t(x)}</th>`).join('')}</tr></thead><tbody>${s.table.rows.map((r) => `<tr>${r.map((x) => `<td>${t(x)}</td>`).join('')}</tr>`).join('')}</tbody></table>` : '';
  const body = `${paragraphs(s.p)}${table}${terms}${code}${paragraphs(s.p2)}${list(s.ul ?? [])}`;
  return s.fold || s.terms ? `<details><summary>${t(s.h)}</summary>${body}</details>` : `<h3>${t(s.h)}</h3>${body}`;
}

function renderNeedHuman(w: View): string {
  const items = w.help.needHuman;
  if (!items.length) return '';
  return `<h3>${t(HELP.human)}</h3>\n<ul>\n${items.map((x) => `<li>${t(x.id)} ${t(x.title)}</li>`).join('\n')}\n</ul>`;
}

function renderAbout(w: View): string {
  const checked = w.checkedPlain.length ? `<p>${t(`Stanch looked at: ${w.checkedPlain.join(', ')}.`)}</p>` : '<p>Nothing was recorded as checked.</p>';
  const sections = overviewData(w).map(renderSection).join('\n');
  return `<section><h2>About this check</h2>
<h3>What we checked</h3>
${checked}
${renderNeedHuman(w)}
${sections}
</section>`;
}

function renderFacts(meta: ReportMeta | undefined, light: boolean): string {
  const row = (label: string, value: string): string => `<tr><td>${label}</td><td>${value}</td></tr>`;
  const rows = [
    meta?.client ? row('Client', t(meta.client)) : '',
    meta ? row('Repository', `<code>${t(meta.project)}</code>${meta.commit ? ` at commit <code>${t(meta.commit)}</code>` : ''}`) : '',
    meta ? row('Checked on', `${t(meta.checkedOn)}, ${light ? 'light' : 'full'} check`) : '',
    row('Objective', t(meta?.objective ?? DEFAULT_OBJECTIVE)),
    meta?.codeDeletedOn ? row('Code copy', `Deleted from our machine on ${t(meta.codeDeletedOn)}`) : '',
  ].filter(Boolean);
  return `<table>\n${rows.join('\n')}\n</table>`;
}

export function renderHtml(input: ReportInput): string {
  const w = buildView(input);
  const all = [...w.top, ...w.classes.flatMap((c) => c.problems)];
  const byGroup = GROUPS.map((g) => ({ ...g, problems: all.filter((p) => p.urgency === g.name) }));
  const hasToday = byGroup.some((g) => g.name === 'Do today' && g.problems.length > 0);
  const projectName = input.meta?.project ?? 'Launch check';
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="light dark"><title>Stanch report: ${t(projectName)}</title><style>${CSS}</style></head><body><div class="wrap">
<p class="brand">Stanch · Launch check</p>
<h1>${t(projectName)}</h1>
${renderFacts(input.meta, w.light)}
${renderVerdict(w, hasToday)}
${renderFixFirst(w)}
${byGroup.map((g) => renderGroup(g.name, g.note, g.problems)).join('\n')}
${renderAbout(w)}
<footer>
<p>${t(w.caveat)}</p>
<p>${t(HELP.one)}</p>
</footer>
</div></body></html>
`;
}
