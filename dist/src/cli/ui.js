// The one place Stanch's terminal text is laid out and coloured, in the style Tabstop and Connect share: a header line,
// fact rows in a fixed column, numbered items, one closing sentence, and colour only on a real terminal.
import { readEnv } from '../env.js';
import { maskSecrets } from '../secret.js';
/** Width of the label column of a fact row. */
const KEY_COLUMN = 12;
/** Width of a screen that is not shown on a terminal. */
const PIPED_WIDTH = 96;
const SGR = { bold: '1', dim: '2', red: '31', redBold: '1;31' };
const BLUE = { trueColor: '1;38;2;91;108;255', color256: '1;38;5;63', plain: '1' };
/** How one stream is drawn. Each stream decides alone, so a pipe has no colour even when the other stream is a terminal. */
export function lookOf(out, env = readEnv) {
    const term = env('TERM') ?? '';
    const color = out.isTTY === true && !env('NO_COLOR') && term !== 'dumb';
    const depth = (env('COLORTERM') ?? '').toLowerCase();
    const blue = depth === 'truecolor' || depth === '24bit' ? BLUE.trueColor : term.includes('256color') ? BLUE.color256 : BLUE.plain;
    return { color, blue, width: out.isTTY === true && out.columns ? out.columns : PIPED_WIDTH };
}
export const row = (label, value) => ({ kind: 'row', label, value });
export const exactRow = (label, value) => ({ kind: 'row', label, value, exact: true });
export const heading = (text) => ({ kind: 'heading', text });
export const needsYou = (text) => ({ kind: 'heading', text, needsYou: true });
export const item = (text, where) => (where === undefined ? { kind: 'item', text } : { kind: 'item', text, where });
export const text = (content) => ({ kind: 'text', text: content });
export const bold = (content) => ({ kind: 'text', text: content, tone: 'bold' });
export const code = (content) => ({ kind: 'code', text: content });
const CONTROL = /[\u0000-\u001f\u007f-\u009f]+/g;
/** Text that is safe to print: secrets masked, and nothing in it that could move the cursor or change colours. */
const clean = (raw) => maskSecrets(raw).replace(CONTROL, ' ').trim();
/** Words on lines of at most `width` cells. A word longer than that, such as a path, stays whole. */
function wrap(content, width) {
    const lines = [];
    let line = '';
    for (const word of content.split(' ').filter(Boolean)) {
        if (line === '')
            line = word;
        else if (line.length + 1 + word.length <= width)
            line += ` ${word}`;
        else {
            lines.push(line);
            line = word;
        }
    }
    return line === '' ? lines : [...lines, line];
}
function drawGroup(lines, look) {
    const paint = (code, content) => (look.color && content !== '' ? `\x1b[${code}m${content}\x1b[0m` : content);
    const rows = lines.filter((line) => line.kind === 'row');
    // A table of commands may hold labels wider than the column; the whole group moves over together.
    const column = Math.max(KEY_COLUMN, ...rows.map((line) => clean(line.label).length + 2));
    let count = 0;
    return lines.flatMap((line) => {
        switch (line.kind) {
            case 'row': {
                const head = clean(line.label).padEnd(column);
                const value = clean(line.value);
                return (line.exact === true ? [value] : wrap(value, look.width - column)).map((part, i) => (i === 0 ? paint(SGR.dim, head) : ' '.repeat(column)) + part);
            }
            case 'heading': return [paint(line.needsYou === true ? SGR.redBold : look.blue, clean(line.text))];
            case 'item': {
                count += 1;
                const head = `${count}. `;
                const pad = ' '.repeat(head.length);
                const words = wrap(clean(line.text), look.width - head.length).map((part, i) => (i === 0 ? head : pad) + part);
                return line.where === undefined ? words : [...words, pad + paint(SGR.dim, clean(line.where))];
            }
            case 'text': return wrap(clean(line.text), look.width).map((part) => (line.tone === undefined ? part : paint(SGR[line.tone], part)));
            case 'code': return [`  ${clean(line.text)}`];
            default: return line;
        }
    });
}
export function draw(screen, look) {
    const paint = (code, content) => (look.color ? `\x1b[${code}m${content}\x1b[0m` : content);
    const header = screen.view === undefined ? [] : [[[paint(SGR.bold, 'Stanch'), ...screen.view.map((fact) => paint(SGR.dim, clean(fact)))].join(paint(SGR.dim, ' · '))]];
    const groups = screen.groups.map((group) => drawGroup(group, look)).filter((lines) => lines.length > 0);
    return [...header, ...groups].map((lines) => lines.join('\n')).join('\n\n') + '\n';
}
export const show = (screen, out) => { out.write(draw(screen, lookOf(out))); };
/** What went wrong and what to do next, as plain sentences in red. */
export const showError = (message, out) => { show({ groups: [[{ kind: 'text', text: message, tone: 'red' }]] }, out); };
export const plural = (n, one) => `${n} ${one}${n === 1 ? '' : 's'}`;
