// The one place Stanch's terminal text is laid out and coloured, in the style Tabstop and Connect share: a header line,
// fact rows in a fixed column, numbered items, one closing sentence, and colour only on a real terminal.
import { readEnv } from '../env.js';
import { maskSecrets } from '../secret.js';

/** Width of the label column of a fact row. */
const KEY_COLUMN = 12;
/** Width of a screen that is not shown on a terminal. */
const PIPED_WIDTH = 96;

const SGR = { bold: '1', dim: '2', red: '31', redBold: '1;31' } as const;
const BLUE = { trueColor: '1;38;2;91;108;255', color256: '1;38;5;63', plain: '1' } as const;

export type Line =
  /** `exact` keeps a path or an id as it is, on one line. */
  | { kind: 'row'; label: string; value: string; exact?: boolean }
  | { kind: 'heading'; text: string; needsYou?: boolean }
  /** `where` is a file and line, shown under the text and never wrapped. */
  | { kind: 'item'; text: string; where?: string }
  | { kind: 'text'; text: string; tone?: 'bold' | 'red' }
  /** A command or a path, indented and never wrapped. */
  | { kind: 'code'; text: string };

/** A screen is a header and groups of lines, with one blank line between groups. A screen without a view has no header. */
export interface Screen { view?: readonly string[]; groups: readonly (readonly Line[])[] }

export interface Look { color: boolean; blue: string; width: number }

/** What a screen is written to. Standard output and error are both one. */
export interface Out { write(text: string): unknown; isTTY?: boolean; columns?: number }

/** How one stream is drawn. Each stream decides alone, so a pipe has no colour even when the other stream is a terminal. */
export function lookOf(out: Out, env: (name: string) => string | undefined = readEnv): Look {
  const term = env('TERM') ?? '';
  const color = out.isTTY === true && !env('NO_COLOR') && term !== 'dumb';
  const depth = (env('COLORTERM') ?? '').toLowerCase();
  const blue = depth === 'truecolor' || depth === '24bit' ? BLUE.trueColor : term.includes('256color') ? BLUE.color256 : BLUE.plain;
  return { color, blue, width: out.isTTY === true && out.columns ? out.columns : PIPED_WIDTH };
}

export const row = (label: string, value: string): Line => ({ kind: 'row', label, value });
export const exactRow = (label: string, value: string): Line => ({ kind: 'row', label, value, exact: true });
export const heading = (text: string): Line => ({ kind: 'heading', text });
export const needsYou = (text: string): Line => ({ kind: 'heading', text, needsYou: true });
export const item = (text: string, where?: string): Line => (where === undefined ? { kind: 'item', text } : { kind: 'item', text, where });
export const text = (content: string): Line => ({ kind: 'text', text: content });
export const bold = (content: string): Line => ({ kind: 'text', text: content, tone: 'bold' });
export const code = (content: string): Line => ({ kind: 'code', text: content });

const CONTROL = /[\u0000-\u001f\u007f-\u009f]+/g;
/** Text that is safe to print: secrets masked, and nothing in it that could move the cursor or change colours. */
const clean = (raw: string): string => maskSecrets(raw).replace(CONTROL, ' ').trim();

/** Words on lines of at most `width` cells. A word longer than that, such as a path, stays whole. */
function wrap(content: string, width: number): string[] {
  const lines: string[] = [];
  let line = '';
  for (const word of content.split(' ').filter(Boolean)) {
    if (line === '') line = word;
    else if (line.length + 1 + word.length <= width) line += ` ${word}`;
    else { lines.push(line); line = word; }
  }
  return line === '' ? lines : [...lines, line];
}

function drawGroup(lines: readonly Line[], look: Look): string[] {
  const paint = (code: string, content: string): string => (look.color && content !== '' ? `\x1b[${code}m${content}\x1b[0m` : content);
  const rows = lines.filter((line) => line.kind === 'row');
  // A table of commands may hold labels wider than the column; the whole group moves over together.
  const column = Math.max(KEY_COLUMN, ...rows.map((line) => clean(line.label).length + 2));
  let count = 0;
  return lines.flatMap((line): string[] => {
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
      default: return line satisfies never;
    }
  });
}

export function draw(screen: Screen, look: Look): string {
  const paint = (code: string, content: string): string => (look.color ? `\x1b[${code}m${content}\x1b[0m` : content);
  const header = screen.view === undefined ? [] : [[[paint(SGR.bold, 'Stanch'), ...screen.view.map((fact) => paint(SGR.dim, clean(fact)))].join(paint(SGR.dim, ' · '))]];
  const groups = screen.groups.map((group) => drawGroup(group, look)).filter((lines) => lines.length > 0);
  return [...header, ...groups].map((lines) => lines.join('\n')).join('\n\n') + '\n';
}

export const show = (screen: Screen, out: Out): void => { out.write(draw(screen, lookOf(out))); };

/** What went wrong and what to do next, as plain sentences in red. */
export const showError = (message: string, out: Out): void => { show({ groups: [[{ kind: 'text', text: message, tone: 'red' }]] }, out); };

export const plural = (n: number, one: string): string => `${n} ${one}${n === 1 ? '' : 's'}`;
