/**
 * Linear matchers for patterns that come from the scanned repo (route patterns, globs, rewrite sources).
 * None of them is ever compiled into a JavaScript RegExp: a repo controls these strings, and a regex built from them can
 * backtrack for as long as the repo likes. Every pattern becomes a short token list, and one table walk (pattern tokens by text
 * characters, O(tokens x text)) decides the match. The tokens are exactly the pieces the old regexes were built from.
 */
/** `.` in a regex: anything but a line terminator. */
const isDot = (ch) => ch !== '\n' && ch !== '\r' && ch !== ' ' && ch !== ' ';
/** The case folding a case-insensitive regex uses (ECMAScript Canonicalize, no unicode flag): one character in, one character out. */
function canon(ch) {
    const up = ch.toUpperCase();
    if (up.length !== 1)
        return ch;
    return ch.charCodeAt(0) >= 128 && up.charCodeAt(0) < 128 ? ch : up;
}
const notSlash = (ch) => ch !== '/';
function compile(tokens, ignoreCase) {
    const toks = [];
    for (const t of tokens) {
        const last = toks[toks.length - 1];
        // a repeat of the same wildcard adds nothing: [^/]*[^/]* is [^/]*, and so on
        if (last && ((last.k === 'star' && t.k === 'star' && last.dot === t.dot) || (last.k === 'gs' && t.k === 'gs')))
            continue;
        toks.push(t);
    }
    return (input) => {
        let text = input;
        if (ignoreCase) {
            text = '';
            for (let i = 0; i < input.length; i++)
                text += canon(input.charAt(i));
        }
        const n = text.length;
        let prev = new Uint8Array(n + 1);
        prev[0] = 1;
        for (const t of toks) {
            const cur = new Uint8Array(n + 1);
            let run = 0; // state of the repeating part for gs and tail tokens
            let run2 = 0;
            if (t.k === 'star' || t.k === 'opt' || t.k === 'gs' || (t.k === 'tail' && t.opt))
                cur[0] = prev[0] ?? 0;
            for (let i = 1; i <= n; i++) {
                const ch = text.charAt(i - 1);
                switch (t.k) {
                    case 'lit':
                        cur[i] = prev[i - 1] && ch === (ignoreCase ? canon(t.c) : t.c) ? 1 : 0;
                        break;
                    case 'any':
                        cur[i] = prev[i - 1] && notSlash(ch) ? 1 : 0;
                        break;
                    case 'star':
                        cur[i] = prev[i] || (cur[i - 1] && (t.dot ? isDot(ch) : notSlash(ch))) ? 1 : 0;
                        break;
                    case 'opt':
                        cur[i] = prev[i] || (prev[i - 1] && ch === t.c) ? 1 : 0;
                        break;
                    case 'gs': {
                        // run = the text before this character can sit inside the ".*" part that precedes a "/"
                        run = (prev[i - 1] || (run && isDot(text.charAt(i - 2)))) ? 1 : 0;
                        cur[i] = prev[i] || (ch === '/' && run) ? 1 : 0;
                        break;
                    }
                    case 'tail': {
                        const inClass = t.dot ? isDot : notSlash;
                        // run: a "/" was read after a match of the previous tokens and every character since is in the class
                        const opened = ch === '/' && prev[i - 1] ? 1 : 0;
                        run2 = (i >= 2 && text.charAt(i - 2) === '/' && prev[i - 2] && inClass(ch)) || (run2 && inClass(ch)) ? 1 : 0;
                        run = (opened || (run && inClass(ch))) ? 1 : 0;
                        const body = t.min === 1 ? run2 : run;
                        cur[i] = (t.opt && prev[i]) || body ? 1 : 0;
                        break;
                    }
                }
            }
            prev = cur;
        }
        return prev[n] === 1;
    };
}
const star = (dot) => ({ k: 'star', dot });
const lit = (c) => ({ k: 'lit', c });
/** `[^/]+` */
const segment = () => [{ k: 'any' }, star(false)];
const literal = (text) => {
    const out = [];
    for (let i = 0; i < text.length; i++)
        out.push(lit(text.charAt(i)));
    return out;
};
/** Glob matcher: `**` crosses folders, `*` and `?` do not, `**` + `/` also matches nothing. Case-insensitive like the old regex. */
export function globMatcher(glob) {
    const tokens = [];
    for (let index = 0; index < glob.length; index++) {
        const char = glob.charAt(index);
        if (char === '*' && glob.charAt(index + 1) === '*') {
            if (glob.charAt(index + 2) === '/') {
                tokens.push({ k: 'gs' });
                index += 2;
            }
            else {
                tokens.push(star(true));
                index += 1;
            }
        }
        else if (char === '*')
            tokens.push(star(false));
        else if (char === '?')
            tokens.push({ k: 'any' });
        else
            tokens.push(lit(char));
    }
    return compile(tokens, true);
}
/**
 * Route-pattern matcher for `/blog/*slug`, `/docs/*p?`, `/u/:id`. At most one catch-all is honoured (the first one; Next allows one
 * and it ends the path). Any later `*` segment reads as a plain parameter. A trailing slash is accepted.
 */
export function routeMatcher(pattern) {
    if (pattern === '/')
        return (url) => url === '/';
    const tokens = [];
    let catchAll = false;
    for (const seg of pattern.split('/').filter(Boolean)) {
        const star1 = seg.startsWith('*');
        const optional = seg.endsWith('?');
        if (star1 && !catchAll) {
            catchAll = true;
            tokens.push({ k: 'tail', dot: true, min: 1, opt: optional });
        }
        else if (star1) {
            if (optional)
                tokens.push({ k: 'tail', dot: false, min: 1, opt: true });
            else
                tokens.push(lit('/'), ...segment());
        }
        else if (seg.startsWith(':'))
            tokens.push(lit('/'), ...segment());
        else
            tokens.push(lit('/'), ...literal(seg));
    }
    if (tokens.length === 0)
        tokens.push(lit('/'));
    tokens.push({ k: 'opt', c: '/' });
    return compile(tokens, false);
}
const ROUTE_PARAMETER = /^:\w+([*+?])?/;
/**
 * Matcher for a Next rewrite `source` such as `/docs/:slug*`. A `(...)` group is never compiled: a group that follows a `:name`
 * belongs to that parameter, a lone group is one plain parameter segment, and either one that mentions `.` or `/` may span folders.
 * So the link check may accept a link it cannot verify, which errs toward no false broken-link claim.
 */
export function rewriteMatcher(source) {
    const tokens = [];
    let i = 0;
    let lastParam = false;
    while (i < source.length) {
        const param = ROUTE_PARAMETER.exec(source.slice(i));
        if (param) {
            const modifier = param[1];
            if (modifier) {
                const last = tokens[tokens.length - 1];
                if (last?.k === 'lit' && last.c === '/')
                    tokens.pop();
            }
            if (modifier === '*')
                tokens.push({ k: 'tail', dot: true, min: 0, opt: true });
            else if (modifier === '+')
                tokens.push({ k: 'tail', dot: true, min: 1, opt: false });
            else if (modifier === '?')
                tokens.push({ k: 'tail', dot: false, min: 1, opt: true });
            else
                tokens.push(...segment());
            lastParam = !modifier;
            i += param[0].length;
            continue;
        }
        const char = source.charAt(i);
        const close = char === '(' ? source.indexOf(')', i) : -1;
        if (close !== -1) {
            const spans = /[./]/.test(source.slice(i + 1, close));
            if (lastParam) {
                if (spans) {
                    tokens.pop();
                    tokens.push(star(true));
                }
            }
            else
                tokens.push(...(spans ? [star(true)] : segment()));
            lastParam = false;
            i = close + 1;
            continue;
        }
        tokens.push(lit(char));
        lastParam = false;
        i++;
    }
    tokens.push({ k: 'opt', c: '/' });
    return compile(tokens, false);
}
