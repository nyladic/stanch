import { STATUSES } from '../src/config.js';
import { open } from '../src/store/index.js';
import { sweepStanch } from '../src/envelope.js';
import { maskSecrets } from '../src/secret.js';
import { describeError } from '../src/errors.js';
export function runStatus(args = [], out = process.stdout, err = process.stderr) {
    try {
        sweepStanch(args[0] ?? '.');
        const s = open(args[0] ?? '.', { readonly: true });
        const all = s.list();
        if (!all.length) {
            out.write('No findings recorded. Run stanch report first.\n');
            return 0;
        }
        const lines = STATUSES.map((st) => [st, all.filter((r) => r.status === st).length]).filter(([, n]) => n).map(([st, n]) => `${st}: ${n}`);
        const run = s.lastRun();
        if (run && !run.complete)
            lines.push('Last run was inconclusive: nothing was marked gone.');
        const n = s.next();
        lines.push(n ? `Next: ${n.id} ${n.severity} ${n.title} (${n.file}:${n.line})` : 'Next: nothing open.');
        out.write(maskSecrets(lines.join('\n')) + '\n');
        return 0;
    }
    catch (e) {
        err.write(maskSecrets(`stanch status: ${describeError(e)}`) + '\n');
        return 2;
    }
}
