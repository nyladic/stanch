import { open } from '../src/store/index.js';
import { sweepStanch } from '../src/envelope.js';
import { describeError } from '../src/errors.js';
import { statusScreen } from '../src/cli/screens.js';
import { show, showError } from '../src/cli/ui.js';
export function runStatus(args = [], out = process.stdout, err = process.stderr) {
    try {
        sweepStanch(args[0] ?? '.');
        const store = open(args[0] ?? '.', { readonly: true });
        show(statusScreen({ records: store.list(), next: store.next(), inconclusive: store.lastRun()?.complete === false }), out);
        return 0;
    }
    catch (e) {
        showError(describeError(e), err);
        return 2;
    }
}
