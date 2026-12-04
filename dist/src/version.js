import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
let cached;
/** The Stanch version that is running, read from the package.json that ships beside the code (the source of truth), never typed here. */
export function stanchVersion() {
    if (cached !== undefined)
        return cached;
    let dir = path.dirname(fileURLToPath(import.meta.url));
    for (let i = 0; i < 6; i++) {
        try {
            const pkg = JSON.parse(fs.readFileSync(path.join(dir, 'package.json'), 'utf8'));
            if (typeof pkg === 'object' && pkg !== null && 'name' in pkg && pkg.name === 'stanch' && 'version' in pkg && typeof pkg.version === 'string') {
                cached = pkg.version;
                return cached;
            }
        }
        catch { /* keep walking up */ }
        dir = path.dirname(dir);
    }
    cached = 'unknown';
    return cached;
}
