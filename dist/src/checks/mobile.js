import { mk, isTestPath, isExampleFile } from '../finding.js';
import { isPlaceholder } from '../secret.js';
import { isRulesFile } from '../langs.js';
import { isJs } from '../context.js';
export const id = 'mobile';
/** Source-only mobile checks: what a committed Android, iOS, Expo, Flutter or Firebase file says. Built apps are never read. */
const MAX_LINE = 1000;
const MAX_HINTS = 60;
const VALUE_MIN_LENGTH = 8;
const SECRET_NAME = /SECRET|PRIVATE|PASSWORD|PASSWD|SERVICE_?ROLE|MASTER/i;
const PUBLIC_NAME = /PUBLISHABLE|ANON|PUBLIC_KEY/i;
const TOKEN_KEY = /token|jwt|session|secret|passw|refresh|credential|api_?key/i;
const LOCAL_HOST = /^(?:localhost|127\.0\.0\.1|10\.0\.2\.2|\[?::1\]?|[\w-]+\.local)$/i;
const MANIFEST = /(?:^|\/)AndroidManifest\.xml$/;
const GRADLE = /(?:^|\/)build\.gradle(?:\.kts)?$/;
const PLIST = /(?:^|\/)Info\.plist$/;
const EXPO_CONFIG = /(?:^|\/)(?:app\.json|app\.config\.[cm]?[jt]s)$/;
const ENV_FILE = /(?:^|\/)\.env(?:\.[\w.-]+)?$/;
const STRINGS_XML = /(?:^|\/)res\/values[^/]*\/[^/]+\.xml$/;
const NETWORK_XML = /(?:^|\/)res\/xml\/[^/]+\.xml$/;
const DEBUG_SOURCE_SET = /(?:^|\/)src\/(?:debug|androidTest|test)\//;
const NATIVE_SOURCE = /\.(?:kt|kts|java)$/;
const PREMIUM_HINT = /\b(?:isPremium|is_premium|isPro|isSubscribed|hasPremium|hasEntitlement|premiumUnlocked|proUnlocked|isPurchased)\b|entitlements?\.active|\bcustomerInfo\b/;
const short = (line) => line.length <= MAX_LINE;
const mobileFile = (rel) => !isTestPath(rel) && !DEBUG_SOURCE_SET.test(rel);
/** The lines `index` to `index + count - 1` as one string, each cut off when it is absurdly long. */
const joined = (lines, index, count) => lines.slice(index, index + count).map((l) => l.slice(0, MAX_LINE)).join(' ');
/** The opening tag that starts on line `index`, read across up to three lines, or '' when the line opens none. */
function openingTag(lines, index) {
    const text = joined(lines, index, 3);
    const start = text.search(/<(?:base|domain)-config\b/);
    if (start < 0 || !(lines[index] ?? '').includes('-config'))
        return '';
    const end = text.indexOf('>', start);
    return end < 0 ? '' : text.slice(start, end + 1);
}
const hasValue = (value) => value.length >= VALUE_MIN_LENGTH && !isPlaceholder(value) && !/^[$@%]/.test(value);
function finding(ctx, check, f) {
    return mk(ctx, { check, resource: f.resource, severity: f.severity, confidence: f.confidence ?? 'certain', file: f.file.rel, line: f.line, title: f.title, evidence: f.evidence ?? f.file.lines[f.line - 1] ?? '', fix: f.fix });
}
// ---- what kind of mobile app this is, and what the AI passes should be handed
function detectPlatforms(ctx) {
    const platforms = new Set();
    const deps = { ...ctx.pkg?.dependencies, ...ctx.pkg?.devDependencies };
    if (deps['expo'])
        platforms.add('expo');
    if (deps['react-native'])
        platforms.add('react-native');
    if (/^[ \t]*flutter:|sdk:\s*flutter/m.test(ctx.byRel.get('pubspec.yaml')?.text ?? ''))
        platforms.add('flutter');
    for (const file of ctx.files) {
        if (!mobileFile(file.rel))
            continue;
        if (MANIFEST.test(file.rel) || (GRADLE.test(file.rel) && file.text.includes('com.android.')))
            platforms.add('android');
        if (PLIST.test(file.rel))
            platforms.add('ios');
        if (EXPO_CONFIG.test(file.rel) && /["']expo["']\s*:/.test(file.text))
            platforms.add('expo');
    }
    return [...platforms].sort();
}
function androidLinks(file, out) {
    file.lines.forEach((line, index) => {
        if (!short(line))
            return;
        const scheme = /<data\b[^>]*android:scheme\s*=\s*"([^"]+)"/.exec(line);
        if (!scheme)
            return;
        const host = /android:host\s*=\s*"([^"]+)"/.exec(line)?.[1];
        const verify = file.lines.slice(Math.max(0, index - 10), index + 1).some((l) => /<intent-filter\b[^>]*android:autoVerify\s*=\s*"true"/.test(l));
        out.push({ file: file.rel, line: index + 1, kind: 'android-intent', value: host ? `${scheme[1] ?? ''}://${host}` : scheme[1] ?? '', autoVerify: verify });
    });
}
function plistLinks(file, out) {
    let inSchemes = false;
    file.lines.forEach((line, index) => {
        if (!short(line))
            return;
        if (line.includes('<key>CFBundleURLSchemes</key>'))
            inSchemes = true;
        else if (inSchemes && line.includes('</array>'))
            inSchemes = false;
        const value = /<string>([^<]+)<\/string>/.exec(line)?.[1];
        if (inSchemes && value)
            out.push({ file: file.rel, line: index + 1, kind: 'ios-url-scheme', value });
        else if (value?.startsWith('applinks:'))
            out.push({ file: file.rel, line: index + 1, kind: 'ios-associated-domain', value });
    });
}
/** Mobile platforms found and the leads the AI passes get: client-side premium flags and the deep links the app declares. */
export function collectMobile(ctx) {
    const cached = ctx.cache.mobile;
    if (cached)
        return cached;
    const platforms = detectPlatforms(ctx);
    const info = { platforms, premiumHints: [], deepLinks: [] };
    ctx.cache.mobile = info;
    if (platforms.length === 0)
        return info;
    for (const file of ctx.files) {
        if (!mobileFile(file.rel))
            continue;
        if (MANIFEST.test(file.rel))
            androidLinks(file, info.deepLinks);
        else if (PLIST.test(file.rel))
            plistLinks(file, info.deepLinks);
        else if (EXPO_CONFIG.test(file.rel)) {
            file.lines.forEach((line, index) => {
                const scheme = short(line) ? /"scheme"\s*:\s*"([^"]+)"/.exec(line)?.[1] : undefined;
                if (scheme)
                    info.deepLinks.push({ file: file.rel, line: index + 1, kind: 'expo-scheme', value: scheme });
            });
        }
        else if (/\.(?:dart|kt|java|swift)$/.test(file.rel) || isJs(file.rel)) {
            for (const [index, line] of file.lines.entries()) {
                if (info.premiumHints.length >= MAX_HINTS)
                    break;
                if (short(line) && PREMIUM_HINT.test(line))
                    info.premiumHints.push({ file: file.rel, line: index + 1 });
            }
        }
    }
    return info;
}
// ---- bundled keys
function bundledKeys(ctx, out) {
    const seen = new Map();
    const note = (file, line, name, literal, how) => {
        const key = `${file.rel}\0${name}`;
        if (seen.has(key))
            return;
        seen.set(key, finding(ctx, 'secrets.mobile_bundled_key', { file, line, resource: name, severity: literal ? 'high' : 'medium', confidence: literal ? 'certain' : 'likely',
            title: `${name} is ${how}, so anyone who downloads the app can read it`, evidence: `${name}${literal ? ' (a value is set, not shown)' : ''}`,
            fix: 'Keep this value on a server and call the server from the app. Rotate the key if it was ever shipped in a build.' }));
    };
    const exposedName = (name) => SECRET_NAME.test(name) && !PUBLIC_NAME.test(name) && !/SERVICE_?ROLE/i.test(name);
    for (const file of ctx.files) {
        if (isTestPath(file.rel) || isExampleFile(file.rel))
            continue;
        if (ENV_FILE.test(file.rel)) {
            file.lines.forEach((line, index) => {
                const declared = short(line) ? /^\s*(?:export\s+)?EXPO_PUBLIC_([A-Z0-9_]+)\s*=\s*['"]?([^'"\s#]*)/.exec(line) : null;
                if (declared && exposedName(declared[1] ?? ''))
                    note(file, index + 1, `EXPO_PUBLIC_${declared[1] ?? ''}`, hasValue(declared[2] ?? ''), 'copied into the app bundle as plain text by the EXPO_PUBLIC_ prefix');
            });
        }
        else if (isJs(file.rel)) {
            file.lines.forEach((line, index) => {
                if (!short(line))
                    return;
                for (const used of line.matchAll(/\bEXPO_PUBLIC_([A-Z0-9_]+)\b/g))
                    if (exposedName(used[1] ?? ''))
                        note(file, index + 1, `EXPO_PUBLIC_${used[1] ?? ''}`, false, 'read through the EXPO_PUBLIC_ prefix, which copies it into the app bundle as plain text');
            });
        }
        if (file.rel.endsWith('.dart')) {
            file.lines.forEach((line, index) => {
                const name = short(line) ? /fromEnvironment\(\s*['"]([A-Za-z0-9_]+)['"]/.exec(line)?.[1] : undefined;
                if (name && exposedName(name))
                    note(file, index + 1, name, false, 'read with fromEnvironment, which compiles its value into the app');
            });
        }
        if (file.text.includes('dart-define')) {
            file.lines.forEach((line, index) => {
                if (!short(line))
                    return;
                for (const define of line.matchAll(/--dart-define=([A-Za-z0-9_]+)=([^\s'"]*)/g))
                    if (exposedName(define[1] ?? ''))
                        note(file, index + 1, define[1] ?? '', hasValue(define[2] ?? ''), 'passed with --dart-define, which compiles its value into the app');
            });
        }
        if (PLIST.test(file.rel)) {
            file.lines.forEach((line, index) => {
                const name = short(line) ? /<key>([^<]+)<\/key>/.exec(line)?.[1] : undefined;
                const value = name ? /<string>([^<]*)<\/string>/.exec(file.lines[index + 1] ?? '')?.[1] : undefined;
                if (name && value !== undefined && SECRET_NAME.test(name) && !PUBLIC_NAME.test(name) && hasValue(value))
                    note(file, index + 1, name, true, 'stored in Info.plist, which ships inside the app');
            });
        }
        if (STRINGS_XML.test(file.rel)) {
            file.lines.forEach((line, index) => {
                const entry = short(line) ? /<string\s+name="([^"]+)"[^>]*>([^<]*)<\/string>/.exec(line) : null;
                if (entry && SECRET_NAME.test(entry[1] ?? '') && !PUBLIC_NAME.test(entry[1] ?? '') && hasValue(entry[2] ?? ''))
                    note(file, index + 1, entry[1] ?? '', true, 'stored in the Android string resources, which ship inside the app');
            });
        }
    }
    out.push(...seen.values());
}
// ---- token storage
function tokenStorage(ctx, out) {
    for (const file of ctx.files) {
        if (isTestPath(file.rel))
            continue;
        let pattern = null;
        if (isJs(file.rel))
            pattern = /\bAsyncStorage\.(?:setItem|multiSet)\(\s*\[?\s*\[?\s*['"`]([^'"`]+)['"`]/;
        else if (file.rel.endsWith('.dart') && /shared_preferences|SharedPreferences/.test(file.text))
            pattern = /\.set(?:String|StringList)\(\s*['"]([^'"]+)['"]/;
        else if (NATIVE_SOURCE.test(file.rel) && file.text.includes('SharedPreferences') && !/Encrypted(?:SharedPreferences|File)/.test(file.text))
            pattern = /\.putString\(\s*"([^"]+)"/;
        else if (file.rel.endsWith('.swift'))
            pattern = /UserDefaults\.\w+\.set\([^,\n]{1,120},\s*forKey:\s*"([^"]+)"/;
        if (!pattern)
            continue;
        file.lines.forEach((line, index) => {
            const key = short(line) ? pattern.exec(line)?.[1] : undefined;
            if (key && TOKEN_KEY.test(key)) {
                out.push(finding(ctx, 'config.mobile_token_storage', { file, line: index + 1, resource: key, severity: 'medium',
                    title: `A sign-in value (${key}) is saved in plain storage that other apps and backups can read`,
                    fix: 'Save tokens in the secure store instead: Keychain or EncryptedSharedPreferences natively, expo-secure-store in Expo, flutter_secure_storage in Flutter.' }));
            }
        });
    }
}
// ---- cleartext, ATS and debuggable
function cleartext(ctx, out) {
    for (const file of ctx.files) {
        if (!mobileFile(file.rel))
            continue;
        const fix = 'Use https for every address, and allow cleartext only for local development hosts such as localhost.';
        if (MANIFEST.test(file.rel) || EXPO_CONFIG.test(file.rel)) {
            file.lines.forEach((line, index) => {
                if (short(line) && /usesCleartextTraffic["']?\s*[=:]\s*["']?true\b/.test(line))
                    out.push(finding(ctx, 'config.android_cleartext', { file, line: index + 1, resource: 'usesCleartextTraffic', severity: 'medium', title: 'The Android app is allowed to send data over plain http', fix }));
            });
        }
        else if (NETWORK_XML.test(file.rel) && file.text.includes('<network-security-config')) {
            file.lines.forEach((line, index) => {
                const tag = short(line) ? openingTag(file.lines, index) : '';
                if (!/^<(?:base|domain)-config\b/.test(tag) || !/cleartextTrafficPermitted\s*=\s*"true"/.test(tag))
                    return;
                if (line.includes('<base-config')) {
                    out.push(finding(ctx, 'config.android_cleartext', { file, line: index + 1, resource: 'base-config', severity: 'medium', title: 'The Android network config allows plain http for every address', fix }));
                    return;
                }
                const domains = [...file.lines.slice(index, index + 12).join(' ').split('</domain-config>')[0]?.matchAll(/<domain\b[^>]*>\s*([^<\s]+)\s*<\/domain>/g) ?? []].map((m) => m[1] ?? '');
                const remote = domains.find((d) => !LOCAL_HOST.test(d));
                if (remote)
                    out.push(finding(ctx, 'config.android_cleartext', { file, line: index + 1, resource: remote, severity: 'medium', title: `The Android network config allows plain http to ${remote}`, fix }));
            });
        }
    }
}
function atsExceptions(ctx, out) {
    const fix = 'Remove the exception and serve the address over https. If one old server cannot, name only that domain and plan to remove it.';
    for (const file of ctx.files) {
        if (!mobileFile(file.rel))
            continue;
        if (PLIST.test(file.rel)) {
            const stack = [];
            let lastKey = '';
            file.lines.forEach((line, index) => {
                if (!short(line))
                    return;
                const key = /<key>([^<]+)<\/key>/.exec(line)?.[1];
                if (key)
                    lastKey = key;
                if (line.includes('<dict>'))
                    stack.push(lastKey);
                if (line.includes('</dict>'))
                    stack.pop();
                if (!key || !(file.lines[index + 1] ?? '').trim().startsWith("<true/>"))
                    return;
                if (/^NSAllowsArbitraryLoads(?:InWebContent|ForMedia)?$/.test(key))
                    out.push(finding(ctx, 'config.ios_ats_exception', { file, line: index + 1, resource: key, severity: 'medium', title: `${key} turns off the iOS rule that requires https`, fix }));
                else if (key === 'NSExceptionAllowsInsecureHTTPLoads') {
                    const domain = stack.at(-1) ?? '';
                    if (!LOCAL_HOST.test(domain))
                        out.push(finding(ctx, 'config.ios_ats_exception', { file, line: index + 1, resource: domain || key, severity: 'medium', title: `The iOS app may use plain http for ${domain || 'a domain'}`, fix }));
                }
            });
        }
        else if (EXPO_CONFIG.test(file.rel)) {
            file.lines.forEach((line, index) => {
                if (short(line) && /"NSAllowsArbitraryLoads(?:InWebContent|ForMedia)?"\s*:\s*true/.test(line))
                    out.push(finding(ctx, 'config.ios_ats_exception', { file, line: index + 1, resource: 'NSAllowsArbitraryLoads', severity: 'medium', title: 'NSAllowsArbitraryLoads turns off the iOS rule that requires https', fix }));
            });
        }
    }
}
function debuggable(ctx, out) {
    const fix = 'Remove debuggable from the release build. Only the debug build type may be debuggable.';
    for (const file of ctx.files) {
        if (!mobileFile(file.rel))
            continue;
        if (MANIFEST.test(file.rel)) {
            file.lines.forEach((line, index) => {
                if (short(line) && /android:debuggable\s*=\s*"true"/.test(line))
                    out.push(finding(ctx, 'config.android_debuggable', { file, line: index + 1, resource: 'android:debuggable', severity: 'high', title: 'The Android app is marked debuggable, so anyone can attach a debugger and read its data', fix }));
            });
        }
        else if (GRADLE.test(file.rel)) {
            let depth = 0;
            let releaseDepth = null;
            file.lines.forEach((line, index) => {
                if (!short(line))
                    return;
                if (releaseDepth === null && /\brelease\b["')\s]*(?:->\s*)?\{/.test(line))
                    releaseDepth = depth;
                else if (releaseDepth !== null && depth > releaseDepth && /\bdebuggable\s*(?:=\s*)?true\b/.test(line))
                    out.push(finding(ctx, 'config.android_debuggable', { file, line: index + 1, resource: 'debuggable', severity: 'high', title: 'The release build type is marked debuggable', fix }));
                depth += (line.match(/\{/g)?.length ?? 0) - (line.match(/\}/g)?.length ?? 0);
                if (releaseDepth !== null && depth <= releaseDepth)
                    releaseDepth = null;
            });
        }
    }
}
// ---- TLS
function tlsBypass(ctx, out) {
    for (const file of ctx.files) {
        if (isTestPath(file.rel) || DEBUG_SOURCE_SET.test(file.rel))
            continue;
        const add = (line, resource, title, severity, confidence = 'certain') => {
            out.push(finding(ctx, 'config.tls_bypass', { file, line, resource, severity, confidence, title, fix: 'Remove the bypass and let the platform check the certificate. For a self-signed development server, install its certificate on the device instead.' }));
        };
        if (NATIVE_SOURCE.test(file.rel)) {
            file.lines.forEach((line, index) => {
                if (!short(line))
                    return;
                if (line.includes('onReceivedSslError') && joined(file.lines, index, 12).includes('.proceed()'))
                    add(index + 1, 'onReceivedSslError', 'The web view continues after an SSL error, so a fake certificate is accepted', 'high');
                if (/\bALLOW_ALL_HOSTNAME_VERIFIER\b/.test(line))
                    add(index + 1, 'ALLOW_ALL_HOSTNAME_VERIFIER', 'Every host name is accepted for TLS, so a fake server is trusted', 'high');
                if (/HostnameVerifier\s*\{\s*\w+\s*,\s*\w+\s*->\s*true\b/.test(line) || (line.includes('boolean verify(') && /boolean\s+verify\(\s*String\s+\w+\s*,\s*SSLSession\s+\w+\s*\)\s*\{\s*return\s+true\b/.test(joined(file.lines, index, 2))))
                    add(index + 1, 'HostnameVerifier', 'A host name verifier that always says yes, so a fake server is trusted', 'high');
                if (line.includes('checkServerTrusted') && /checkServerTrusted\s*\([^)]{0,200}\)[^{]{0,80}\{\s*\}/.test(joined(file.lines, index, 3)))
                    add(index + 1, 'checkServerTrusted', 'A trust manager that checks nothing, so any certificate is accepted', 'high');
            });
        }
        else if (file.rel.endsWith('.dart')) {
            file.lines.forEach((line, index) => {
                if (short(line) && /badCertificateCallback\s*=\s*\([^)]{0,120}\)\s*=>\s*true\b/.test(line))
                    add(index + 1, 'badCertificateCallback', 'The Dart HTTP client accepts every certificate, so a fake server is trusted', 'high');
            });
        }
        else if (file.rel.endsWith('.swift') && /URLAuthenticationChallenge|didReceive challenge/.test(file.text)) {
            file.lines.forEach((line, index) => {
                if (short(line) && /URLCredential\(\s*trust:/.test(line))
                    add(index + 1, 'URLCredential(trust:)', 'A challenge handler trusts the server certificate without checking it first', 'medium', 'likely');
            });
        }
    }
}
// ---- Firebase rules
function firebaseRules(ctx, out) {
    for (const file of ctx.files) {
        if (!isRulesFile(file.rel) || isTestPath(file.rel))
            continue;
        const add = (line, resource, severity, confidence, title) => {
            out.push(finding(ctx, 'db.firebase_rules_open', { file, line, resource, severity, confidence, title, fix: 'Write rules that check request.auth.uid against the owner of each document or file, and deny everything else.' }));
        };
        if (file.rel.endsWith('.json')) {
            file.lines.forEach((line, index) => {
                const open = short(line) ? /"(\.read|\.write)"\s*:\s*true\b/.exec(line) : null;
                if (open)
                    add(index + 1, open[1] ?? '', 'high', 'certain', `Firebase Realtime Database rule ${open[1] ?? ''} is true, so anyone can ${open[1] === '.write' ? 'write' : 'read'} this data`);
            });
            continue;
        }
        let match = '';
        file.lines.forEach((line, index) => {
            if (!short(line))
                return;
            if (/^\s*match\s/.test(line))
                match = line;
            const allow = /\ballow\s+([a-z,]{1,40}(?: {1,5}[a-z,]{1,40}){0,10})\s*:\s*if\s+([^;]+);/.exec(line);
            if (!allow)
                return;
            const ops = (allow[1] ?? '').split(',').map((s) => s.trim());
            const condition = (allow[2] ?? '').trim();
            const writes = ops.some((op) => ['write', 'create', 'update', 'delete'].includes(op));
            if (condition === 'true')
                add(index + 1, writes ? 'open-read-write' : 'open-read', writes ? 'high' : 'medium', writes ? 'certain' : 'likely', writes ? 'These rules let anyone, signed in or not, write data' : 'These rules let anyone, signed in or not, read data');
            else if (/^request\.time\s*<\s*timestamp\.date\(/.test(condition))
                add(index + 1, 'test-mode', 'high', 'certain', 'Test mode rules are open to everyone until the date in the rule');
            else if (condition === 'request.auth != null' && match.includes('**'))
                add(index + 1, 'auth-only-wildcard', 'medium', 'likely', 'Any signed-in user can reach every document or file, whoever owns it');
        });
    }
}
export function run(ctx) {
    const out = [];
    bundledKeys(ctx, out);
    tokenStorage(ctx, out);
    cleartext(ctx, out);
    atsExceptions(ctx, out);
    debuggable(ctx, out);
    tlsBypass(ctx, out);
    firebaseRules(ctx, out);
    return out;
}
