// Plain-language layer: for each check, why it matters in founder words and who has to act.
// AI findings carry their own `why` and `who_acts`; the class fallback covers a pass that left them out.
import { collapse, ownGet } from '../text.js';
import type { Finding, FindingClass, Plain, WhoKey } from '../types.js';
import { WHO } from '../config.js';
import { maskThenCut } from '../secret.js';
import { hasInvalidStructure } from '../key-structure.js';

// Rough effort for the founder's planning, by who acts. Honest ranges, not promises.
const EFFORT = { provider: 'about 30 minutes per key', supabase: 'about 15 to 30 minutes', payments: 'about 1 hour', hosting: 'about 30 minutes', code: 'about 1 to 2 hours' } satisfies Record<WhoKey, string>;

// "Is data exposed right now?" Certain findings of these kinds are open to any stranger today.
const NOW = new Set(['secrets.env_committed', 'secrets.key_pattern', 'secrets.service_role_browser', 'secrets.hardcoded_credential', 'secrets.key_in_history', 'db.rls_missing', 'db.policy_true_hint', 'db.bucket_public_hint', 'db.storage_bucket_open_write', 'db.firebase_rules_open', 'secrets.mobile_bundled_key', 'auth.service_role_no_identity']);

// Plain category for each scan check id, for "what passed" and "what was checked".
// Keyed by open check ids: agent findings (`ai.*`) reach this table too, so the keys are not a closed union.
const CHECK_LABEL: Record<string, string> = {
  'secrets.env_committed': 'Keys and passwords in code', 'secrets.service_role_browser': 'Keys and passwords in code', 'secrets.key_pattern': 'Keys and passwords in code', 'secrets.hardcoded_credential': 'Keys and passwords in code',
  'secrets.webhook_secret': 'Payment webhook secrets', 'secrets.key_in_history': 'Keys in your git history',
  'db.rls_missing': 'Database access rules', 'db.policy_true_hint': 'Database access rules', 'db.policy_owner_missing': 'Database access rules', 'db.update_no_check': 'Database access rules', 'db.security_definer': 'Database access rules', 'db.definer_executable': 'Database access rules', 'db.view_no_invoker': 'Database access rules',
  'db.bucket_public_hint': 'File storage rules', 'db.storage_bucket_open_write': 'File storage rules', 'db.storage_objects_policy': 'File storage rules',
  'db.query_injection': 'Database query safety', 'db.user_metadata_trust': 'Trust in data users can edit',
  'auth.service_role_no_identity': 'Who is allowed in', 'auth.client_admin_gate': 'Who is allowed in',
  'deploy.html_long_cache': 'Page caching rules', 'deploy.sw_caches_private': 'Offline cache safety', 'deploy.migration_replay': 'Database setup from migrations', 'deploy.nginx_root_repo': 'Web server folder', 'deploy.nginx_dotfiles': 'Web server folder',
  'flows.link_unresolved': 'Links on your site', 'flows.payment_catch_swallowed': 'Payment error handling',
  'config.cors_credentials': 'CORS (which sites may call your API)', 'config.cors_any_origin': 'CORS (which sites may call your API)', 'config.env_exposed': 'Private settings in the browser', 'config.supabase_auth': 'Supabase sign-in settings',
  'config.source_maps': 'Production build settings', 'config.debug_mode': 'Production build settings', 'config.next_ignore_errors': 'Production build settings', 'config.url_localhost_fallback': 'Production build settings',
  'secrets.mobile_bundled_key': 'Keys and passwords in code', 'config.mobile_token_storage': 'Mobile app storage and traffic', 'config.android_cleartext': 'Mobile app storage and traffic', 'config.ios_ats_exception': 'Mobile app storage and traffic', 'config.tls_bypass': 'Mobile app storage and traffic', 'config.android_debuggable': 'Mobile app storage and traffic', 'db.firebase_rules_open': 'Database access rules', 'config.firebase_public_key': 'Public client keys',
  'config.dependency_advisory': 'Known holes in dependencies', 'config.no_lockfile': 'Dependency lockfiles', 'config.hosting_headers': 'Browser protection headers',
  'config.docker_root': 'Container setup', 'config.docker_secret': 'Container setup', 'config.docker_copy_all': 'Container setup', 'config.docker_latest': 'Container setup', 'config.compose_secret': 'Container setup',
  'ci.pr_target_checkout': 'Build and deploy pipeline', 'ci.fork_secrets': 'Build and deploy pipeline', 'ci.write_all': 'Build and deploy pipeline', 'ci.unpinned_action': 'Build and deploy pipeline',
};
const isWhoKey = (v: unknown): v is WhoKey => typeof v === 'string' && Object.hasOwn(WHO, v);

const at = (g: Finding) => `\`${g.file}${g.line ? `:${g.line}` : ''}\``;
const res = (g: Finding) => g.resource || g.file;

interface Entry { head: (g: Finding) => string; why: string; who: WhoKey; first: string }
export const PLAIN: Record<string, Entry> = {
  'secrets.env_committed': { head: (g) => `Secret keys are saved in ${g.file}, which anyone with your code can read`, why: 'Anyone who can see your code can use these keys as you: spend your money, read your customers\' data, send mail in your name.', who: 'provider', first: 'Rotate every key listed, then remove the file from git and add it to .gitignore.' },
  'secrets.key_pattern': { head: (g) => `A live secret key is written into your code (${g.file})`, why: 'Anyone who can see your code can use this key as you: charge cards, read data or run up bills.', who: 'provider', first: 'Rotate this key at the service that issued it, then keep it in a server-only setting.' },
  'secrets.service_role_browser': { head: (g) => `Your database master key is shipped to every visitor's browser (${g.file})`, why: 'Anyone who opens your site can copy this key and read, change or delete every customer\'s data.', who: 'supabase', first: 'Rotate the service role key in your Supabase dashboard and use it only on the server.' },
  'secrets.hardcoded_credential': { head: (g) => `A password or token is written into your code (${g.file})`, why: 'Anyone who can see your code can log in as your app to that service.', who: 'provider', first: 'Rotate this credential at the service, then load it from a server-only setting.' },
  'secrets.key_in_history': { head: (g) => `A secret key sits in your git history (${g.file})`, why: 'Deleting the file is not enough: anyone with a copy of your repository can still read the old key.', who: 'provider', first: 'Rotate the key at the service that issued it. Removing it from history is optional once it is dead.' },
  'secrets.webhook_secret': { head: (g) => `A webhook signing secret is written into your code (${g.file})`, why: 'With this secret a stranger can send fake events to your app, such as a payment that never happened.', who: 'payments', first: 'Roll the webhook secret at the provider and load it from a server-only setting.' },
  'auth.client_admin_gate': { head: (g) => `Admin pages are only hidden in the browser (${g.file})`, why: 'A visitor can skip the check in the browser and open admin features without being an admin.', who: 'code', first: 'Check admin rights on the server for every admin action.' },
  'auth.service_role_no_identity': { head: (g) => `${res(g)} acts with full database power and never checks who is asking`, why: 'Anyone on the internet can read or change data that should belong to your customers.', who: 'code', first: 'Check who the caller is, and that the rows are theirs, before touching data.' },
  'ci.pr_target_checkout': { head: (g) => `Strangers' code runs inside your build with your secrets (${g.file})`, why: 'Anyone can open a pull request that steals your deploy tokens or pushes changes to your site.', who: 'hosting', first: 'Stop checking out the pull request code in this workflow.' },
  'ci.fork_secrets': { head: (g) => `Your build secrets are open to pull requests from strangers (${g.file})`, why: 'A stranger can open a pull request that makes your build leak your deploy tokens.', who: 'hosting', first: 'Remove secrets from workflows that outside pull requests can start.' },
  'ci.unpinned_action': { head: (g) => `Your build uses add-ons that can change under you (${g.file})`, why: 'If an add-on author is hacked, their code runs in your build with your secrets.', who: 'hosting', first: 'Pin each action to a fixed version.' },
  'ci.write_all': { head: (g) => `Your build has more permissions than it needs (${g.file})`, why: 'If anything in the build is hijacked, it can change your code and settings.', who: 'hosting', first: 'Reduce the workflow permissions to read-only.' },
  'config.compose_secret': { head: (g) => `A secret is written into a deployment file (${g.file})`, why: 'Anyone who can see your code can read this secret.', who: 'provider', first: 'Rotate the secret and move it to a private setting.' },
  'config.cors_credentials': { head: (g) => `Any website can act as your logged-in users on your API (${g.file})`, why: 'A malicious site a customer visits could read or change their data in your app.', who: 'code', first: 'List only your own sites as allowed origins.' },
  'config.debug_mode': { head: (g) => `Debug mode is on in a real setup (${g.file})`, why: 'Error pages can show internal details that help an attacker.', who: 'code', first: 'Turn debug mode off outside local development.' },
  'secrets.mobile_bundled_key': { head: (g) => `A secret value is built into your mobile app (${g.resource})`, why: 'Anyone can download the app and read what is inside it, so this value is public.', who: 'provider', first: 'Move the value to a server, and rotate the key in the provider dashboard.' },
  'config.mobile_token_storage': { head: (g) => `Your app saves a sign-in value in plain storage (${g.file})`, why: 'Other apps, backups and anyone holding the phone can read it and act as that customer.', who: 'code', first: 'Save sign-in values in the phone\'s secure store instead.' },
  'config.android_cleartext': { head: (g) => `Your Android app is allowed to use plain http (${g.file})`, why: 'Anyone on the same network can read or change what the app sends and receives.', who: 'code', first: 'Make the Android app use https only.' },
  'config.ios_ats_exception': { head: (g) => `Your iPhone app is allowed to use plain http (${g.file})`, why: 'Anyone on the same network can read or change what the app sends and receives.', who: 'code', first: 'Remove the iOS exception that allows plain http.' },
  'config.tls_bypass': { head: (g) => `Your app skips the check that proves a server is real (${g.file})`, why: 'Anyone on the same network can pose as your server and read or change customer data.', who: 'code', first: 'Remove the code that skips the certificate check.' },
  'config.android_debuggable': { head: (g) => `Your Android release can be opened with a debugger (${g.file})`, why: 'Anyone with the app on a phone can attach a debugger and read its data and memory.', who: 'code', first: 'Remove debuggable from the Android release build.' },
  'config.firebase_public_key': { head: (g) => `A Firebase client key is in your app (${g.file}), which is normal`, why: 'Firebase and Google client keys ship in every app and website by design. They are not a secret, but an unrestricted key can be used by others against your quota.', who: 'provider', first: 'Restrict the key in the Google Cloud console and rely on Firebase security rules.' },
  'db.firebase_rules_open': { head: (g) => `Your Firebase rules are open (${g.file})`, why: 'Anyone on the internet can read or change data that belongs to your customers.', who: 'code', first: 'Replace the open rules with rules that check who owns the data.' },
  'config.no_lockfile': { head: (g) => `Your dependencies are not pinned (${g.file})`, why: 'With no lockfile, every install can pull a different version, and your app cannot be checked for publicly known holes.', who: 'code', first: 'Install your dependencies and commit the lockfile it writes.' },
  'config.dependency_advisory': { head: (g) => `${res(g)} has publicly known security holes`, why: 'Attackers scan the internet for apps running this exact version and use the published holes.', who: 'code', first: 'Upgrade to the fixed version.' },
  'config.docker_copy_all': { head: (g) => `Your container copies every file into the image (${g.file})`, why: 'Private files such as .env can end up inside the image anyone can pull.', who: 'code', first: 'Copy only what the app needs and add a .dockerignore.' },
  'config.docker_latest': { head: (g) => `Your container uses an unpinned base image (${g.file})`, why: 'A new release of the base image can break or compromise your app without you changing anything.', who: 'code', first: 'Pin the base image to a version.' },
  'config.docker_root': { head: (g) => `Your container runs as the all-powerful root user (${g.file})`, why: 'If the app is broken into, the attacker gets full control of the container.', who: 'code', first: 'Add a non-root user to the Dockerfile.' },
  'config.docker_secret': { head: (g) => `A secret is baked into your container image (${g.file})`, why: 'Anyone who can pull the image can read the secret.', who: 'provider', first: 'Rotate the secret and pass it in at run time instead.' },
  'config.cors_any_origin': { head: (g) => `Any website can call your API from a browser (${g.file})`, why: 'A malicious site a customer visits could use their sign-in to read or change their data in your app.', who: 'code', first: 'List only your own sites as allowed origins.' },
  'config.env_exposed': { head: (g) => `Private settings are readable from the browser (${g.file})`, why: 'Every visitor can read values that were meant to stay on your server.', who: 'code', first: 'Move private values out of public settings.' },
  'config.hosting_headers': { head: (g) => `Your site is missing basic browser protections (${g.file})`, why: 'Without them, other sites can frame your pages or inject scripts more easily.', who: 'hosting', first: 'Add the standard security headers in your hosting config.' },
  'config.next_ignore_errors': { head: (g) => `Your build ignores its own errors (${g.file})`, why: 'Broken or unsafe code can reach customers because nothing stops the release.', who: 'code', first: 'Stop ignoring build errors and fix what they report.' },
  'config.source_maps': { head: (g) => `Your original source code is published with your site (${g.file})`, why: 'Anyone can read your full code, which makes finding other holes easier.', who: 'code', first: 'Turn off public source maps for production.' },
  'config.supabase_auth': { head: (g) => `Supabase sign-in settings are unsafe (${g.file})`, why: 'Weak sign-in settings let strangers create or take over accounts.', who: 'supabase', first: 'Tighten the sign-in settings in your Supabase dashboard.' },
  'config.url_localhost_fallback': { head: (g) => `Your app falls back to a developer address (${g.file})`, why: 'If a setting is missing in production, links and emails point to a broken or unsafe address.', who: 'code', first: 'Fail loudly when the production URL setting is missing.' },
  'db.rls_missing': { head: (g) => `Anyone on the internet can read every customer's data in ${res(g)}`, why: 'The table has no lock on it, so anyone with your public key can read, change or delete its rows.', who: 'supabase', first: `Turn on row level security for this table and add rules for who may see which rows.` },
  'db.policy_true_hint': { head: (g) => `Everyone can read ${res(g)}, including people who are not logged in`, why: 'The access rule says yes to everybody, so private rows are open to the whole internet.', who: 'supabase', first: 'Restrict the rule to the owner of each row.' },
  'db.policy_owner_missing': { head: (g) => `A database rule on ${res(g)} does not check who owns the row`, why: 'Any logged-in user may reach other customers\' rows.', who: 'supabase', first: 'Add an owner check to the rule.' },
  'db.update_no_check': { head: (g) => `Customers can edit rows in ${res(g)} into someone else's`, why: 'A user can change a row so it belongs to another account or gives themselves more rights.', who: 'supabase', first: 'Add a check clause to the update rule.' },
  'db.security_definer': { head: (g) => `${res(g)} runs with the database owner's power`, why: 'A small mistake in this function lets anyone do things only the owner should do.', who: 'supabase', first: 'Make the function check who is calling and fix its search path.' },
  'db.definer_executable': { head: (g) => `Anyone can run ${res(g)}, and it runs with the owner's power`, why: 'A stranger can call this function and, for example, delete customer data.', who: 'supabase', first: 'Revoke access from public and check the caller inside the function.' },
  'db.view_no_invoker': { head: (g) => `The view ${res(g)} shows rows that the lock on the table would hide`, why: 'People can read data through the view that they could not read from the table.', who: 'supabase', first: 'Make the view respect the caller\'s permissions.' },
  'db.bucket_public_hint': { head: (g) => `The file bucket ${res(g)} is open to the public`, why: 'Anyone with the link, or who guesses it, can download every file in it.', who: 'supabase', first: 'Make the bucket private unless its files are meant to be public.' },
  'db.storage_bucket_open_write': { head: (g) => `Anyone can upload files into ${res(g)}`, why: 'A stranger can fill your storage or host harmful files under your name.', who: 'supabase', first: 'Allow uploads only for signed-in owners.' },
  'db.storage_objects_policy': { head: (g) => `File storage rules for ${res(g)} are too loose`, why: 'People can see or change files that belong to other customers.', who: 'supabase', first: 'Tie file access to the owner.' },
  'db.query_injection': { head: (g) => `A visitor can change the database question your app asks (${g.file})`, why: 'Text typed by a visitor is pasted into a database query, so a stranger can shape it to reveal more than intended.', who: 'code', first: 'Pass the visitor\'s text as a value, not as part of the query text.' },
  'db.user_metadata_trust': { head: (g) => `Your app trusts a value users can edit themselves (${g.file})`, why: 'A user can give themselves admin or paid rights by editing their own profile data.', who: 'code', first: 'Read roles from a server-controlled place instead.' },
  'flows.link_unresolved': { head: (g) => `A link on your site goes nowhere (${g.file})`, why: 'Customers hit a dead page, which loses sign-ups and trust.', who: 'code', first: 'Fix the link or add the missing page.' },
  'flows.payment_catch_swallowed': { head: (g) => `A payment error is silently ignored (${g.file})`, why: 'A customer can be told the payment worked, or that nothing happened, when it did not.', who: 'code', first: 'Show or log payment errors and stop the flow.' },
  'deploy.html_long_cache': { head: (g) => `Your pages are cached for a year, so visitors keep an old version (${g.file})`, why: 'After you deploy a fix, returning visitors can keep running the old, broken or insecure page for months.', who: 'hosting', first: 'Cache only hashed asset files for long, and send no-cache for the HTML pages.' },
  'deploy.sw_caches_private': { head: (g) => `Your offline cache can store customer data (${g.file})`, why: 'Account data saved in the browser cache can be shown to the next person who uses the same device, or stay after logout.', who: 'code', first: 'Cache only static files in the service worker and send API calls straight to the network.' },
  'deploy.migration_replay': { head: (g) => `A new database built from your migrations may not match your app (${g.file})`, why: 'Setting up a fresh copy of the app, such as staging or a restore, can fail or leave tables missing.', who: 'supabase', first: 'Replay the migrations on an empty database and add the missing table definitions in order.' },
  'deploy.nginx_root_repo': { head: (g) => `Your web server serves the whole project folder (${g.file})`, why: 'Source code, .env files and git history can be downloaded by anyone who guesses the path.', who: 'hosting', first: 'Point the web server at the build output folder only.' },
  'deploy.nginx_dotfiles': { head: (g) => `Your web server shows hidden files (${g.file})`, why: 'Hidden files such as .env or .git can hold keys and be downloaded by anyone.', who: 'hosting', first: 'Deny requests to paths that start with a dot and turn directory listing off.' },
  'claims.broken_promise': { head: (g) => g.title, why: 'Your site promises something your code does not do, which is a trust and legal risk.', who: 'code', first: 'Make the promise true, or change the wording.' },
  'claims.unverifiable_promise': { head: (g) => g.title, why: 'Your site promises something Stanch cannot prove from the code.', who: 'code', first: 'Remove the promise or show the proof behind it.' },
};

const CLASS_PLAIN: Record<FindingClass, Omit<Entry, 'head'>> = {
  secrets: { why: 'A secret that others can read lets them act as your app or your business.', who: 'provider', first: 'Rotate this key at the service that issued it.' },
  database: { why: 'Your customers\' stored data may be readable or changeable by people who should not have access.', who: 'supabase', first: 'Fix the access rule in the database.' },
  auth: { why: 'Someone who is not allowed in may be able to use a feature or see data.', who: 'code', first: 'Check who is calling before the action runs.' },
  flows: { why: 'A journey a customer relies on (paying, signing up, deleting an account) may not work as shown.', who: 'code', first: 'Follow the journey in the code and fix the step that fails.' },
  claims: { why: 'Your site says something that your app may not do, which is a trust and legal risk.', who: 'code', first: 'Make it true, or change the wording.' },
  logic: { why: 'A rule your business depends on (money, limits, stock, imports, background jobs) does not work the way a customer or you would expect.', who: 'code', first: 'Follow the failing scenario in the code and fix the step that breaks it.' },
  config: { why: 'A setting is unsafe or risky for a live app.', who: 'code', first: 'Change the setting as described.' },
};

export const isAiFinding = (g: Finding): boolean => g.sources.some((s) => s.startsWith('ai:'));
// A secret-like value the scan itself marked as a test, example or fixture value.
export const isTestValue = (g: Finding): boolean => isSecret(g) && g.severity === 'low' && /\(test value\)|test key|fixture|example/i.test(g.title);
export const isSecret = (g: Finding): boolean => g.class === 'secrets' || g.check.startsWith('secrets.');
/** A secret finding the structure check judged not to be a real key (its title says why). Such a finding has no rotate advice. */
export const isInvalidKey = (g: Finding): boolean => isSecret(g) && hasInvalidStructure(g.title);
const oneLine = (s: unknown, n: number): string => maskThenCut(collapse(s), n);

// Returns { head, why, who, whoLabel, first, known } for any finding (never throws).
export function plainFor(g: Finding): Plain {
  if (isInvalidKey(g)) {
    return { known: true, head: `Something shaped like a secret key is written in your code, but it is not a valid key (${g.file})`, why: 'Its structure is wrong for a real key from that provider, so it is most likely a placeholder, a cut-off paste or a made-up value. It cannot be used to reach anything.', who: 'code', whoLabel: WHO.code, first: 'Check whether this is a real key. If it is not, replace it with an obvious placeholder such as YOUR_KEY_HERE.' };
  }
  if (isTestValue(g)) {
    return { known: true, head: `A test key is written in your code (${g.file})`, why: 'It looks like a test or example value, which cannot spend money or reach real data.', who: 'code', whoLabel: WHO.code, first: 'Confirm it is a dummy value. If it turns out to be a real key, rotate it.' };
  }
  const base = ownGet(PLAIN, g.check);
  const cls = CLASS_PLAIN[g.class];
  const aiWhy = typeof g.why === 'string' && g.why.trim().length >= 8 ? oneLine(g.why, 240) : null;
  const aiFirst = isAiFinding(g) && typeof g.first_action === 'string' && g.first_action.trim().length >= 8 ? oneLine(g.first_action, 140).replace(/[.\s]+$/, '') + '.' : null;
  const who: WhoKey = isWhoKey(g.who_acts) ? g.who_acts : base?.who ?? cls.who;
  return {
    known: !!base,
    head: base ? base.head(g) : g.title,
    why: aiWhy ?? base?.why ?? cls.why,
    who,
    whoLabel: WHO[who],
    first: aiFirst ?? base?.first ?? g.fix.split(/(?<=\.)\s/)[0] ?? cls.first,
  };
}
export { at as locOf };
export const effortFor = (who: string): string => isWhoKey(who) ? EFFORT[who] : EFFORT.code;
export const exposedNow = (g: Finding): boolean => !isTestValue(g) && g.confidence === 'certain' && (NOW.has(g.check) || (g.class === 'secrets' && isSecret(g)));
export const labelFor = (id: string): string | null => ownGet(CHECK_LABEL, id) ?? null;
