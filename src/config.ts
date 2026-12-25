// Real configuration: file names and paths, size and time limits, tunable thresholds, exit codes, environment variable names, and values that two or more modules share.

import type { Severity, PassName, FindingClass, WhoKey, Confidence, Status, KeyPattern } from './types.js';
import { STATUS_VALUES } from './types.js';

export const STANCH_DIR = '.stanch';

/** Files Stanch keeps in STANCH_DIR. */
export const FILES = {
  state: 'state.json',
  events: 'events.jsonl',
  lock: 'state.lock',
  scan: 'scan.json',
  map: 'map.json',
  baseline: 'baseline.json',
  earlier: 'earlier.json',
  carried: 'carried.json',
  checklist: 'checklist.json',
  gitignore: '.gitignore',
} as const satisfies Record<string, string>;

/** Everything Stanch writes is private to the user. */
export const MODES = { file: 0o600, dir: 0o700 } as const satisfies Record<string, number>;

/** `.stanch/.gitignore` holds this, so nothing in .stanch can be committed, even by `git add -A`. */
export const GITIGNORE_ALL = '*\n';
export const MASKING = {
  /** A value this short is replaced whole by its type and length, so a short secret leaks nothing. */
  fullReplaceMaxLength: 16,
  /** A longer value keeps this many leading characters. */
  keptPrefixLength: 4,
  /** A raw value shorter than this is too common in text to sweep for. */
  minRegisteredLength: 6,
  /** Userinfo that is a bare name, as in git@host, is not a credential. */
  harmlessUserinfo: 'git',
} as const satisfies Record<string, number | string>;

export const EXIT = { done: 0, failed: 1, usage: 2, refused: 3 } as const;
export const ERROR_MAX_LENGTH = 200;
export const EXIT_OK = 0;
export const EXIT_SHARDS_MISSING = 1;
export const EXIT_FAILED = 2;
export const ERROR_TEXT_MAX_LENGTH = 200;
export const ENV_FILE_ARGUMENT = /(^|\/)\.env(\.[\w.-]+)?$/;

/** A real-looking compose secret is at least this long and mixes letters and digits. */
export const REAL_SECRET_MIN_LENGTH = 12;
export const MAX_SECRET_NAMES_SHOWN = 8;
export const MAX_ACTIONS_SHOWN = 5;
export const UTILITY_SHARE_LIMIT = 0.5;
export const MIN_NODELESS_WORDS = 4;
export const MIN_STRING_WORDS = 3;
export const MIN_SENTENCE_WORDS = 3;
export const MAX_CLAIM_LENGTH = 300;
export const CLAIM_ID_DIGITS = 3;

/** A login that outlives this many seconds (one week) is too long for a token the user cannot revoke. */
export const JWT_EXPIRY_MAX_SECONDS = 604800;
export const MIN_PASSWORD_LENGTH = 8;
export const CREDS_RE = [/Access-Control-Allow-Credentials['"]?\s*[:,)]\s*['"]?true/i, /Access-Control-Allow-Credentials['"]\s*,\s*value\s*:\s*['"]true/i, /\bcredentials\s*:\s*true\b/, /allow_credentials\s*=\s*True/];
export const NAME = String.raw`((?:"[^"]+"|[A-Za-z_][\w$]*)(?:\.(?:"[^"]+"|[A-Za-z_][\w$]*))?)`;

/** How far back from a `.from(` call the word storage still marks it as a bucket call. */
export const STORAGE_LOOKBACK = 30;
export const PREVIOUS_LINE_TAIL = 12;
export const TABLES_NAMED_IN_TITLE = 8;
export const EVIDENCE_LENGTH = 160;

/** A cache lifetime at or above this many seconds (one week) is long enough that visitors keep a stale page. */
export const LONG_CACHE_SECONDS = 604800;
export const NETLIFY_FILES = ['netlify.toml'] as const;
export const VERCEL_FILES = ['vercel.json', 'now.json'] as const;

/** How many lines after a `registerRoute(` or `urlPattern` are read as part of the same rule. */
export const ROUTE_LOOKAHEAD = 2;
export const PATTERN_LOOKAHEAD = 6;
export const AUDIT_SEVERITY: ReadonlyMap<string, Severity> = new Map<string, Severity>([['critical', 'critical'], ['high', 'high'], ['moderate', 'medium'], ['medium', 'medium'], ['low', 'low']]);

/** Rank of 'medium': findings in dev-only or build-time-only packages are capped here. */
export const MEDIUM_RANK = 1;
export const NPM_AUDIT_TIMEOUT_MS = 90000;
export const AUDIT_MAX_BUFFER = 64 * 1024 * 1024;
export const LOCKFILE_NAME = 'package-lock.json';
export const SHRINKWRAP_NAME = 'npm-shrinkwrap.json';
export const PACKAGE_JSON = 'package.json';
export const ERROR_SUMMARY_LENGTH = 120;
export const IDS_SHOWN = 8;
export const TITLES_SHOWN = 2;
export const AFFECTED_SHOWN = 6;
export const NPM_LOCKFILE = 'package-lock.json';
export const BUN_LOCKFILE = 'bun.lockb';
export const OSV_VERSION_TIMEOUT_MS = 10000;
export const OSV_SCAN_TIMEOUT_MS = 120000;
export const OSV_MAX_BUFFER = 64 * 1024 * 1024;
export const OSV_IDS_SHOWN = 5;
/** Room for five advisories with all their aliases on a dependency finding. */
export const ADVISORY_EVIDENCE_MAX_LENGTH = 700;
export const MIN_LIVE_VALUE_LENGTH = 12;
export const GIT_LS_FILES_TIMEOUT_MS = 20000;
export const GIT_CHECK_IGNORE_TIMEOUT_MS = 10000;
export const MAX_KEYS_SHOWN = 10;
export const PUBLIC_DIR = 'public/';

/** How many lines before a swallowed error still count as the payment code around it. */
export const PROMISE_CATCH_CONTEXT_LINES = 2;
export const CATCH_BLOCK_CONTEXT_LINES = 8;

/** Passes to follow a request value through up to three assignments. */
export const TAINT_PASSES = 3;
export const MAX_CALL_ARGUMENT_LENGTH = 1200;
export const MAX_SCANNED_LINE_LENGTH = 4000;
export const GIT_PROBE_TIMEOUT_MS = 10000;
export const HISTORY_RESOURCE_HASH_LENGTH = 8;
export const SHORT_SHA_LENGTH = 7;

/** How far ahead a dollar-quote tag is looked for. */
export const DOLLAR_TAG_WINDOW = 40;

/** With no bound variable to follow, the fallback is judged by the lines around it. */
export const NEARBY_LINES_BEFORE = 4;
export const NEARBY_LINES_AFTER = 5;

/** A file larger than this is listed as excluded, not read. */
export const MAX_BYTES = 1024 * 1024;

/** A file with a NUL byte in this many leading bytes is binary. */
export const BINARY_SNIFF_BYTES = 8000;
export const TEMP_SUFFIX = '.tmp';
export const JSON_SUFFIX = '.json';

/** Env names whose value is meant to reach the browser. */
export const PUBLIC_ENV_NAME = /^(?:NEXT_PUBLIC|VITE|PUBLIC|REACT_APP|EXPO_PUBLIC|NUXT_PUBLIC)_|PUBLISHABLE|ANON/i;
export const FIX_DIR = '.stanch-fix';
export const FIX_FILES = { scope: 'scope.json', baseline: 'baseline.json', result: 'result.json' } as const;
export const WORKTREES_DIR = '.stanch-worktrees';
export const GIT_TIMEOUT_MS = 60_000;
export const LIMITS = { gitError: 200, commitTitle: 100, credentialFiles: 5, evidence: 300 } as const;
export const LOCKS: readonly string[] = ['package-lock.json', 'yarn.lock', 'pnpm-lock.yaml', 'bun.lockb', 'bun.lock', 'npm-shrinkwrap.json', 'Cargo.lock', 'poetry.lock', 'Pipfile.lock', 'composer.lock', 'Gemfile.lock', 'go.sum', 'uv.lock'];
export const DATABASE_MIGRATIONS_DIR = 'supabase/migrations';
export const GIT_DEFAULTS = { maxBuffer: 512 * 1024 * 1024, timeoutMs: 45_000 } as const;

/** History lines this long are minified bundles, not code a person wrote. */
export const MAX_HISTORY_LINE_LENGTH = 2000;
export const MAX_HISTORY_ERROR_LENGTH = 200;
export const FIX_WORKTREES_DIR = '.stanch-worktrees';
export const SCOPE_VERSION = 1;
export const GUARD_ERROR_MAX_LENGTH = 80;
export const DEFAULT_SUGGESTIONS = 3;
export const PEM_BLOCK = /-----BEGIN ((?:[A-Z0-9]+ )*PRIVATE KEY)-----([\s\S]*?)(?:-----END \1-----|$)/g;
export const CREDENTIAL_ASSIGN = /\b([A-Za-z0-9_]*(?:secret|passw(?:or)?d|api_?key|token|private_?key|pepper)[A-Za-z0-9_]*)\s*[:=]\s*(['"`])([^'"`\n]{8,200})\2/gi;

/** A pass whose file list is longer than this is split into shards, one subagent each. */
export const SHARD_MAX = 25;
export const AI_PASSES: readonly PassName[] = ['access', 'money-data', 'flows', 'claims', 'logic', 'general'];

/**
 * The finding classes a pass owns in the files it reads. The general pass is told, for its own files, which specialist pass
 * covers which classes there, so it does not raise them again. money-data owns none: its payment and data findings are filed
 * under flows, database and secrets, which other passes own too, and a class alone cannot tell them apart.
 */
export const PASS_OWNS: Readonly<Record<PassName, readonly FindingClass[]>> = {
  access: ['auth', 'database'], 'money-data': [], flows: ['flows'], claims: ['claims'], logic: ['logic'], general: [],
};
export const MIN_WHY_NOT_PUBLIC_LENGTH = 8;
export const MIN_SCENARIO_LENGTH = 20;
export const MAX_SCENARIO_LENGTH = 400;
export const MAX_QUOTE_LENGTH = 160;
export const MAX_LISTED_CLAIMS = 12;
export const REPORT_FILES = { markdown: 'report.md', html: 'report.html' } as const;
export const MAX_SHOWN_PROBLEMS = 3;
export const MAX_SHOWN_CLAIM_INDEXES = 5;
export const NEAR_LINE_GAP = 5;
export const NEARBY_LINE_GAP = 3;
export const SAME_PROBLEM_LINE_GAP = 3;
export const CROSS_CLASS_LINE_GAP = 1;
export const SHARED_WORDS_SAME_CLASS = 2;
export const SHARED_WORDS_CROSS_CLASS = 3;
export const STEM_LENGTH = 5;
export const MIN_SIGNIFICANT_WORD_LENGTH = 2;
export const MAX_EVIDENCE_LENGTH = 160;
export const MAX_EVIDENCES = 3;
export const WHO: Record<WhoKey, string> = {
  code: 'You, in your code',
  supabase: 'You, in your Supabase dashboard',
  payments: 'You, at your payment provider',
  provider: 'You, at the service that issued the key',
  hosting: 'You, in your hosting or GitHub settings',
};

export const CONFIDENCE_RANK = { likely: 0, certain: 1 } as const satisfies Record<Confidence, number>;
export const HELP = {
  head: 'Need a hand?',
  free: 'Stanch is free and runs on your own Claude. Most of this you can fix yourself, and /stanch:fix helps.',
  person: 'Stuck on anything, a key to rotate, a dashboard setting, a fix that will not pass? Write to hello@nyladic.com. A person reads every message and replies within two days.',
  runfor: 'Built your app with an AI app builder and cannot run plugins? Send us the repository link and we will run the check for you.',
  you: 'Needs you, outside the code',
  human: 'Needs a human, the fix failed or could not be verified',
  one: 'If you ever get stuck, write to hello@nyladic.com. A person reads every message.',
};

export const MAX_PROBLEMS_PER_DROP = 2;
export const MAX_SHOWN_OUTCOME_LENGTH = 40;
export const CHECK_IDS: string[] = [
  'secrets.service_role_browser', 'secrets.key_pattern', 'secrets.webhook_secret', 'secrets.hardcoded_credential', 'secrets.key_in_history',
  'db.rls_missing', 'db.policy_true_hint', 'db.bucket_public_hint', 'db.update_no_check', 'db.security_definer', 'db.view_no_invoker', 'db.storage_objects_policy', 'db.user_metadata_trust',
  'auth.service_role_no_identity', 'auth.client_admin_gate', 'flows.link_unresolved', 'flows.payment_catch_swallowed', 'config.cors_credentials', 'config.cors_any_origin', 'config.env_exposed', 'config.supabase_auth', 'config.source_maps', 'config.debug_mode', 'config.dependency_advisory', 'config.no_lockfile',
  'ci.pr_target_checkout', 'ci.fork_secrets', 'ci.write_all', 'ci.unpinned_action', 'secrets.env_committed', 'db.query_injection', 'config.url_localhost_fallback',
  'config.next_ignore_errors', 'config.docker_root', 'config.docker_secret', 'config.docker_copy_all', 'config.docker_latest', 'config.compose_secret', 'config.hosting_headers',
  'db.policy_owner_missing', 'db.storage_bucket_open_write', 'db.definer_executable',
  'secrets.mobile_bundled_key', 'config.mobile_token_storage', 'config.android_cleartext', 'config.ios_ats_exception', 'config.tls_bypass', 'config.android_debuggable', 'db.firebase_rules_open', 'config.firebase_public_key',
  'deploy.html_long_cache', 'deploy.sw_caches_private', 'deploy.migration_replay', 'deploy.nginx_root_repo', 'deploy.nginx_dotfiles',
];

export const CRASH_MESSAGE_MAX_LENGTH = 160;
export const FINDING_NUMBER_WIDTH = 3;
export const SCHEMA = 1;
export const STATUSES: readonly Status[] = STATUS_VALUES;
export const KEPT_RUNS = 50;
export const KEY_HASH_LENGTH = 16;
export const TITLE_MAX_LENGTH = 200;
export const DETAIL_MAX_LENGTH = 300;
export const MAX_LOCK_ATTEMPTS = 2;
export const CRASH_ENV = 'STANCH_TEST_CRASH';
export const AUDIT_SNAPSHOT_ENV = 'STANCH_AUDIT_SNAPSHOT';
export const DOCKERFILE = /(^|\/)(?:Dockerfile(?:\.[\w.-]+)?|[\w.-]+\.dockerfile)$/i;
export const NEXT_CONFIG = /(^|\/)next\.config\.[cm]?[jt]s$/;
export const FINDING_EVIDENCE_MAX_LENGTH = 220;
export const SCOPE_GIT_TIMEOUTS_MS = { listTree: 20_000, catFile: 10_000 } as const;
export const GIT_GIT_TIMEOUTS_MS = { topLevel: 10_000, listFiles: 20_000 } as const;
export const IDS_ID_DIGITS = 3;
export const REPORT_SEVERITY_RANK = { low: 0, medium: 1, high: 2, critical: 3 } as const satisfies Record<Severity, number>;
export const INDEX_ID_DIGITS = 3;
export const INDEX_EVIDENCE_MAX_LENGTH = 220;

/** Known key formats. `kind` drives severity in checks/secrets.js. */
export const KEY_PATTERNS: readonly KeyPattern[] = [
  { type: 'stripe_live_secret', label: 'Stripe live secret key', re: /\b(?:sk|rk)_live_[A-Za-z0-9]{10,}/g, kind: 'live' },
  { type: 'stripe_test_secret', label: 'Stripe test secret key', re: /\b(?:sk|rk)_test_[A-Za-z0-9]{10,}/g, kind: 'test' },
  { type: 'webhook_signing_secret', label: 'Webhook signing secret (whsec_ format)', re: /\bwhsec_[A-Za-z0-9]{16,}/g, kind: 'webhook' },
  { type: 'supabase_sb_secret', label: 'Supabase secret key (sb_secret_)', re: /\bsb_secret_[A-Za-z0-9_-]{16,}/g, kind: 'live' },
  { type: 'anthropic_key', label: 'Anthropic API key', re: /\bsk-ant-[A-Za-z0-9_-]{20,}/g, kind: 'live' },
  { type: 'openai_key', label: 'OpenAI API key', re: /\bsk-(?!ant-)(?:proj-|svcacct-)?[A-Za-z0-9_-]{32,}/g, kind: 'live' },
  { type: 'aws_access_key', label: 'AWS access key id', re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g, kind: 'live' },
  { type: 'jwt', label: 'JWT', re: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g, kind: 'jwt' },
  { type: 'private_key', label: 'Private key block', re: /-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----/g, kind: 'pem' },
];

/** A re-check asks for a full check when more than this share of the planned files changed. A judgement, not a measurement. */
export const RECHECK_MAX_SHARE = 1 / 3;
/** A finding's code counts as changed when any of the lines this far above or below it changed. */
export const WINDOW_LINES = 3;
/** From this many files to review, the estimate adds the large-app plan wording. */
export const BIG_APP_FILES = 150;
/** A review batch is one message of at most this many foreground subagents. */
export const BATCH_MAX = 6;

// Every file osv-scanner documents, one call each. go.mod is the Go file (osv-scanner does not read go.sum). requirements.txt and pom.xml are manifests, so their versions are best effort.
export const LOCKFILES: ReadonlySet<string> = new Set(['package-lock.json', 'yarn.lock', 'pnpm-lock.yaml', 'bun.lockb', 'bun.lock', 'go.mod', 'requirements.txt', 'poetry.lock', 'Pipfile.lock', 'pdm.lock', 'pylock.toml', 'uv.lock', 'Cargo.lock', 'Gemfile.lock', 'composer.lock',
  'pom.xml', 'gradle.lockfile', 'packages.lock.json', 'packages.config', 'pubspec.lock', 'mix.lock', 'conan.lock']);

// Swift and CocoaPods files osv-scanner cannot read. Trivy reads them when it is installed.
export const TRIVY_FILES: ReadonlySet<string> = new Set(['Package.resolved', 'Podfile.lock']);
