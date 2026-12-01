import type { Ctx, Finding } from '../types.js';
import { mk } from '../finding.js';
import { isJs } from '../context.js';
import { escapeRegExp } from '../text.js';
import { isTrueExpression } from './sql-parse.js';
import { replay } from './sql-replay.js';
import type { Fn, Policy, SqlState, Table } from './sql-replay.js';

const PUBLIC_SCHEMA = 'public';

const PRIVATE_TABLE = /message|order|payment|profile|user|card|account|invoice|billing|customer|address|chat|secret|token|session|subscription|patient|medical/i;

const PRIVATE_COLUMN = /^(email|phone|address|body|ssn|password|dob|iban|cvc)$|email|card|phone|address/i;

const PRIVATE_BUCKET = /invoice|receipt|document|private|contract|kyc/i;

const CATALOGUE_NAME = /(?:^|_)(?:plans?|prices?|pricing|products?|countr(?:y|ies)|categor(?:y|ies)|faqs?|currenc(?:y|ies)|regions?|tags?|features?)$/i;

const OWNER_IDENTIFYING_COLUMN = /^(user_id|owner_id|customer_id|account_id|member_id|email|phone)$|email|phone|address/i;

const OWNER_COLUMN = /^(user_id|owner_id|author_id|created_by|profile_id)$/;

const PRIVILEGE_COLUMNS: readonly string[] = ['role', 'is_admin', 'plan'];

const OWNER_CHECKED_COMMANDS: readonly string[] = ['select', 'update', 'delete', 'all'];

const WRITE_COMMANDS: readonly string[] = ['insert', 'update', 'delete', 'all'];

const CALLER_ROLES: readonly string[] = ['anon', 'authenticated', 'public'];

const STORAGE_OBJECTS_RESOURCE = 'storage.objects';

const ROLE_ONLY_CHECK = /auth\.role\(\)/i;

const CALLER_IDENTITY = /auth\.uid|auth\.jwt|current_user|session_user|\buid\(|user_id|owner_id|author_id|created_by|profile_id|\bexists\b|\b(?!auth\b)[a-z_]\w*\s*\(/i;

const STORAGE_GUARD = /auth\.uid|auth\.jwt|authenticated|\bfalse\b/i;

const DEFINER_SAFE = /auth\.uid\(|auth\.jwt\(|auth\.role\(|\bcurrent_user\b|\bsession_user\b|request\.jwt|\bis_admin\b|\bhas_role\b|\bhas_permission\b|\bcheck_role\b|\bis_member\b|\bauthorize\(/i;

const USER_METADATA_LINE = /user_metadata|raw_user_meta_data/;

const ACCESS_WORDS = /\b(role|is_?admin|admin|plan|permission)/i;

const TIMESTAMP_COLUMN = /(?:^|_)(?:updated|modified|created|changed)(?:_at|_on)?$|^(?:ts|timestamp)$/;

const NEW_ASSIGNMENT = /\bnew\.(\w+)\s*(?::?=)/gi;

const DATA_TOUCHING_SQL = /\b(?:insert\s+into|update\s+(?!set\b)[\w."]+\s+set|delete\s+from|perform|execute|select\b[^;]*\bfrom)\b/i;

const FUNCTION_SIGNATURE = /\bfunction\s+[\w."]+(?:\.[\w."]+)?\s*\(([^)]*)\)\s*returns\s+(setof\s+|table\b)?/i;

const TOKEN_PARAMETER = /^(?:in\s+)?("?[a-z_][\w]*"?)\s+\S/i;

const DOLLAR_BODY = /\bas\s+(\$[\w]*\$)([\s\S]*)\1/i;

const TOKEN_LISTING = /\b(?:join|union|like|ilike|similar to|json_agg|jsonb_agg|array_agg|string_agg|generate_series)\b|%|\b(?:or|in)\b\s*\(?\s*[\w."]+\s*[=(]/;

const DATABASE_SERVICE_ROLE = 'service_role';

export { replay } from './sql-replay.js';
export { statements } from './sql-parse.js';
export type { SqlState } from './sql-replay.js';

export const id = 'db';

// A trigger function whose body only assigns timestamp columns on NEW touches no other data, so owner rights add little risk.
export function onlyTimestamps(body: string): boolean {
  const text = body.replace(/^.*?\$[A-Za-z_]*\$/, '');
  const assigned = [...text.matchAll(NEW_ASSIGNMENT)].map((match) => (match[1] ?? '').toLowerCase());
  if (!assigned.length || !assigned.every((column) => TIMESTAMP_COLUMN.test(column))) return false;
  return !DATA_TOUCHING_SQL.test(text);
}

const secondPart = (name: string): string => name.split('.')[1] ?? '';
const isPrivateTable = (table: Table): boolean => PRIVATE_TABLE.test(secondPart(table.name)) || table.columns.some((column) => PRIVATE_COLUMN.test(column));
const isCatalogue = (table: Table): boolean => table.declared && CATALOGUE_NAME.test(secondPart(table.name)) && !table.columns.some((column) => OWNER_IDENTIFYING_COLUMN.test(column));
const isServiceOnly = (roles: string[]): boolean => roles.length > 0 && roles.every((role) => role === DATABASE_SERVICE_ROLE);

// using (true), or a check on the caller's role alone (auth.role() = 'authenticated'), is no owner check.
const isOwnerMissing = (expression: string | null): boolean =>
  isTrueExpression(expression) || (expression !== null && ROLE_ONLY_CHECK.test(expression) && !CALLER_IDENTITY.test(expression.replace(/auth\.role\(\)/gi, '')));

function tokenParameter(signature: string): string | null {
  const parameters = signature.split(',').map((part) => part.trim()).filter(Boolean);
  if (parameters.length !== 1) return null;
  const name = TOKEN_PARAMETER.exec(parameters[0] ?? '')?.[1]?.replace(/"/g, '');
  return name && /token/i.test(name) ? name : null;
}

// A security definer function that takes one unguessable token and returns the one row it names is a public
// lookup by design (tracking and share links). It is not that when it can return more than that row or lets a
// caller walk the keyspace: setof or table results, aggregates, joins, pattern matches, or no equality on the token.
function isTokenLookup(sql: string): boolean {
  const signature = FUNCTION_SIGNATURE.exec(sql);
  if (!signature || signature[2]) return false;
  const name = tokenParameter(signature[1] ?? '');
  if (!name) return false;
  const body = (DOLLAR_BODY.exec(sql)?.[2] ?? '').toLowerCase();
  if (!new RegExp(`\\bwhere\\s+[\\w."]+\\s*=\\s*${escapeRegExp(name.toLowerCase())}\\b`).test(body)) return false;
  if (TOKEN_LISTING.test(body)) return false;
  return (body.match(/\bfrom\b/g) ?? []).length === 1 && !/\blimit\s+(?!1\b)\d+/.test(body);
}

function policyFindings(ctx: Ctx, table: Table): Finding[] {
  const out: Finding[] = [];
  for (const policy of table.policies.values()) {
    if (isServiceOnly(policy.roles)) continue;
    const allowsAll = isTrueExpression(policy.using) || isTrueExpression(policy.check);
    if (allowsAll && (table.declared ? isPrivateTable(table) : PRIVATE_TABLE.test(table.name))) {
      out.push(mk(ctx, { check: 'db.policy_true_hint', resource: table.name, severity: isCatalogue(table) ? 'low' : 'medium', confidence: 'likely', file: policy.file, line: policy.line,
        title: `Policy "${policy.name}" on ${table.name} allows everything (using/check true) and the table looks private`, evidence: policy.sql,
        fix: 'Restrict the policy to the owner (for example auth.uid() = user_id), or confirm the table is public by design.' }));
    }
    if (table.declared && table.columns.some((column) => OWNER_COLUMN.test(column)) && OWNER_CHECKED_COMMANDS.includes(policy.cmd) && isOwnerMissing(policy.using)) {
      out.push(mk(ctx, { check: 'db.policy_owner_missing', resource: `${table.name}/${policy.name}`, severity: 'high', confidence: 'likely', file: policy.file, line: policy.line,
        title: `Policy "${policy.name}" on ${table.name} (${policy.cmd}) does not check the row owner, and the table has an owner column`, evidence: policy.sql,
        fix: 'Restrict the policy to the owner, for example using ((select auth.uid()) = user_id), or move shared access to an explicit membership check.' }));
    }
    if (policy.cmd === 'update' && policy.check === null && !table.limited && table.columns.some((column) => PRIVILEGE_COLUMNS.includes(column))) {
      out.push(mk(ctx, { check: 'db.update_no_check', resource: table.name, severity: 'high', confidence: 'likely', file: policy.file, line: policy.line,
        title: `Update policy "${policy.name}" on ${table.name} has no with check, and the table has a role, is_admin or plan column`, evidence: policy.sql,
        fix: 'Add a with check that pins role/plan, or revoke update and grant it only on the safe columns.' }));
    }
  }
  return out;
}

function tableFindings(ctx: Ctx, state: SqlState): Finding[] {
  const out: Finding[] = [];
  for (const table of state.tables.values()) {
    if (table.declared && table.schema === PUBLIC_SCHEMA && !table.rls) {
      out.push(mk(ctx, { check: 'db.rls_missing', resource: table.name, severity: 'critical', confidence: 'certain', file: table.file, line: table.line,
        title: `Table ${table.name} has no row level security`, evidence: `create table ${table.name}`, fix: `Run "alter table ${table.name} enable row level security;" and add policies for the access you intend.` }));
    }
    if (table.name.startsWith(`${PUBLIC_SCHEMA}.`)) out.push(...policyFindings(ctx, table));
  }
  return out;
}

function bucketFindings(ctx: Ctx, state: SqlState): Finding[] {
  const out: Finding[] = [];
  for (const bucket of state.buckets.values()) {
    const nameWords = bucket.name.toLowerCase().split(/[^a-z0-9]+/);
    if (bucket.public && (PRIVATE_BUCKET.test(bucket.name) || nameWords.some((word) => word === 'id' || word === 'ids'))) {
      out.push(mk(ctx, { check: 'db.bucket_public_hint', resource: bucket.name, severity: 'medium', confidence: 'likely', file: bucket.file, line: bucket.line,
        title: `Storage bucket "${bucket.name}" is public and its name suggests private files`, evidence: `bucket ${bucket.name} public = true`, fix: 'Make the bucket private and serve files with signed URLs, or confirm the content is meant to be public.' }));
    }
  }
  return out;
}

function definerSearchPathFinding(ctx: Ctx, fn: Fn): Finding {
  return mk(ctx, { check: 'db.security_definer', resource: fn.name, severity: fn.trigger && onlyTimestamps(fn.body) ? 'low' : 'medium', confidence: 'likely', file: fn.file, line: fn.line,
    title: `security definer function ${fn.name} ${fn.searchPath ? 'is granted to anon' : 'has no fixed search_path'}`, evidence: `function ${fn.name} security definer`,
    fix: 'Add set search_path = \'\', revoke execute from public and anon, and grant it only to the roles that need it.' });
}

function definerExecutableFinding(ctx: Ctx, fn: Fn, roles: Set<string>): Finding {
  if (isTokenLookup(fn.body)) {
    return mk(ctx, { check: 'db.definer_executable', resource: fn.name, severity: 'low', confidence: 'likely', file: fn.file, line: fn.line,
      title: `security definer function ${fn.name} is a public lookup by token that returns only the one row the token names`, evidence: `function ${fn.name} security definer`,
      fix: 'Fine when the token is long and random. Make sure it cannot be guessed or listed, never return other rows or user fields, and rate limit the call.' });
  }
  const callers = fn.publicRevoked ? [...roles].filter((role) => role === 'anon' || role === 'authenticated').join(' and ') : 'anyone (default public grant)';
  return mk(ctx, { check: 'db.definer_executable', resource: fn.name, severity: 'high', confidence: 'likely', file: fn.file, line: fn.line,
    title: `security definer function ${fn.name} runs with owner rights, can be called by ${callers}, and checks no caller identity`,
    evidence: `function ${fn.name} security definer`, fix: 'Check auth.uid() or a role inside the function, revoke execute from public and anon, and grant it only to the roles that need it.' });
}

function functionFindings(ctx: Ctx, state: SqlState): Finding[] {
  const out: Finding[] = [];
  for (const fn of state.functions.values()) {
    if (fn.schema === PUBLIC_SCHEMA && fn.definer && (!fn.searchPath || fn.anonGrant)) out.push(definerSearchPathFinding(ctx, fn));
  }
  for (const fn of state.functions.values()) {
    if (fn.schema !== PUBLIC_SCHEMA || !fn.definer || fn.trigger) continue;
    const roles = new Set([...fn.grants, ...(fn.publicRevoked ? [] : ['public'])]);
    if (!CALLER_ROLES.some((role) => roles.has(role))) continue;
    if (DEFINER_SAFE.test(fn.body)) continue;
    out.push(definerExecutableFinding(ctx, fn, roles));
  }
  return out;
}

function storageWriteFindings(ctx: Ctx, policies: readonly Policy[]): Finding[] {
  const out: Finding[] = [];
  for (const policy of policies) {
    if (!WRITE_COMMANDS.includes(policy.cmd) || isServiceOnly(policy.roles)) continue;
    const isOpen = policy.roles.length === 0 || policy.roles.some((role) => role === 'anon' || role === 'public');
    if (!isOpen || STORAGE_GUARD.test(`${policy.using ?? ''} ${policy.check ?? ''}`)) continue;
    out.push(mk(ctx, { check: 'db.storage_bucket_open_write', resource: `${STORAGE_OBJECTS_RESOURCE}/${policy.name}`, severity: 'high', confidence: 'likely', file: policy.file, line: policy.line,
      title: `Policy "${policy.name}" on storage.objects lets ${policy.roles.length ? policy.roles.join(' and ') : 'any role (default public)'} ${policy.cmd === 'all' ? 'write and delete' : policy.cmd} files without signing in`, evidence: policy.sql,
      fix: 'Limit the policy to authenticated users and check ownership, for example auth.uid()::text = (storage.foldername(name))[1].' }));
  }
  return out;
}

function viewFindings(ctx: Ctx, state: SqlState): Finding[] {
  const out: Finding[] = [];
  for (const view of state.views.values()) {
    if (view.schema !== PUBLIC_SCHEMA || view.invoker) continue;
    const over = view.from.find((name) => state.tables.get(name)?.rls);
    if (!over) continue;
    out.push(mk(ctx, { check: 'db.view_no_invoker', resource: view.name, severity: 'medium', confidence: 'likely', file: view.file, line: view.line,
      title: `View ${view.name} reads RLS table ${over} without security_invoker`, evidence: `view ${view.name}`, fix: 'Create the view with (security_invoker = true) so row level security applies to the caller.' }));
  }
  return out;
}

function storageScopeFindings(ctx: Ctx, policies: readonly Policy[]): Finding[] {
  const out: Finding[] = [];
  for (const policy of policies) {
    if (policy.cmd === 'select' && !isTrueExpression(policy.using)) continue;
    if (isServiceOnly(policy.roles)) continue;
    const text = `${policy.using ?? ''} ${policy.check ?? ''}`;
    if (isTrueExpression(policy.using) || isTrueExpression(policy.check) || !/bucket_id/i.test(text)) {
      out.push(mk(ctx, { check: 'db.storage_objects_policy', resource: `${STORAGE_OBJECTS_RESOURCE}/${policy.name}`, severity: 'medium', confidence: 'likely', file: policy.file, line: policy.line,
        title: `Policy "${policy.name}" on storage.objects is not limited to a bucket`, evidence: policy.sql, fix: 'Add a bucket_id condition and an ownership check to the policy.' }));
    }
  }
  return out;
}

function userMetadataFindings(ctx: Ctx, state: SqlState): Finding[] {
  const out: Finding[] = [];
  for (const entry of state.misc.userMetadata) {
    out.push(mk(ctx, { check: 'db.user_metadata_trust', resource: entry.resource, severity: 'high', confidence: 'likely', file: entry.file, line: entry.line,
      title: 'Policy or function trusts user_metadata, which the user can edit', evidence: entry.sql, fix: 'Keep roles in app_metadata or a table only the server can write.' }));
  }
  for (const file of ctx.files) {
    if (!isJs(file.rel) && !file.rel.endsWith('.py')) continue;
    file.lines.forEach((line, index) => {
      if (!USER_METADATA_LINE.test(line) || !ACCESS_WORDS.test(line)) return;
      out.push(mk(ctx, { check: 'db.user_metadata_trust', resource: file.rel, severity: 'high', confidence: 'likely', file: file.rel, line: index + 1,
        title: 'Code decides access from user_metadata, which the user can edit', evidence: line, fix: 'Read the role from app_metadata or a server-written table.' }));
    });
  }
  return out;
}

export function run(ctx: Ctx): Finding[] {
  const state = replay(ctx);
  return [
    ...tableFindings(ctx, state), ...bucketFindings(ctx, state), ...functionFindings(ctx, state), ...storageWriteFindings(ctx, state.storagePolicies),
    ...viewFindings(ctx, state), ...storageScopeFindings(ctx, state.storagePolicies), ...userMetadataFindings(ctx, state),
  ];
}
