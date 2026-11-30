// Replays supabase/migrations in order and keeps what the database would look like afterwards.
import type { Ctx, SrcFile } from '../types.js';
import { clauseBody, parenGroup, qualifiedName, splitTopLevel, statements, unquote } from './sql-parse.js';

const IDENT = String.raw`(?:"[^"]+"|[A-Za-z_][\w$]*)`;

const QNAME = String.raw`${IDENT}(?:\.${IDENT})?`;

const MIGRATION_FILE = /^supabase\/migrations\/.+\.sql$/;

const STORAGE_OBJECTS = 'storage.objects';

const NON_COLUMN_CLAUSE = /^(constraint|primary|foreign|unique|check|like|exclude)\b/i;

const USER_METADATA = /user_metadata|raw_user_meta_data/i;

const PRIVILEGED_WORDS = /role|admin|plan/i;

const USING_CLAUSE = /\busing\s*\(/i;

const WITH_CHECK_CLAUSE = /\bwith check\s*\(/i;

const POLICY_ROLES = /\bto ((?:[\w"]+ ?,? ?)+?)(?= using| with check|$)/i;

const POLICY_COMMAND = /\bfor (all|select|insert|update|delete)\b/i;

const DEFAULT_POLICY_COMMAND = 'all';

const DROP_OPTIONS = / (cascade|restrict)$/i;

const DROP_TABLE = /^drop table (?:if exists )?(.*)$/i;

const INSERT_BUCKETS = /^insert into storage\.buckets *\(([^)]*)\) *values *(.*?)(?: on conflict.*)?$/i;

const UPDATE_BUCKET = /^update storage\.buckets set (.*?) where (?:id|name) *= *'([^']+)'/i;

const DELETE_BUCKET = /^delete from storage\.buckets .*?'([^']+)'/i;

const SECURITY_INVOKER = /security_invoker *= *(true|on)/i;

export interface Policy { name: string; table: string; cmd: string; roles: string[]; using: string | null; check: string | null; file: string; line: number; sql: string }
export interface Table { name: string; declared: boolean; columns: string[]; rls: boolean; policies: Map<string, Policy>; limited: boolean; file: string; line: number; schema?: string }
export interface Fn { name: string; schema: string; file: string; line: number; definer: boolean; searchPath: boolean; anonGrant: boolean; body: string; trigger: boolean; grants: Set<string>; publicRevoked: boolean }
export interface View { name: string; schema: string; file: string; line: number; invoker: boolean; from: string[] }
export interface Bucket { name: string; public: boolean; file: string; line: number }
export interface UserMeta { resource: string; file: string; line: number; sql: string }
export interface SqlState { files: string[]; tables: Map<string, Table>; functions: Map<string, Fn>; views: Map<string, View>; buckets: Map<string, Bucket>; storagePolicies: Policy[]; misc: { userMetadata: UserMeta[] } }

const CREATE_TABLE = new RegExp(`^create (?:unlogged |temp(?:orary)? )?table (?:if not exists )?(${QNAME}) *\\(`, 'i');
const ALTER_TABLE = new RegExp(`^alter table (?:only |if exists )*(${QNAME}) (.*)$`, 'i');
const ADD_COLUMN = new RegExp(`add column (?:if not exists )?(${IDENT})`, 'gi');
const DROP_COLUMN = new RegExp(`drop column (?:if exists )?(${IDENT})`, 'gi');
const CREATE_POLICY = new RegExp(`^create policy (${IDENT}) on (${QNAME})`, 'i');
const DROP_POLICY = new RegExp(`^drop policy (?:if exists )?(${IDENT}) on (${QNAME})`, 'i');
const ALTER_POLICY = new RegExp(`^alter policy (${IDENT}) on (${QNAME})`, 'i');
const UPDATE_PRIVILEGE = new RegExp(`^(grant|revoke) update (\\()?.*? on (?:table )?(${QNAME})`, 'i');
const CREATE_FUNCTION = new RegExp(`^create (?:or replace )?function (${QNAME}) *\\(`, 'i');
const GRANT_FUNCTION = new RegExp(`^grant (?:execute|all)(?: privileges)? on (?:function|routine) (${QNAME}).* to (.*)$`, 'i');
const REVOKE_FUNCTION = new RegExp(`^revoke (?:execute|all)(?: privileges)? on (?:function|routine) (${QNAME}).* from (.*)$`, 'i');
const CREATE_VIEW = new RegExp(`^create (?:or replace )?(?:materialized )?view (${QNAME})(?: with *\\(([^)]*)\\))? as (.*)$`, 'i');
const VIEW_SOURCE = new RegExp(`\\b(?:from|join) +(${QNAME})`, 'gi');

interface Replay {
  tables: Map<string, Table>;
  functions: Map<string, Fn>;
  views: Map<string, View>;
  buckets: Map<string, Bucket>;
  storagePolicies: Policy[];
  userMetadata: UserMeta[];
}
interface Statement { sql: string; file: string; line: number }
type Handler = (replay: Replay, statement: Statement) => boolean;

const group = (match: RegExpExecArray, index: number): string => match[index] ?? '';
const splitList = (text: string): string[] => text.toLowerCase().split(/[ ,]+/).filter(Boolean);
const rolesOf = (sql: string): string[] | null => {
  const match = POLICY_ROLES.exec(sql);
  return match ? splitList(group(match, 1)) : null;
};

function tableFor(replay: Replay, full: string): Table {
  const known = replay.tables.get(full);
  if (known) return known;
  const created: Table = { name: full, declared: false, columns: [], rls: false, policies: new Map(), limited: false, file: '', line: 0 };
  replay.tables.set(full, created);
  return created;
}

const createTable: Handler = (replay, { sql, file, line }) => {
  const match = CREATE_TABLE.exec(sql);
  if (!match) return false;
  const name = qualifiedName(group(match, 1));
  const table = tableFor(replay, name.full);
  table.declared = true;
  table.file = file;
  table.line = line;
  table.schema = name.schema;
  table.columns = splitTopLevel(parenGroup(sql, match[0].length - 1))
    .filter((column) => !NON_COLUMN_CLAUSE.test(column))
    .map((column) => unquote(column.split(/\s+/)[0] ?? '').toLowerCase());
  return true;
};

const alterTable: Handler = (replay, { sql }) => {
  const match = ALTER_TABLE.exec(sql);
  if (!match) return false;
  const table = tableFor(replay, qualifiedName(group(match, 1)).full);
  const rest = group(match, 2);
  if (/\bdisable row level security\b/i.test(rest)) table.rls = false;
  else if (/\benable row level security\b/i.test(rest)) table.rls = true;
  for (const added of rest.matchAll(ADD_COLUMN)) table.columns.push(unquote(group(added, 1)).toLowerCase());
  for (const dropped of rest.matchAll(DROP_COLUMN)) table.columns = table.columns.filter((column) => column !== unquote(group(dropped, 1)).toLowerCase());
  return true;
};

const dropTable: Handler = (replay, { sql }) => {
  const match = DROP_TABLE.exec(sql);
  if (!match) return false;
  for (const name of group(match, 1).replace(DROP_OPTIONS, '').split(',')) replay.tables.delete(qualifiedName(name.trim()).full);
  return true;
};

const createPolicy: Handler = (replay, { sql, file, line }) => {
  const match = CREATE_POLICY.exec(sql);
  if (!match) return false;
  const table = tableFor(replay, qualifiedName(group(match, 2)).full);
  const name = unquote(group(match, 1));
  const policy: Policy = {
    name, table: table.name, cmd: (POLICY_COMMAND.exec(sql)?.[1] ?? DEFAULT_POLICY_COMMAND).toLowerCase(), roles: rolesOf(sql) ?? [],
    using: clauseBody(sql, USING_CLAUSE), check: clauseBody(sql, WITH_CHECK_CLAUSE), file, line, sql,
  };
  table.policies.set(name, policy);
  if (table.name === STORAGE_OBJECTS) replay.storagePolicies.push(policy);
  if (USER_METADATA.test(sql)) replay.userMetadata.push({ resource: `${table.name}/${name}`, file, line, sql });
  return true;
};

const dropPolicy: Handler = (replay, { sql }) => {
  const match = DROP_POLICY.exec(sql);
  if (!match) return false;
  tableFor(replay, qualifiedName(group(match, 2)).full).policies.delete(unquote(group(match, 1)));
  return true;
};

const alterPolicy: Handler = (replay, { sql, file, line }) => {
  const match = ALTER_POLICY.exec(sql);
  if (!match) return false;
  const policy = tableFor(replay, qualifiedName(group(match, 2)).full).policies.get(unquote(group(match, 1)));
  if (!policy) return true;
  if (USING_CLAUSE.test(sql)) policy.using = clauseBody(sql, USING_CLAUSE);
  if (WITH_CHECK_CLAUSE.test(sql)) policy.check = clauseBody(sql, WITH_CHECK_CLAUSE);
  const roles = rolesOf(sql);
  if (roles) policy.roles = roles;
  policy.sql = sql;
  policy.line = line;
  policy.file = file;
  return true;
};

const updatePrivilege: Handler = (replay, { sql }) => {
  const match = UPDATE_PRIVILEGE.exec(sql);
  if (!match) return false;
  const isRevoke = group(match, 1).toLowerCase() === 'revoke';
  if (isRevoke || group(match, 2)) tableFor(replay, qualifiedName(group(match, 3)).full).limited = true;
  return true;
};

const createFunction: Handler = (replay, { sql, file, line }) => {
  const match = CREATE_FUNCTION.exec(sql);
  if (!match) return false;
  const name = qualifiedName(group(match, 1));
  const previous = replay.functions.get(name.full);
  replay.functions.set(name.full, {
    name: name.full, schema: name.schema, file, line, definer: /\bsecurity definer\b/i.test(sql), searchPath: /\bset search_path\b/i.test(sql),
    anonGrant: previous?.anonGrant ?? false, body: sql, trigger: /\breturns (?:trigger|event_trigger)\b/i.test(sql),
    grants: previous?.grants ?? new Set(), publicRevoked: previous?.publicRevoked ?? false,
  });
  if (USER_METADATA.test(sql) && PRIVILEGED_WORDS.test(sql)) replay.userMetadata.push({ resource: name.full, file, line, sql });
  return true;
};

const grantFunction: Handler = (replay, { sql }) => {
  const match = GRANT_FUNCTION.exec(sql);
  if (!match) return false;
  const fn = replay.functions.get(qualifiedName(group(match, 1)).full);
  if (!fn) return true;
  const grantees = group(match, 2);
  if (/\b(anon|public)\b/i.test(grantees)) fn.anonGrant = true;
  for (const role of splitList(grantees)) fn.grants.add(role);
  return true;
};

const revokeFunction: Handler = (replay, { sql }) => {
  const match = REVOKE_FUNCTION.exec(sql);
  if (!match) return false;
  const fn = replay.functions.get(qualifiedName(group(match, 1)).full);
  if (!fn) return true;
  for (const role of splitList(group(match, 2).replace(DROP_OPTIONS, ''))) {
    if (role === 'public') fn.publicRevoked = true;
    fn.grants.delete(role);
  }
  return true;
};

const createView: Handler = (replay, { sql, file, line }) => {
  const match = CREATE_VIEW.exec(sql);
  if (!match) return false;
  const name = qualifiedName(group(match, 1));
  replay.views.set(name.full, {
    name: name.full, schema: name.schema, file, line, invoker: SECURITY_INVOKER.test(group(match, 2)),
    from: [...group(match, 3).matchAll(VIEW_SOURCE)].map((source) => qualifiedName(group(source, 1)).full),
  });
  return true;
};

const insertBuckets: Handler = (replay, { sql, file, line }) => {
  const match = INSERT_BUCKETS.exec(sql);
  if (!match) return false;
  const columns = group(match, 1).split(',').map((column) => unquote(column.trim()).toLowerCase());
  let rest = group(match, 2);
  for (let open = rest.indexOf('('); open >= 0; open = rest.indexOf('(')) {
    const body = parenGroup(rest, open);
    rest = rest.slice(open + body.length + 2);
    const values = splitTopLevel(body).map((value) => value.trim().replace(/^'(.*)'$/, '$1'));
    const valueOf = (column: string): string | undefined => values[columns.indexOf(column)];
    const name = valueOf('name') ?? valueOf('id');
    if (!name) continue;
    replay.buckets.set(name, { name, public: /^true$/i.test(valueOf('public') ?? ''), file, line });
  }
  return true;
};

const updateBucket: Handler = (replay, { sql, file, line }) => {
  const match = UPDATE_BUCKET.exec(sql);
  if (!match) return false;
  const visibility = /\bpublic *= *(true|false)/i.exec(group(match, 1));
  if (!visibility) return true;
  const name = group(match, 2);
  const bucket = replay.buckets.get(name) ?? { name, public: false, file: '', line: 0 };
  bucket.public = group(visibility, 1).toLowerCase() === 'true';
  bucket.file = file;
  bucket.line = line;
  replay.buckets.set(name, bucket);
  return true;
};

const deleteBucket: Handler = (replay, { sql }) => {
  const match = DELETE_BUCKET.exec(sql);
  if (!match) return false;
  replay.buckets.delete(group(match, 1));
  return true;
};

const HANDLERS: readonly Handler[] = [
  createTable, alterTable, dropTable, createPolicy, dropPolicy, alterPolicy, updatePrivilege, createFunction, grantFunction, revokeFunction,
  createView, insertBuckets, updateBucket, deleteBucket,
];

/** The migration files in the order they replay. */
export const migrationFiles = (ctx: Ctx): SrcFile[] => ctx.files.filter((file) => MIGRATION_FILE.test(file.rel)).sort((a, b) => a.rel.localeCompare(b.rel));

export function replay(ctx: Ctx): SqlState {
  if (ctx.cache.sql) return ctx.cache.sql;
  const files = migrationFiles(ctx);
  const state: Replay = { tables: new Map(), functions: new Map(), views: new Map(), buckets: new Map(), storagePolicies: [], userMetadata: [] };
  for (const file of files) {
    for (const { sql, line } of statements(file.text)) {
      const statement: Statement = { sql, file: file.rel, line };
      HANDLERS.some((handle) => handle(state, statement));
    }
  }
  const result: SqlState = {
    files: files.map((file) => file.rel), tables: state.tables, functions: state.functions, views: state.views, buckets: state.buckets,
    storagePolicies: state.storagePolicies, misc: { userMetadata: state.userMetadata },
  };
  ctx.cache.sql = result;
  return result;
}
