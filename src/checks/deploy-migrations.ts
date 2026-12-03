// Whether the supabase migrations can rebuild an empty database: no statement may use a table before it is created.
import type { Ctx, Finding } from '../types.js';
import { mk, isTestPath } from '../finding.js';
import { isJs } from '../context.js';
import { statements } from './sql-parse.js';
import { migrationFiles } from './sql-replay.js';
import { STORAGE_LOOKBACK, PREVIOUS_LINE_TAIL, TABLES_NAMED_IN_TITLE, EVIDENCE_LENGTH, NAME } from '../config.js';

const SYSTEM_SCHEMA = /^(?:auth|storage|extensions|pg_catalog|information_schema|cron|net|vault|realtime|graphql|graphql_public|supabase_[a-z_]+|pgsodium[a-z_]*|pg_temp|pgbouncer|_[a-z_]+)$/;

const TABLE_REFERENCES = [
  new RegExp(`^alter table (?:if exists )?(?:only )?${NAME}`, 'i'), new RegExp(`^create (?:unique )?index (?:concurrently )?(?:if not exists )?(?:\\S+ )?on (?:only )?${NAME}`, 'i'),
  new RegExp(`^create policy .+? on ${NAME}`, 'i'), new RegExp(`^create (?:constraint )?trigger .+? on ${NAME}`, 'i'), new RegExp(`^insert into ${NAME}`, 'i'),
  new RegExp(`^comment on table ${NAME}`, 'i'), new RegExp(`^(?:grant|revoke) .+? on (?:table )?${NAME}`, 'i'),
] as const;

const CREATE_RELATION = new RegExp(`^create (?:or replace )?(?:unlogged |temp(?:orary)? |materialized |foreign )?(?:table|view) (?:if not exists )?${NAME}`, 'i');

const CREATE_TABLE_STATEMENT = /^create (?:or replace )?(?:unlogged )?table /i;

const FOREIGN_KEY = new RegExp(`\\breferences ${NAME}`, 'gi');

const SUPABASE_FROM_CALL = /\.from\(\s*(['"`])([A-Za-z_]\w*)\1\s*\)/g;

const STORAGE_BEFORE_CALL = /storage\s*$/;

const DEPLOY_MIGRATIONS_DEFAULT_SCHEMA = 'public';

interface Statement { sql: string; line: number; file: string }
interface TableRead { table: string; file: string; line: number; text: string }

function qualify(name: string): { schema: string; full: string } {
  const parts = name.replace(/"/g, '').split('.');
  const schema = (parts.length > 1 ? (parts[0] ?? '') : DEPLOY_MIGRATIONS_DEFAULT_SCHEMA).toLowerCase();
  return { schema, full: `${schema}.${(parts[parts.length - 1] ?? '').toLowerCase()}` };
}

function referencesOf(sql: string): string[] {
  const references: string[] = [];
  for (const pattern of TABLE_REFERENCES) {
    const match = pattern.exec(sql);
    if (match) { references.push(match[1] ?? ''); break; }
  }
  if (CREATE_TABLE_STATEMENT.test(sql)) for (const match of sql.matchAll(FOREIGN_KEY)) references.push(match[1] ?? '');
  return references;
}

function replayFinding(ctx: Ctx, statement: Statement, key: string, createdLater: boolean): Finding {
  return mk(ctx, { check: 'deploy.migration_replay', resource: key, severity: 'medium', confidence: 'likely', file: statement.file, line: statement.line,
    title: createdLater
      ? `Migration uses ${key} before it is created (created later), so a fresh database fails to replay`
      : `Cannot tell: migration uses ${key} but no migration creates it (it may have been made in the dashboard), so a fresh database may fail`,
    evidence: statement.sql, evidenceMax: EVIDENCE_LENGTH,
    fix: createdLater
      ? 'Move the create table statement into an earlier migration, or rename the migration files so the table is created first.'
      : 'Add a migration that creates the table, so an empty database can be rebuilt from the migrations alone.' });
}

interface OrderResult { findings: Finding[]; flagged: Set<string>; allCreated: Set<string> }

function checkCreationOrder(ctx: Ctx, statementList: Statement[]): OrderResult {
  const allCreated = new Set<string>();
  for (const statement of statementList) {
    const created = CREATE_RELATION.exec(statement.sql);
    if (created) allCreated.add(qualify(created[1] ?? '').full);
  }
  const findings: Finding[] = [];
  const createdSoFar = new Set<string>();
  const flagged = new Set<string>();
  for (const statement of statementList) {
    const references = referencesOf(statement.sql);
    const created = CREATE_RELATION.exec(statement.sql);
    if (created) createdSoFar.add(qualify(created[1] ?? '').full);
    for (const reference of references) {
      const { schema, full } = qualify(reference);
      if (SYSTEM_SCHEMA.test(schema) || createdSoFar.has(full) || flagged.has(full)) continue;
      flagged.add(full);
      findings.push(replayFinding(ctx, statement, full, allCreated.has(full)));
    }
  }
  return { findings, flagged, allCreated };
}

function isStorageCall(lines: readonly string[], index: number, matchIndex: number): boolean {
  const line = lines[index] ?? '';
  const head = line.slice(0, matchIndex);
  const previous = (lines[index - 1] ?? '').trimEnd();
  const lookback = `${head} ${index ? previous.slice(-PREVIOUS_LINE_TAIL) : ''}`;
  return STORAGE_BEFORE_CALL.test(head.trimEnd()) || (!head.trim() && STORAGE_BEFORE_CALL.test(previous)) || lookback.slice(-STORAGE_LOOKBACK).includes('storage');
}

function tableReads(ctx: Ctx, known: ReadonlySet<string>, flagged: ReadonlySet<string>): TableRead[] {
  const seen = new Set<string>();
  const reads: TableRead[] = [];
  for (const file of ctx.files) {
    if (!isJs(file.rel) || isTestPath(file.rel)) continue;
    file.lines.forEach((line, index) => {
      for (const call of line.matchAll(SUPABASE_FROM_CALL)) {
        if (isStorageCall(file.lines, index, call.index)) continue;
        const table = (call[2] ?? '').toLowerCase();
        if (known.has(table) || seen.has(table) || flagged.has(`${DEPLOY_MIGRATIONS_DEFAULT_SCHEMA}.${table}`)) continue;
        seen.add(table);
        reads.push({ table, file: file.rel, line: index + 1, text: line });
      }
    });
  }
  return reads;
}

// One finding for the whole folder: a list of tables is one cause, not twelve problems.
function unmigratedReadsFinding(ctx: Ctx, reads: TableRead[]): Finding | null {
  const first = reads[0];
  if (!first) return null;
  const names = reads.map((read) => read.table);
  const many = names.length > 1;
  const listed = names.slice(0, TABLES_NAMED_IN_TITLE).join(', ');
  const more = names.length > TABLES_NAMED_IN_TITLE ? ` and ${names.length - TABLES_NAMED_IN_TITLE} more` : '';
  return mk(ctx, { check: 'deploy.migration_replay', resource: `${DEPLOY_MIGRATIONS_DEFAULT_SCHEMA}.${first.table}`, severity: 'medium', confidence: 'likely', file: first.file, line: first.line,
    title: `Cannot tell: the code reads ${names.length} table${many ? 's' : ''} that no migration creates (${listed}${more}); ${many ? 'they' : 'it'} may exist only in your Supabase dashboard, so a fresh database from the migrations lacks ${many ? 'them' : 'it'}`,
    evidence: first.text, fix: 'Add a migration that creates each table (a schema dump of the live database is enough), then replay all migrations on an empty database.' });
}

export function migrationFindings(ctx: Ctx): Finding[] {
  const files = migrationFiles(ctx);
  if (!files.length) return [];
  const statementList = files.flatMap((file) => statements(file.text).map((statement) => ({ ...statement, file: file.rel })));
  const order = checkCreationOrder(ctx, statementList);
  if (!ctx.stack.supabase) return order.findings;
  const known = new Set([...order.allCreated].map((key) => key.split('.')[1] ?? ''));
  const unmigrated = unmigratedReadsFinding(ctx, tableReads(ctx, known, order.flagged));
  return unmigrated ? [...order.findings, unmigrated] : order.findings;
}
