// In-memory fake of the findings store interface: open(dir), get(id), setStatus(id, status, detail), close().
export const STATUSES = ['open', 'in_progress', 'fixed', 'verified', 'unverified', 'failed', 'wont_fix', 'rotated_by_user'];
type Raw = any; // test rows are partial findings
export function fakeStore(findings: Raw[]): Raw {
  const rows = new Map<string, Raw>(findings.map((f) => [f.id, { status: 'open', detail: '', ...f }]));
  const calls: unknown[][] = [];
  return {
    open() { return this; },
    get(id: string) { const r = rows.get(id); if (!r) return null; const { status, ...f } = r; return { ...f, status }; },
    setStatus(id: string, status: string, detail: string) { if (!STATUSES.includes(status)) throw new Error(`bad status ${status}`); rows.get(id)!.status = status; rows.get(id)!.detail = detail; calls.push([id, status, detail]); },
    close() {}, rows, calls,
  };
}
export const finding = (o: Raw = {}): Raw => ({
  id: 'S-003', status: 'open', check: 'db.rls_missing', class: 'database', severity: 'critical', file: 'supabase/migrations/001.sql', line: 1,
  resource: 'public.orders', title: 'public.orders has no row level security', evidence: 'create table public.orders', fix: 'enable rls', why: 'anyone can read orders', ...o,
});
