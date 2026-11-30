import { privileged, requireUser } from '@/lib/db';
export async function POST(req: Request){ const u = await requireUser(); await privileged().from('things').insert({ owner: u.id }); return Response.json({ok:true}); }
