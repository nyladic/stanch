import { privileged } from '@/lib/db';
export async function POST(req: Request){ const b = await req.json(); await privileged().from('things').update(b).eq('id', b.id); return Response.json({ok:true}); }
