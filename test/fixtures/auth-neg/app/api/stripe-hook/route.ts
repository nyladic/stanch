import { createClient } from '@supabase/supabase-js';
export async function POST(req: Request){ const db = createClient(u, process.env.SUPABASE_SERVICE_ROLE_KEY!); await db.from('orders').update({status:'x'}); return Response.json({}); }
