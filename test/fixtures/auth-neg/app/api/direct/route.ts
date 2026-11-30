import { createClient } from '@supabase/supabase-js';
export async function GET(){ const s = createClient(u, k); const { data: { user } } = await s.auth.getUser(); const db = createClient(u, process.env.SUPABASE_SERVICE_ROLE_KEY!); return Response.json(await db.from('x').select('*').eq('o', user.id)); }
