import { createClient } from '@supabase/supabase-js';
export default async function h(req, res){ const db = createClient(u, process.env.SUPABASE_SERVICE_ROLE_KEY); const { data } = await db.from('x').select('*'); res.json(data); }
