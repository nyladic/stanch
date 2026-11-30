import { createClient } from '@supabase/supabase-js';
export function privileged(){ return createClient(process.env.URL!, process.env.SUPABASE_SERVICE_ROLE_KEY!); }
export function plain(){ return createClient(process.env.URL!, process.env.ANON!); }
export async function currentUser(){ const { data } = await plain().auth.getUser(); return data.user; }
