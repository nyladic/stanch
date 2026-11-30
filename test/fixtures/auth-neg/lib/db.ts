import { createClient } from '@supabase/supabase-js';
export function privileged(){ return createClient(process.env.URL!, process.env.SUPABASE_SERVICE_ROLE_KEY!); }
export async function requireUser(){ const { data } = await createClient(process.env.URL!, process.env.ANON!).auth.getUser(); if(!data.user) throw new Error('401'); return data.user; }
