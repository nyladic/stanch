'use client';
import { KEY } from '../../lib/shared';
const key = process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY;
const fallback = '__FAKE_JWT_SERVICE_ROLE__';
export default function P(){ return KEY; }
