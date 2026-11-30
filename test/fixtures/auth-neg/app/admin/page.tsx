import { getServerSession } from 'next-auth';
export default async function Admin(){ const s = await getServerSession(); if (s?.user.role !== 'admin') return null; return <p>admin</p>; }
