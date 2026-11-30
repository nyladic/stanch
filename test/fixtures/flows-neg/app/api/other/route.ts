export async function GET(){ await fetch('/x').catch(() => null); await db.from('t').insert({status:'paid'}); }
