export async function GET(){ const { data:{ user } } = await s.auth.getUser(); if (user.user_metadata.role === 'admin') return Response.json({}); }
