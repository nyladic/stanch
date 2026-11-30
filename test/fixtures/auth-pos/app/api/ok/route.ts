export async function POST(){ const u = await getUser(); return Response.json({u}); }
