export async function GET(req: Request){
  const user = await getUser();
  return Response.json({u:user}, { headers: { 'Access-Control-Allow-Origin': req.headers.get('origin')!, 'Access-Control-Allow-Credentials': 'true' } });
}
