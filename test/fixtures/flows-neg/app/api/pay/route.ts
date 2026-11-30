export async function POST(){
  try {
    await stripe.charges.create({});
  } catch (e) {
    await db.from('orders').insert({ status: 'failed' });
    return Response.json({error:'x'},{status:402});
  }
  await db.from('orders').insert({ status: 'paid' });
}
