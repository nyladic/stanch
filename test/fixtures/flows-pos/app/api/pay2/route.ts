export async function POST(){
  try {
    await stripe.paymentIntents.confirm('x');
  } catch (e) {}
  await db.from('orders').update({ status: 'succeeded' });
}
