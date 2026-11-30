import { stripe } from '@/lib/stripe';
export async function POST(req: Request){
  const charge = await stripe.charges.create({ amount: 1 }).catch(() => null);
  await db.from('orders').insert({ status: 'paid' });
  return Response.json({});
}
