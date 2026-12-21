import { key, put, get } from '../../lib/store';

export const dynamic = 'force-dynamic';

const H = { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' };

export async function POST(req) {
  const k = key(req);
  if (!k) return new Response('', { status: 400, headers: H });
  put(k, await req.text());
  return new Response('', { status: 200, headers: H });
}

export async function GET(req) {
  const k = key(req);
  if (!k) return new Response('', { status: 400, headers: H });
  return new Response(get(k), { status: 200, headers: H });
}
