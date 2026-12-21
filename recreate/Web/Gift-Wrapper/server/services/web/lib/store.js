import { verify } from './token';

const STORE = new Map();
const MAX_ENTRIES = 512;
const MAX_VALUE_BYTES = 4096;
const TTL_MS = 600_000;

const sweep = () => {
  const now = Date.now();
  for (const [k, v] of STORE) if (v.exp <= now) STORE.delete(k);
  while (STORE.size > MAX_ENTRIES) STORE.delete(STORE.keys().next().value);
};

export const key = (req) => {
  const t = new URL(req.url).searchParams.get('t');
  return t && verify(t) ? t : null;
};

export const put = (k, v) => {
  sweep();
  STORE.delete(k);
  STORE.set(k, { value: v.length > MAX_VALUE_BYTES ? v.slice(0, MAX_VALUE_BYTES) : v, exp: Date.now() + TTL_MS });
};

export const get = (k) => {
  sweep();
  const e = STORE.get(k);
  return e ? e.value : '';
};
