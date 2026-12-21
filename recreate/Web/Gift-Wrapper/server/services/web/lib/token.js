import crypto from 'node:crypto';

// Server-minted, unforgeable team tokens. A token is
//   base64url( 9-byte nonce || first-15-bytes-of HMAC-SHA256(nonce) )  => 32 chars,
// all in [A-Za-z0-9_-], so it is a valid ?team= value and /drop?t= key.
// Players cannot produce a valid token without TOKEN_SECRET, so one team can
// neither read nor collide onto another team's drop slot or cache scope.
const SECRET = process.env.TOKEN_SECRET || '';

const b64url = (buf) =>
  buf.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

export const mint = () => {
  if (!SECRET) throw new Error('TOKEN_SECRET not set');
  const nonce = crypto.randomBytes(9);
  const mac = crypto.createHmac('sha256', SECRET).update(nonce).digest().subarray(0, 15);
  return b64url(Buffer.concat([nonce, mac]));
};

export const verify = (t) => {
  if (!SECRET || typeof t !== 'string' || !/^[A-Za-z0-9_-]{32}$/.test(t)) return false;
  let raw;
  try {
    raw = Buffer.from(t.replace(/-/g, '+').replace(/_/g, '/'), 'base64');
  } catch {
    return false;
  }
  if (raw.length !== 24) return false;
  const nonce = raw.subarray(0, 9);
  const mac = raw.subarray(9);
  const good = crypto.createHmac('sha256', SECRET).update(nonce).digest().subarray(0, 15);
  return mac.length === good.length && crypto.timingSafeEqual(mac, good);
};
