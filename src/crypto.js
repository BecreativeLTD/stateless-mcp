// Web Crypto only, so the same code runs on Node 18+, Deno, Bun, Cloudflare Workers and Vercel Edge.

// Node 18 only exposes Web Crypto through node:crypto; every other runtime has it as a global.
export const webcrypto = globalThis.crypto?.subtle ? globalThis.crypto : (await import('node:crypto')).webcrypto;

const enc = new TextEncoder();
const dec = new TextDecoder();

export function b64url(bytes) {
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function fromB64url(str) {
  const s = str.replace(/-/g, '+').replace(/_/g, '/');
  const bin = atob(s + '='.repeat((4 - (s.length % 4)) % 4));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

export const jsonToB64 = (o) => b64url(enc.encode(JSON.stringify(o)));
export const b64ToJson = (s) => JSON.parse(dec.decode(fromB64url(s)));

const keys = new Map();
async function hmacKey(secret) {
  if (!keys.has(secret)) {
    keys.set(secret, webcrypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']));
  }
  return keys.get(secret);
}

export async function hmac(secret, data) {
  const sig = await webcrypto.subtle.sign('HMAC', await hmacKey(secret), enc.encode(data));
  return b64url(new Uint8Array(sig));
}

// Constant-time comparison of two strings of the same alphabet.
export function safeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

export async function sha256b64url(text) {
  return b64url(new Uint8Array(await webcrypto.subtle.digest('SHA-256', enc.encode(text))));
}

/**
 * A signed, self-describing blob: `<kind>.<payload>.<signature>`.
 * The kind is part of what is signed, so a refresh token can never be replayed as an access token.
 */
export async function seal(secret, kind, payload) {
  const body = jsonToB64(payload);
  return `${kind}.${body}.${await hmac(secret, `${kind}.${body}`)}`;
}

export async function unseal(secret, kind, token, now = Date.now() / 1000) {
  const parts = String(token ?? '').split('.');
  if (parts.length !== 3 || parts[0] !== kind) return null;
  if (!safeEqual(await hmac(secret, `${kind}.${parts[1]}`), parts[2])) return null;
  let payload;
  try { payload = b64ToJson(parts[1]); } catch { return null; }
  if (typeof payload.exp === 'number' && payload.exp < now) return null;
  return payload;
}
