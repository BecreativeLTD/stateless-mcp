// OAuth 2.1 for MCP servers, with no database.
//
// What MCP clients (Claude, ChatGPT, Cursor, VS Code, Claude Code) expect from a remote server that needs sign-in:
//   - Protected Resource Metadata (RFC 9728) pointing to the authorization server
//   - Authorization Server Metadata (RFC 8414)
//   - Dynamic Client Registration (RFC 7591): clients register themselves, no console
//   - Authorization code flow with PKCE S256, public clients
//   - Bearer tokens, refresh tokens
//
// Here every artefact (client id, authorization code, access and refresh token) is an HMAC-signed blob that carries
// its own data and expiry. Nothing is written anywhere: any instance holding the secret can verify any token.
// You only write the sign-in page: show it, identify the person your own way, then call approve().

import { seal, unseal, sha256b64url, b64url, webcrypto } from './crypto.js';
import { CORS } from './server.js';

const json = (o, status = 200, headers = {}) => new Response(JSON.stringify(o), { status, headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', Pragma: 'no-cache', ...CORS, ...headers } });
const oauthError = (error, description, status = 400) => json({ error, error_description: description }, status);

// https or a loopback address (native apps), or a private-use scheme like cursor:// or vscode://. Never javascript: or data:.
export function safeRedirect(uri) {
  try {
    const u = new URL(uri);
    if (u.hash) return false;
    if (u.protocol === 'https:') return true;
    if (u.protocol === 'http:') return ['localhost', '127.0.0.1', '[::1]'].includes(u.hostname);
    return /^[a-z][a-z0-9+.-]*:$/.test(u.protocol) && !/^(javascript|data|file|vbscript|blob|about):$/.test(u.protocol);
  } catch {
    return false;
  }
}

const randomId = () => b64url(webcrypto.getRandomValues(new Uint8Array(12)));
const fingerprint = async (clientId) => (await sha256b64url(clientId)).slice(0, 22);

/**
 * @param {object} o
 * @param {string} o.issuer        Base URL of your server, e.g. https://example.com
 * @param {string} o.resource      URL of the MCP endpoint, e.g. https://example.com/mcp
 * @param {string} o.secret        At least 32 random characters. Rotating it signs everyone out.
 * @param {string[]} [o.scopes]    Default ['mcp']
 * @param {number} [o.accessTtl]   Seconds, default 3600
 * @param {number} [o.refreshTtl]  Seconds, default 30 days
 * @param {number} [o.codeTtl]     Seconds, default 300
 * @param {{authorize?:string, token?:string, register?:string}} [o.paths]
 * @param {string} [o.resourceName]
 * @param {string} [o.documentation]
 * @param {(jti:string, exp:number)=>Promise<boolean>|boolean} [o.useOnce]
 *        Optional: return false when this id was already seen. Makes authorization codes single-use
 *        (for example with a key-value store and a TTL). Without it, a code can be redeemed until it expires,
 *        and PKCE remains the protection: only the holder of the verifier can redeem it.
 */
export function createOAuth(o) {
  if (!o?.secret || o.secret.length < 32) throw new Error('createOAuth: secret must be at least 32 characters');
  const issuer = o.issuer.replace(/\/$/, '');
  const scopes = o.scopes || ['mcp'];
  const accessTtl = o.accessTtl ?? 3600;
  const refreshTtl = o.refreshTtl ?? 30 * 86400;
  const codeTtl = o.codeTtl ?? 300;
  const paths = { authorize: '/oauth/authorize', token: '/oauth/token', register: '/oauth/register', ...o.paths };
  const now = () => Math.floor(Date.now() / 1000);
  const resourcePath = new URL(o.resource).pathname.replace(/\/$/, '');
  const metadataUrl = `${issuer}/.well-known/oauth-protected-resource${resourcePath}`;

  const authorizationServerMetadata = () => ({
    issuer,
    authorization_endpoint: issuer + paths.authorize,
    token_endpoint: issuer + paths.token,
    registration_endpoint: issuer + paths.register,
    response_types_supported: ['code'],
    grant_types_supported: ['authorization_code', 'refresh_token'],
    code_challenge_methods_supported: ['S256'],
    token_endpoint_auth_methods_supported: ['none'],
    scopes_supported: scopes,
    ...(o.documentation ? { service_documentation: o.documentation } : {}),
  });

  const protectedResourceMetadata = () => ({
    resource: o.resource,
    authorization_servers: [issuer],
    scopes_supported: scopes,
    bearer_methods_supported: ['header'],
    ...(o.resourceName ? { resource_name: o.resourceName } : {}),
    ...(o.documentation ? { resource_documentation: o.documentation } : {}),
  });

  /** Answers the discovery URLs; returns null for any other path. */
  function wellKnown(request) {
    const p = new URL(request.url).pathname;
    if (request.method === 'OPTIONS' && p.startsWith('/.well-known/')) return new Response(null, { status: 204, headers: CORS });
    if (p === '/.well-known/oauth-authorization-server' || p === '/.well-known/openid-configuration') return json(authorizationServerMetadata());
    if (p === '/.well-known/oauth-protected-resource' || p === `/.well-known/oauth-protected-resource${resourcePath}`) return json(protectedResourceMetadata());
    return null;
  }

  /** RFC 7591 dynamic client registration. The client id is the signed client record itself. */
  async function register(request) {
    if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: CORS });
    let meta;
    try { meta = await request.json(); } catch { return oauthError('invalid_client_metadata', 'Body must be JSON'); }
    const uris = Array.isArray(meta?.redirect_uris) ? meta.redirect_uris.filter((u) => typeof u === 'string' && safeRedirect(u)).slice(0, 10) : [];
    if (!uris.length) return oauthError('invalid_redirect_uri', 'Give at least one https, loopback or app-scheme redirect_uri');
    const record = { n: String(meta.client_name || 'MCP client').slice(0, 80), r: uris, i: randomId() };
    const client_id = await seal(o.secret, 'cid', record);
    return json({
      client_id,
      client_id_issued_at: now(),
      client_name: record.n,
      redirect_uris: uris,
      grant_types: ['authorization_code', 'refresh_token'],
      response_types: ['code'],
      token_endpoint_auth_method: 'none',
    }, 201);
  }

  const clientOf = (clientId) => unseal(o.secret, 'cid', clientId);

  function redirectWith(uri, params) {
    const u = new URL(uri);
    for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== null && v !== '') u.searchParams.set(k, v);
    return u.href;
  }

  /**
   * Validate an /authorize request before you show your sign-in page.
   * Returns { ok: true, request } with what to show and keep, or { ok: false, response } to return as is.
   * Per OAuth 2.1, a bad client or redirect URI is never redirected to: it gets an error page.
   */
  async function readAuthorize(requestOrUrl) {
    const url = new URL(typeof requestOrUrl === 'string' ? requestOrUrl : requestOrUrl.url);
    const q = Object.fromEntries(url.searchParams);
    const client = q.client_id ? await clientOf(q.client_id) : null;
    const page = (msg) => new Response(`<!doctype html><meta charset="utf-8"><title>Sign-in error</title><p>${msg}</p>`, { status: 400, headers: { 'Content-Type': 'text/html; charset=utf-8' } });
    if (!client) return { ok: false, response: page('Unknown client. Remove the connector and add it again.') };
    const redirectUri = q.redirect_uri || (client.r.length === 1 ? client.r[0] : '');
    if (!client.r.includes(redirectUri)) return { ok: false, response: page('This redirect address was not registered by the client.') };
    const fail = (error, description) => ({ ok: false, response: Response.redirect(redirectWith(redirectUri, { error, error_description: description, state: q.state, iss: issuer }), 302) });
    if (q.response_type !== 'code') return fail('unsupported_response_type', 'Only response_type=code is supported');
    if (!q.code_challenge || q.code_challenge_method !== 'S256') return fail('invalid_request', 'PKCE with code_challenge_method=S256 is required');
    const asked = (q.scope || scopes.join(' ')).split(/\s+/).filter(Boolean);
    if (asked.some((s) => !scopes.includes(s))) return fail('invalid_scope', `Supported scopes: ${scopes.join(' ')}`);
    if (q.resource && q.resource.replace(/\/$/, '') !== o.resource.replace(/\/$/, '')) return fail('invalid_target', 'Unknown resource');
    return {
      ok: true,
      request: { clientId: q.client_id, clientName: client.n, redirectUri, state: q.state || '', codeChallenge: q.code_challenge, scope: asked.join(' '), resource: o.resource },
    };
  }

  /**
   * The person signed in and agreed. Returns the URL to redirect the browser to.
   * @param {object} req      the `request` returned by readAuthorize (keep it in a hidden form field or a cookie)
   * @param {string} subject  who signed in: a user id or an email
   * @param {object} [claims] small extra data copied into the tokens (plan, team...). Keep it short: it travels in every call.
   */
  async function approve(req, subject, claims = {}) {
    const code = await seal(o.secret, 'code', {
      c: await fingerprint(req.clientId), r: req.redirectUri, ch: req.codeChallenge, s: subject, sc: req.scope, x: claims, jti: randomId(), exp: now() + codeTtl,
    });
    return redirectWith(req.redirectUri, { code, state: req.state, iss: issuer });
  }

  /** The person refused. Returns the URL to redirect the browser to. */
  function deny(req) {
    return redirectWith(req.redirectUri, { error: 'access_denied', state: req.state, iss: issuer });
  }

  async function issue(sub, clientId, scope, claims) {
    const c = await fingerprint(clientId);
    return {
      access_token: await seal(o.secret, 'at', { sub, c, sc: scope, x: claims, exp: now() + accessTtl }),
      refresh_token: await seal(o.secret, 'rt', { sub, c, sc: scope, x: claims, exp: now() + refreshTtl }),
      token_type: 'Bearer',
      expires_in: accessTtl,
      scope,
    };
  }

  /** The token endpoint: authorization_code and refresh_token grants. */
  async function token(request) {
    if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: CORS });
    if (request.method !== 'POST') return oauthError('invalid_request', 'Use POST', 405);
    const type = request.headers.get('content-type') || '';
    let f;
    try { f = type.includes('application/json') ? await request.json() : Object.fromEntries(new URLSearchParams(await request.text())); } catch { return oauthError('invalid_request', 'Unreadable body'); }
    const client = f.client_id ? await clientOf(f.client_id) : null;
    if (!client) return oauthError('invalid_client', 'Unknown client', 401);
    const fp = await fingerprint(f.client_id);

    if (f.grant_type === 'authorization_code') {
      const code = await unseal(o.secret, 'code', f.code);
      if (!code || code.c !== fp) return oauthError('invalid_grant', 'Invalid or expired code');
      if (f.redirect_uri && f.redirect_uri !== code.r) return oauthError('invalid_grant', 'redirect_uri does not match');
      if (!f.code_verifier || (await sha256b64url(f.code_verifier)) !== code.ch) return oauthError('invalid_grant', 'PKCE verification failed');
      if (o.useOnce && !(await o.useOnce(code.jti, code.exp))) return oauthError('invalid_grant', 'Code already used');
      return json(await issue(code.s, f.client_id, code.sc, code.x));
    }
    if (f.grant_type === 'refresh_token') {
      const rt = await unseal(o.secret, 'rt', f.refresh_token);
      if (!rt || rt.c !== fp) return oauthError('invalid_grant', 'Invalid or expired refresh token');
      return json(await issue(rt.sub, f.client_id, rt.sc, rt.x));
    }
    return oauthError('unsupported_grant_type', 'Use authorization_code or refresh_token');
  }

  /** Claims of a valid Bearer access token ({ sub, scope, claims }), or null. */
  async function verify(request) {
    const m = (request.headers.get('authorization') || '').match(/^Bearer\s+(\S+)$/i);
    if (!m) return null;
    const at = await unseal(o.secret, 'at', m[1]);
    return at ? { sub: at.sub, scope: at.sc, claims: at.x || {}, expiresAt: at.exp } : null;
  }

  /** The 401 that tells an MCP client where to sign in. */
  function unauthorized(description = 'Sign in to use this server') {
    return json({ error: 'invalid_token', error_description: description }, 401, {
      'WWW-Authenticate': `Bearer resource_metadata="${metadataUrl}", error="invalid_token", error_description="${description.replace(/"/g, "'")}"`,
    });
  }

  return { authorizationServerMetadata, protectedResourceMetadata, wellKnown, register, readAuthorize, approve, deny, token, verify, unauthorized, paths };
}
