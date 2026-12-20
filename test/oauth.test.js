import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createOAuth, safeRedirect } from '../src/index.js';
import { sha256b64url } from '../src/crypto.js';

const secret = 'test-secret-test-secret-test-secret-123';
const oauth = createOAuth({ issuer: 'https://mcp.example.com', resource: 'https://mcp.example.com/mcp', secret, scopes: ['mcp'] });
const REDIRECT = 'https://claude.ai/api/mcp/auth_callback';
const verifier = 'a-long-random-code-verifier-for-pkce-0123456789abcdef';

async function registerClient(uris = [REDIRECT]) {
  const res = await oauth.register(new Request('https://mcp.example.com/oauth/register', { method: 'POST', body: JSON.stringify({ client_name: 'Claude', redirect_uris: uris }) }));
  return { res, body: await res.json() };
}

async function authorizeUrl(clientId, extra = {}) {
  const q = new URLSearchParams({ response_type: 'code', client_id: clientId, redirect_uri: REDIRECT, code_challenge: await sha256b64url(verifier), code_challenge_method: 'S256', state: 'xyz', ...extra });
  return `https://mcp.example.com/oauth/authorize?${q}`;
}

const tokenRequest = (fields) => new Request('https://mcp.example.com/oauth/token', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams(fields) });

async function fullFlow() {
  const { body: client } = await registerClient();
  const read = await oauth.readAuthorize(await authorizeUrl(client.client_id));
  assert.equal(read.ok, true);
  const back = new URL(await oauth.approve(read.request, 'user-42', { plan: 'pro' }));
  const tokens = await (await oauth.token(tokenRequest({ grant_type: 'authorization_code', code: back.searchParams.get('code'), redirect_uri: REDIRECT, client_id: client.client_id, code_verifier: verifier }))).json();
  return { client, back, tokens };
}

test('discovery documents', async () => {
  const as = await oauth.wellKnown(new Request('https://mcp.example.com/.well-known/oauth-authorization-server')).json();
  assert.equal(as.token_endpoint, 'https://mcp.example.com/oauth/token');
  assert.deepEqual(as.code_challenge_methods_supported, ['S256']);
  const pr = await oauth.wellKnown(new Request('https://mcp.example.com/.well-known/oauth-protected-resource/mcp')).json();
  assert.equal(pr.resource, 'https://mcp.example.com/mcp');
  assert.deepEqual(pr.authorization_servers, ['https://mcp.example.com']);
  assert.equal(oauth.wellKnown(new Request('https://mcp.example.com/other')), null);
});

test('dynamic client registration', async () => {
  const { res, body } = await registerClient();
  assert.equal(res.status, 201);
  assert.match(body.client_id, /^cid\./);
  assert.equal(body.token_endpoint_auth_method, 'none');
  const bad = await registerClient(['javascript:alert(1)']);
  assert.equal(bad.res.status, 400);
});

test('redirect URI rules', () => {
  assert.equal(safeRedirect('https://claude.ai/cb'), true);
  assert.equal(safeRedirect('http://127.0.0.1:6274/cb'), true);
  assert.equal(safeRedirect('cursor://anysphere.cursor-retrieval/oauth'), true);
  assert.equal(safeRedirect('http://evil.example.com/cb'), false);
  assert.equal(safeRedirect('data:text/html,hi'), false);
  assert.equal(safeRedirect('https://claude.ai/cb#frag'), false);
});

test('full authorization code flow with PKCE, then a refresh', async () => {
  const { back, tokens, client } = await fullFlow();
  assert.equal(back.searchParams.get('state'), 'xyz');
  assert.equal(back.searchParams.get('iss'), 'https://mcp.example.com');
  assert.equal(tokens.token_type, 'Bearer');
  const who = await oauth.verify(new Request('https://mcp.example.com/mcp', { headers: { authorization: `Bearer ${tokens.access_token}` } }));
  assert.equal(who.sub, 'user-42');
  assert.deepEqual(who.claims, { plan: 'pro' });
  const again = await (await oauth.token(tokenRequest({ grant_type: 'refresh_token', refresh_token: tokens.refresh_token, client_id: client.client_id }))).json();
  assert.ok(again.access_token);
});

test('wrong PKCE verifier is refused', async () => {
  const { body: client } = await registerClient();
  const read = await oauth.readAuthorize(await authorizeUrl(client.client_id));
  const code = new URL(await oauth.approve(read.request, 'u')).searchParams.get('code');
  const res = await oauth.token(tokenRequest({ grant_type: 'authorization_code', code, redirect_uri: REDIRECT, client_id: client.client_id, code_verifier: 'wrong' }));
  assert.equal(res.status, 400);
  assert.equal((await res.json()).error, 'invalid_grant');
});

test('a code is bound to its client', async () => {
  const a = (await registerClient()).body, b = (await registerClient()).body;
  const read = await oauth.readAuthorize(await authorizeUrl(a.client_id));
  const code = new URL(await oauth.approve(read.request, 'u')).searchParams.get('code');
  const res = await oauth.token(tokenRequest({ grant_type: 'authorization_code', code, redirect_uri: REDIRECT, client_id: b.client_id, code_verifier: verifier }));
  assert.equal((await res.json()).error, 'invalid_grant');
});

test('a refresh token is never accepted as an access token, and tampering fails', async () => {
  const { tokens } = await fullFlow();
  const asBearer = (t) => oauth.verify(new Request('https://mcp.example.com/mcp', { headers: { authorization: `Bearer ${t}` } }));
  assert.equal(await asBearer(tokens.refresh_token), null);
  const [k, body, sig] = tokens.access_token.split('.');
  const forged = JSON.parse(atob(body.replace(/-/g, '+').replace(/_/g, '/')));
  forged.sub = 'admin';
  const fb = btoa(JSON.stringify(forged)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  assert.equal(await asBearer(`${k}.${fb}.${sig}`), null);
});

test('another secret cannot verify the tokens', async () => {
  const { tokens } = await fullFlow();
  const other = createOAuth({ issuer: 'https://mcp.example.com', resource: 'https://mcp.example.com/mcp', secret: 'x'.repeat(40) });
  assert.equal(await other.verify(new Request('https://x', { headers: { authorization: `Bearer ${tokens.access_token}` } })), null);
});

test('expired tokens are refused', async () => {
  const short = createOAuth({ issuer: 'https://mcp.example.com', resource: 'https://mcp.example.com/mcp', secret, accessTtl: -1 });
  const reg = await (await short.register(new Request('https://x', { method: 'POST', body: JSON.stringify({ redirect_uris: [REDIRECT] }) }))).json();
  const read = await short.readAuthorize(await authorizeUrl(reg.client_id));
  const code = new URL(await short.approve(read.request, 'u')).searchParams.get('code');
  const t = await (await short.token(tokenRequest({ grant_type: 'authorization_code', code, client_id: reg.client_id, code_verifier: verifier, redirect_uri: REDIRECT }))).json();
  assert.equal(await short.verify(new Request('https://x', { headers: { authorization: `Bearer ${t.access_token}` } })), null);
});

test('useOnce makes codes single-use', async () => {
  const seen = new Set();
  const once = createOAuth({ issuer: 'https://mcp.example.com', resource: 'https://mcp.example.com/mcp', secret, useOnce: (jti) => (seen.has(jti) ? false : (seen.add(jti), true)) });
  const reg = await (await once.register(new Request('https://x', { method: 'POST', body: JSON.stringify({ redirect_uris: [REDIRECT] }) }))).json();
  const read = await once.readAuthorize(await authorizeUrl(reg.client_id));
  const code = new URL(await once.approve(read.request, 'u')).searchParams.get('code');
  const f = { grant_type: 'authorization_code', code, client_id: reg.client_id, code_verifier: verifier, redirect_uri: REDIRECT };
  assert.equal((await once.token(tokenRequest(f))).status, 200);
  assert.equal((await (await once.token(tokenRequest(f))).json()).error, 'invalid_grant');
});

test('authorize request validation', async () => {
  const { body: client } = await registerClient();
  const unknown = await oauth.readAuthorize('https://mcp.example.com/oauth/authorize?client_id=nope&redirect_uri=' + encodeURIComponent(REDIRECT));
  assert.equal(unknown.ok, false);
  assert.equal(unknown.response.status, 400);
  const otherRedirect = await oauth.readAuthorize((await authorizeUrl(client.client_id)).replace(encodeURIComponent(REDIRECT), encodeURIComponent('https://evil.example.com/cb')));
  assert.equal(otherRedirect.response.status, 400);
  const noPkce = await oauth.readAuthorize(await authorizeUrl(client.client_id, { code_challenge_method: 'plain' }));
  assert.equal(noPkce.response.status, 302);
  assert.match(noPkce.response.headers.get('location'), /error=invalid_request/);
  const badScope = await oauth.readAuthorize(await authorizeUrl(client.client_id, { scope: 'admin' }));
  assert.match(badScope.response.headers.get('location'), /error=invalid_scope/);
});

test('unauthorized() points the client to the metadata', async () => {
  const res = oauth.unauthorized();
  assert.equal(res.status, 401);
  assert.match(res.headers.get('www-authenticate'), /resource_metadata="https:\/\/mcp\.example\.com\/\.well-known\/oauth-protected-resource\/mcp"/);
});

test('a short secret is refused at start-up', () => {
  assert.throws(() => createOAuth({ issuer: 'https://a', resource: 'https://a/mcp', secret: 'short' }), /at least 32/);
});
