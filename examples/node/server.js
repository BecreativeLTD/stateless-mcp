// A complete remote MCP server with sign-in, on plain Node (no framework).
//   MCP_SECRET=$(openssl rand -hex 32) node examples/node/server.js
// Then add http://localhost:8787/mcp as a custom connector in Claude, or test it with:
//   npx @modelcontextprotocol/inspector
//
// The sign-in page below accepts any name: replace approveUser() with your own login
// (magic link, password, Google, your existing session cookie...).

import http from 'node:http';
import { createServer, createOAuth } from '../../src/index.js';

const PORT = Number(process.env.PORT || 8787);
const BASE = process.env.BASE_URL || `http://localhost:${PORT}`;
const SECRET = process.env.MCP_SECRET || 'dev-only-secret-change-me-dev-only-secret';

const oauth = createOAuth({ issuer: BASE, resource: `${BASE}/mcp`, secret: SECRET, resourceName: 'Notes demo' });

// Notes live in memory per signed-in user: enough to show that `auth.sub` reaches the tools.
const notes = new Map();
const mcp = createServer({
  name: 'notes-demo',
  title: 'Notes (stateless-mcp demo)',
  version: '1.0.0',
  instructions: 'Keeps short notes for the signed-in user.',
  tools: [
    {
      name: 'add_note',
      title: 'Add a note',
      description: 'Save a short note for the signed-in user.',
      inputSchema: { type: 'object', properties: { text: { type: 'string', maxLength: 500 } }, required: ['text'] },
      run: async ({ text }, { auth }) => {
        const list = notes.get(auth.sub) || [];
        list.push({ text, at: new Date().toISOString() });
        notes.set(auth.sub, list);
        return { text: `Saved. ${list.length} note(s) for ${auth.sub}.`, structured: { count: list.length } };
      },
    },
    {
      name: 'list_notes',
      title: 'List notes',
      description: 'List the signed-in user\'s notes, newest first.',
      inputSchema: { type: 'object', properties: {} },
      annotations: { readOnlyHint: true },
      run: async (_, { auth }) => {
        const list = [...(notes.get(auth.sub) || [])].reverse();
        return { text: list.length ? list.map((n) => `- ${n.text} (${n.at})`).join('\n') : 'No notes yet.', structured: { notes: list } };
      },
    },
  ],
});

const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const signInPage = (req) => new Response(`<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>Sign in</title><style>body{font:16px system-ui;max-width:420px;margin:12vh auto;padding:0 20px}input,button{font:inherit;padding:10px;width:100%;box-sizing:border-box;margin:6px 0}</style>
<h1>Sign in</h1><p><b>${esc(req.clientName)}</b> wants to use your notes.</p>
<form method="post"><input type="hidden" name="req" value="${esc(JSON.stringify(req))}">
<label>Your name <input name="user" required autofocus></label>
<button name="decision" value="allow">Allow</button><button name="decision" value="deny">Deny</button></form>`, { headers: { 'Content-Type': 'text/html; charset=utf-8' } });

async function route(request) {
  const { pathname } = new URL(request.url);
  const known = oauth.wellKnown(request);
  if (known) return known;
  if (pathname === '/oauth/register') return oauth.register(request);
  if (pathname === '/oauth/token') return oauth.token(request);
  if (pathname === '/oauth/authorize' && request.method === 'GET') {
    const r = await oauth.readAuthorize(request);
    return r.ok ? signInPage(r.request) : r.response;
  }
  if (pathname === '/oauth/authorize' && request.method === 'POST') {
    const form = new URLSearchParams(await request.text());
    // The request travels through the form, so check it again: never trust it blindly.
    const req = JSON.parse(form.get('req') || '{}');
    const again = await oauth.readAuthorize(`${BASE}/oauth/authorize?${new URLSearchParams({ response_type: 'code', client_id: req.clientId, redirect_uri: req.redirectUri, code_challenge: req.codeChallenge, code_challenge_method: 'S256', state: req.state, scope: req.scope })}`);
    if (!again.ok) return again.response;
    const to = form.get('decision') === 'allow' ? await oauth.approve(again.request, form.get('user').trim().slice(0, 60)) : oauth.deny(again.request);
    return Response.redirect(to, 302);
  }
  if (pathname === '/mcp') {
    if (request.method === 'OPTIONS') return mcp.handle(request);
    const auth = await oauth.verify(request);
    if (!auth) return oauth.unauthorized();
    return mcp.handle(request, { auth });
  }
  return new Response('Not found', { status: 404 });
}

// Bridge node:http to the Web Request/Response the library uses.
http.createServer(async (req, res) => {
  const chunks = [];
  for await (const c of req) chunks.push(c);
  const request = new Request(new URL(req.url, BASE), { method: req.method, headers: req.headers, body: ['GET', 'HEAD'].includes(req.method) ? undefined : Buffer.concat(chunks) });
  const response = await route(request);
  res.writeHead(response.status, Object.fromEntries(response.headers));
  res.end(Buffer.from(await response.arrayBuffer()));
}).listen(PORT, () => console.log(`MCP server on ${BASE}/mcp`));
