<div align="center">

# stateless-mcp

**Remote MCP servers with OAuth 2.1 and no database.**

Streamable HTTP, dynamic client registration, PKCE and signed tokens, in about 400 lines with zero dependencies.
Works with Claude, ChatGPT, Cursor, VS Code and Claude Code. Runs on Node, Vercel, Cloudflare Workers, Deno and Bun.

[![test](https://github.com/BecreativeLTD/stateless-mcp/actions/workflows/test.yml/badge.svg)](https://github.com/BecreativeLTD/stateless-mcp/actions/workflows/test.yml)
![dependencies](https://img.shields.io/badge/dependencies-0-33d6ff)
![runtimes](https://img.shields.io/badge/runs%20on-Node%20·%20Edge%20·%20Workers%20·%20Deno%20·%20Bun-3ddc97)
[![license](https://img.shields.io/badge/license-MIT-c9d4e3)](LICENSE)

</div>

## Why

A remote MCP server that needs to know *who* is calling has to speak a whole stack of OAuth: protected resource metadata, authorization server metadata, dynamic client registration, PKCE, refresh tokens. Most implementations then keep clients, codes and tokens in a database, and sessions in memory, which is exactly what serverless and edge runtimes are bad at.

`stateless-mcp` takes the other road: **every client id, authorization code and token is an HMAC-signed blob that carries its own data and expiry.** Nothing is stored. Any instance that holds the secret can verify anything, so you can deploy to a hundred edge locations with no shared state.

You write two things: your tools, and your sign-in page.

This is the core we built for the [PURIST MCP connectors](https://www.purist.online/pages/mcp), which run in Claude and ChatGPT in production, extracted and made general.

## Install

```bash
npm install github:BecreativeLTD/stateless-mcp
```

## A public server in 15 lines

No sign-in: every request is answered.

```js
import { createServer } from 'stateless-mcp';

const mcp = createServer({
  name: 'time',
  version: '1.0.0',
  tools: [{
    name: 'time_in',
    description: 'Current local time for an IANA time zone, e.g. Europe/Paris',
    inputSchema: { type: 'object', properties: { zone: { type: 'string' } }, required: ['zone'] },
    run: async ({ zone }) => new Intl.DateTimeFormat('en-GB', { timeZone: zone, timeStyle: 'short' }).format(new Date()),
  }],
});

export default (request) => mcp.handle(request); // any runtime with Request and Response
```

## With sign-in

```js
import { createServer, createOAuth } from 'stateless-mcp';

const oauth = createOAuth({
  issuer: 'https://example.com',
  resource: 'https://example.com/mcp',
  secret: process.env.MCP_SECRET, // 32+ random characters
});

const mcp = createServer({
  name: 'notes', version: '1.0.0',
  tools: [{
    name: 'whoami', description: 'Who is signed in', inputSchema: { type: 'object', properties: {} },
    run: async (_, { auth }) => `You are ${auth.sub}`,
  }],
});

export async function handler(request) {
  const { pathname } = new URL(request.url);
  const known = oauth.wellKnown(request);                       // discovery documents
  if (known) return known;
  if (pathname === '/oauth/register') return oauth.register(request);
  if (pathname === '/oauth/token') return oauth.token(request);
  if (pathname === '/oauth/authorize') {
    const r = await oauth.readAuthorize(request);               // validates client, redirect, PKCE, scope
    if (!r.ok) return r.response;
    const user = await yourOwnLogin(request);                   // <- the only part that is yours
    return Response.redirect(await oauth.approve(r.request, user.id), 302);
  }
  if (pathname === '/mcp') {
    const auth = await oauth.verify(request);
    if (!auth) return oauth.unauthorized();                     // 401 that tells the client where to sign in
    return mcp.handle(request, { auth });
  }
}
```

A complete, runnable server with a sign-in page is in [examples/node/server.js](examples/node/server.js):

```bash
MCP_SECRET=$(openssl rand -hex 32) node examples/node/server.js
# add http://localhost:8787/mcp as a custom connector, or run: npx @modelcontextprotocol/inspector
```

More: [Cloudflare Workers](examples/cloudflare/worker.js) · [Vercel](examples/vercel/api/mcp.js)

## What is implemented

| Piece | Standard | Notes |
|---|---|---|
| JSON-RPC over HTTP POST | MCP Streamable HTTP | `initialize`, `ping`, `tools/list`, `tools/call`, batches, notifications (202), CORS |
| Protocol versions | MCP | `2025-11-25`, `2025-06-18`, `2025-03-26`, `2024-11-05` |
| Argument checks | JSON Schema subset | required keys, types, enums, bounds, max length: a bad call returns a readable tool error |
| Protected Resource Metadata | RFC 9728 | `/.well-known/oauth-protected-resource[/path]` |
| Authorization Server Metadata | RFC 8414 | `/.well-known/oauth-authorization-server` |
| Dynamic Client Registration | RFC 7591 | public clients; https, loopback and app-scheme redirects only |
| Authorization code + PKCE | OAuth 2.1 | S256 only, `state` and `iss` returned |
| Refresh tokens | OAuth 2.1 | refresh and access tokens are typed: one never passes as the other |
| `WWW-Authenticate` on 401 | RFC 9728 | points clients to the metadata |

## Security model, stated plainly

- **Tokens are signed, not encrypted.** Anyone holding one can read its payload (subject, scope, the `claims` you add). Never put secrets in claims.
- **Revocation is by expiry or by secret.** Access tokens last 1 hour by default, refresh tokens 30 days. Rotating `MCP_SECRET` signs everyone out at once. If you need per-user revocation, check `auth.sub` against your own list after `verify()`.
- **Codes are reusable until they expire (5 minutes)** unless you pass `useOnce`, a callback that returns `false` for an id it has already seen (a KV store with a TTL is enough). PKCE still means only the holder of the verifier can redeem a code.
- **Codes and tokens are bound to the client** that registered, and the redirect URI must be one it registered.
- **Your sign-in page is yours.** The library never sees passwords. Keep the authorize request server-side or re-validate it with `readAuthorize` after your form posts back, as the Node example does.

## API

`createServer({ name, title?, version, instructions?, tools })` → `{ handle(request, { auth }?), tools }`

A tool is `{ name, title?, description, inputSchema, outputSchema?, annotations?, run(args, { request, auth }) }`. `run` returns a string, or `{ text, structured?, content? }`. A thrown error becomes `isError: true` with its message, so the model can correct itself.

`createOAuth({ issuer, resource, secret, scopes?, accessTtl?, refreshTtl?, codeTtl?, paths?, resourceName?, documentation?, useOnce? })` → `{ wellKnown, register, readAuthorize, approve, deny, token, verify, unauthorized, authorizationServerMetadata, protectedResourceMetadata }`

Types are included ([src/index.d.ts](src/index.d.ts)).

## Tests

```bash
npm test   # 22 tests: protocol, argument checks, full OAuth flow, PKCE, tampering, expiry, client binding, single-use codes
```

CI runs them on Node 18, 20 and 22, and a smoke test on Deno.

## License

[MIT](LICENSE) © Becreative LTD

---

<sub>Built by **Becreative LTD** · [Portfolio](https://becreativeltd.github.io) · [All projects](https://github.com/BecreativeLTD) · [PURIST](https://www.purist.online)</sub>
