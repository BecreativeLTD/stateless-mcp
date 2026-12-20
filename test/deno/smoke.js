// Smoke test for Deno (and any Web-standard runtime): protocol and OAuth registration.
import { createServer, createOAuth } from '../../src/index.js';

const s = createServer({ name: 'x', version: '1', tools: [] });
const r = await s.handle(new Request('https://x/mcp', { method: 'POST', body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping' }) }));
if ((await r.json()).result === undefined) throw new Error('ping failed');
const o = createOAuth({ issuer: 'https://x', resource: 'https://x/mcp', secret: 'x'.repeat(40) });
const reg = await o.register(new Request('https://x', { method: 'POST', body: JSON.stringify({ redirect_uris: ['https://a.b/c'] }) }));
if (reg.status !== 201) throw new Error('registration failed');
console.log('deno ok');
