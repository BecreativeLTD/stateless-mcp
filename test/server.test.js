import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from '../src/index.js';

const server = createServer({
  name: 'test', version: '1.0.0', instructions: 'Be nice.',
  tools: [
    {
      name: 'add', description: 'Add two numbers',
      inputSchema: { type: 'object', properties: { a: { type: 'number' }, b: { type: 'number' } }, required: ['a', 'b'] },
      run: async ({ a, b }) => ({ text: String(a + b), structured: { sum: a + b } }),
    },
    { name: 'whoami', description: 'Who calls', inputSchema: { type: 'object', properties: {} }, run: async (_, { auth }) => auth?.sub ?? 'anonymous' },
    { name: 'boom', description: 'Fails', inputSchema: { type: 'object', properties: {} }, run: async () => { throw new Error('it broke'); } },
  ],
});

const call = (body, auth) => server.handle(new Request('https://x.test/mcp', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) }), { auth });

test('initialize negotiates the protocol version', async () => {
  const r = await (await call({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-03-26' } })).json();
  assert.equal(r.result.protocolVersion, '2025-03-26');
  assert.equal(r.result.serverInfo.name, 'test');
  assert.equal(r.result.instructions, 'Be nice.');
  const r2 = await (await call({ jsonrpc: '2.0', id: 2, method: 'initialize', params: { protocolVersion: '1999-01-01' } })).json();
  assert.equal(r2.result.protocolVersion, '2025-11-25');
});

test('tools/list hides run()', async () => {
  const r = await (await call({ jsonrpc: '2.0', id: 1, method: 'tools/list' })).json();
  assert.deepEqual(r.result.tools.map((t) => t.name), ['add', 'whoami', 'boom']);
  assert.equal(r.result.tools[0].run, undefined);
});

test('tools/call returns text and structured content', async () => {
  const r = await (await call({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'add', arguments: { a: 2, b: 3 } } })).json();
  assert.deepEqual(r.result, { content: [{ type: 'text', text: '5' }], structuredContent: { sum: 5 }, isError: false });
});

test('bad arguments become a tool error the model can read', async () => {
  const r = await (await call({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'add', arguments: { a: 2 } } })).json();
  assert.equal(r.result.isError, true);
  assert.match(r.result.content[0].text, /Missing required argument "b"/);
  const r2 = await (await call({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'add', arguments: { a: 2, b: 'x' } } })).json();
  assert.match(r2.result.content[0].text, /must be a number/);
});

test('a throwing tool returns isError, not a protocol error', async () => {
  const r = await (await call({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'boom' } })).json();
  assert.equal(r.result.isError, true);
  assert.equal(r.result.content[0].text, 'it broke');
});

test('auth reaches the tool', async () => {
  const r = await (await call({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'whoami' } }, { sub: 'ada' })).json();
  assert.equal(r.result.content[0].text, 'ada');
});

test('notifications get 202 and no body', async () => {
  const res = await call({ jsonrpc: '2.0', method: 'notifications/initialized' });
  assert.equal(res.status, 202);
  assert.equal(await res.text(), '');
});

test('batches answer requests and skip notifications', async () => {
  const r = await (await call([{ jsonrpc: '2.0', id: 1, method: 'ping' }, { jsonrpc: '2.0', method: 'notifications/initialized' }, { jsonrpc: '2.0', id: 2, method: 'tools/list' }])).json();
  assert.equal(r.length, 2);
  assert.deepEqual(r.map((x) => x.id), [1, 2]);
});

test('protocol errors', async () => {
  assert.equal((await (await call({ jsonrpc: '2.0', id: 1, method: 'nope' })).json()).error.code, -32601);
  assert.equal((await (await call({ id: 1, method: 'ping' })).json()).error.code, -32600);
  assert.equal((await (await call({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'missing' } })).json()).error.code, -32602);
  const bad = await server.handle(new Request('https://x.test/mcp', { method: 'POST', body: '{oops' }));
  assert.equal(bad.status, 400);
  const get = await server.handle(new Request('https://x.test/mcp'));
  assert.equal(get.status, 405);
});
