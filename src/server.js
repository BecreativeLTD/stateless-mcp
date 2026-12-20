// A Model Context Protocol server over Streamable HTTP, stateless: plain JSON-RPC 2.0 over POST,
// one Response per Request, no session store. Fits serverless and edge runtimes, scales horizontally.
// Implements initialize, ping, tools/list, tools/call, and empty resources/prompts lists.

export const PROTOCOL_VERSIONS = ['2025-11-25', '2025-06-18', '2025-03-26', '2024-11-05'];

export const CORS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'Content-Type, Authorization, Mcp-Session-Id, Mcp-Protocol-Version',
  'Access-Control-Allow-Methods': 'POST, GET, OPTIONS',
  'Access-Control-Expose-Headers': 'Mcp-Session-Id, WWW-Authenticate',
};

export const jsonResponse = (body, status = 200, headers = {}) =>
  new Response(body === null ? null : JSON.stringify(body), {
    status,
    headers: { ...(body === null ? {} : { 'Content-Type': 'application/json' }), 'Cache-Control': 'no-store', ...CORS, ...headers },
  });

const TYPES = { string: (v) => typeof v === 'string', number: (v) => typeof v === 'number' && Number.isFinite(v), integer: Number.isInteger, boolean: (v) => typeof v === 'boolean', array: Array.isArray, object: (v) => v !== null && typeof v === 'object' && !Array.isArray(v) };

// A small check of the arguments against the tool's JSON Schema: required keys, primitive types, enums, bounds.
// Enough to turn a bad call into a clear message for the model; use a full validator inside run() if you need one.
export function checkArgs(schema, args) {
  if (!schema || schema.type !== 'object') return null;
  if (!TYPES.object(args)) return 'Arguments must be an object.';
  for (const key of schema.required || []) if (args[key] === undefined) return `Missing required argument "${key}".`;
  for (const [key, rule] of Object.entries(schema.properties || {})) {
    const v = args[key];
    if (v === undefined) continue;
    if (rule.type && TYPES[rule.type] && !TYPES[rule.type](v)) return `Argument "${key}" must be ${rule.type === 'integer' ? 'an integer' : `a ${rule.type}`}.`;
    if (rule.enum && !rule.enum.includes(v)) return `Argument "${key}" must be one of: ${rule.enum.join(', ')}.`;
    if (typeof v === 'number' && ((rule.minimum !== undefined && v < rule.minimum) || (rule.maximum !== undefined && v > rule.maximum))) return `Argument "${key}" must be between ${rule.minimum ?? '-∞'} and ${rule.maximum ?? '∞'}.`;
    if (typeof v === 'string' && rule.maxLength !== undefined && v.length > rule.maxLength) return `Argument "${key}" is longer than ${rule.maxLength} characters.`;
  }
  return null;
}

/**
 * @param {object} def
 * @param {string} def.name
 * @param {string} [def.title]
 * @param {string} def.version
 * @param {string} [def.instructions]
 * @param {Array<{name:string,title?:string,description:string,inputSchema:object,outputSchema?:object,annotations?:object,
 *   run:(args:object, ctx:{request:Request, auth:any})=>Promise<string|{text:string,structured?:any,content?:any[]}>}>} def.tools
 */
export function createServer(def) {
  const tools = new Map(def.tools.map((t) => [t.name, t]));
  const listed = def.tools.map(({ run, ...t }) => t);

  async function one(msg, ctx) {
    if (!msg || msg.jsonrpc !== '2.0' || typeof msg.method !== 'string') {
      return { jsonrpc: '2.0', id: msg?.id ?? null, error: { code: -32600, message: 'Invalid request' } };
    }
    if (msg.id === undefined) return null; // a notification: nothing to answer
    const ok = (result) => ({ jsonrpc: '2.0', id: msg.id, result });
    const err = (code, message) => ({ jsonrpc: '2.0', id: msg.id, error: { code, message } });
    switch (msg.method) {
      case 'initialize': {
        const asked = String(msg.params?.protocolVersion || '');
        return ok({
          protocolVersion: PROTOCOL_VERSIONS.includes(asked) ? asked : PROTOCOL_VERSIONS[0],
          capabilities: { tools: { listChanged: false } },
          serverInfo: { name: def.name, title: def.title || def.name, version: def.version },
          ...(def.instructions ? { instructions: def.instructions } : {}),
        });
      }
      case 'ping': return ok({});
      case 'tools/list': return ok({ tools: listed });
      case 'tools/call': {
        const tool = tools.get(msg.params?.name);
        if (!tool) return err(-32602, `Unknown tool: ${msg.params?.name}`);
        const args = msg.params?.arguments ?? {};
        const bad = checkArgs(tool.inputSchema, args);
        if (bad) return ok({ content: [{ type: 'text', text: bad }], isError: true });
        try {
          const r = await tool.run(args, ctx);
          const out = typeof r === 'string' ? { text: r } : r;
          return ok({
            content: [...(out.content || []), ...(out.text !== undefined ? [{ type: 'text', text: out.text }] : [])],
            ...(out.structured !== undefined ? { structuredContent: out.structured } : {}),
            isError: false,
          });
        } catch (e) {
          // Tool errors go back to the model as text, so it can correct itself; they are not protocol errors.
          return ok({ content: [{ type: 'text', text: String(e?.message || e) }], isError: true });
        }
      }
      case 'resources/list': return ok({ resources: [] });
      case 'resources/templates/list': return ok({ resourceTemplates: [] });
      case 'prompts/list': return ok({ prompts: [] });
      default: return err(-32601, `Method not found: ${msg.method}`);
    }
  }

  /**
   * Answer one HTTP request. Pass `auth` (for example the claims from oauth.verify) to give tools the caller.
   * @param {Request} request
   * @param {{auth?: any}} [options]
   * @returns {Promise<Response>}
   */
  async function handle(request, options = {}) {
    if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: CORS });
    if (request.method !== 'POST') {
      return jsonResponse({ jsonrpc: '2.0', id: null, error: { code: -32000, message: 'This MCP server is stateless: send JSON-RPC over POST.' } }, 405, { Allow: 'POST, OPTIONS' });
    }
    let body;
    try { body = await request.json(); } catch { return jsonResponse({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }, 400); }
    const ctx = { request, auth: options.auth ?? null };
    if (Array.isArray(body)) {
      if (!body.length) return jsonResponse({ jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Empty batch' } }, 400);
      const out = (await Promise.all(body.map((m) => one(m, ctx)))).filter(Boolean);
      return out.length ? jsonResponse(out) : jsonResponse(null, 202);
    }
    const r = await one(body, ctx);
    return r ? jsonResponse(r) : jsonResponse(null, 202);
  }

  return { handle, tools: listed };
}
