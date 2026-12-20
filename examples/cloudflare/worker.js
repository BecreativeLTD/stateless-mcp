// Cloudflare Workers: the same library, no adapter needed (Web Request/Response, Web Crypto).
// wrangler secret put MCP_SECRET
import { createServer, createOAuth } from 'stateless-mcp';

const mcp = createServer({
  name: 'hello',
  version: '1.0.0',
  tools: [{
    name: 'hello',
    description: 'Say hello to the signed-in user',
    inputSchema: { type: 'object', properties: {} },
    run: async (_, { auth }) => `Hello, ${auth.sub}.`,
  }],
});

export default {
  async fetch(request, env) {
    const base = new URL(request.url).origin;
    const oauth = createOAuth({ issuer: base, resource: `${base}/mcp`, secret: env.MCP_SECRET });
    const { pathname } = new URL(request.url);

    const known = oauth.wellKnown(request);
    if (known) return known;
    if (pathname === '/oauth/register') return oauth.register(request);
    if (pathname === '/oauth/token') return oauth.token(request);
    if (pathname === '/oauth/authorize') {
      const r = await oauth.readAuthorize(request);
      if (!r.ok) return r.response;
      // Replace with your own sign-in. Here: Cloudflare Access already identified the person.
      const email = request.headers.get('cf-access-authenticated-user-email');
      if (!email) return new Response('Sign in first', { status: 401 });
      return Response.redirect(await oauth.approve(r.request, email), 302);
    }
    if (pathname === '/mcp') {
      const auth = await oauth.verify(request);
      if (!auth && request.method !== 'OPTIONS') return oauth.unauthorized();
      return mcp.handle(request, { auth });
    }
    return new Response('Not found', { status: 404 });
  },
};
