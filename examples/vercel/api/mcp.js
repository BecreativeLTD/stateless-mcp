// Vercel (Node or Edge runtime). With a rewrite in vercel.json:
//   { "rewrites": [{ "source": "/mcp", "destination": "/api/mcp" }] }
// Public tools need no sign-in: just answer every request.
import { createServer } from 'stateless-mcp';

const mcp = createServer({
  name: 'time',
  version: '1.0.0',
  tools: [{
    name: 'time_in',
    title: 'Time in a city',
    description: 'Current local time for an IANA time zone, e.g. Europe/Paris or America/Toronto.',
    inputSchema: { type: 'object', properties: { zone: { type: 'string' } }, required: ['zone'] },
    annotations: { readOnlyHint: true, openWorldHint: false },
    run: async ({ zone }) => {
      const time = new Intl.DateTimeFormat('en-GB', { timeZone: zone, dateStyle: 'full', timeStyle: 'short' }).format(new Date());
      return { text: `${zone}: ${time}`, structured: { zone, time } };
    },
  }],
});

export const config = { runtime: 'edge' };
export default (request) => mcp.handle(request);
