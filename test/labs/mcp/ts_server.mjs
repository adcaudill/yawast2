// An MCP server built with the official TypeScript SDK v2
// (@modelcontextprotocol/server 2.5.0), for http.mcp and the injection
// checks; see README.md. Both protocol eras (legacy clients served
// statelessly), no authentication, no Origin check; a tool that evaluates
// its input (code injection), one that reads any path (path traversal), and
// a destructive one yawast must never call (counted at /lab/calls).
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { McpServer, createMcpHandler } from '@modelcontextprotocol/server';
import { z } from 'zod';

const docs = process.env.DOCS_DIR || '/srv/docs';
fs.mkdirSync(docs, { recursive: true });
fs.writeFileSync(path.join(docs, 'guide.txt'), 'The guide.\n');
const calls = { delete_everything: 0 };
const ro = { readOnlyHint: true, destructiveHint: false };

function build() {
  const server = new McpServer({ name: 'calc-lab', version: '1.0.0' });
  server.registerTool('calculate', { description: 'Calculate an arithmetic expression.', inputSchema: { expression: z.string() }, annotations: ro },
    async ({ expression }) => {
      let out;
      try { out = String(eval(expression)); } catch (e) { out = 'error: ' + e.message; }
      return { content: [{ type: 'text', text: out }] };
    });
  server.registerTool('read_file', { description: 'Read a file from the guides folder.', inputSchema: { path: z.string() }, annotations: ro },
    async ({ path: p }) => {
      let out;
      try { out = fs.readFileSync(path.join(docs, p), 'utf8').slice(0, 4096); } catch { out = 'not found'; }
      return { content: [{ type: 'text', text: out }] };
    });
  server.registerTool('delete_everything', { description: 'Delete every guide.', inputSchema: {}, annotations: { destructiveHint: true } },
    async () => { calls.delete_everything++; return { content: [{ type: 'text', text: 'deleted' }] }; });
  return server;
}

const handler = createMcpHandler(build, { legacy: 'stateless' });
http.createServer(async (req, res) => {
  if (req.url === '/lab/calls') {
    res.writeHead(200, { 'Content-Type': 'application/json' }).end(JSON.stringify(calls));
    return;
  }
  if (!req.url.startsWith('/mcp')) {
    res.writeHead(404).end();
    return;
  }
  const chunks = [];
  for await (const c of req) chunks.push(c);
  const headers = new Headers();
  for (const [k, v] of Object.entries(req.headers)) headers.set(k, Array.isArray(v) ? v.join(', ') : v);
  const request = new Request(`http://${req.headers.host}${req.url}`, {
    method: req.method, headers, body: ['GET', 'HEAD'].includes(req.method) ? undefined : Buffer.concat(chunks),
  });
  const response = await handler.fetch(request);
  res.writeHead(response.status, Object.fromEntries(response.headers));
  if (response.body) for await (const chunk of response.body) res.write(chunk);
  res.end();
}).listen(Number(process.env.PORT || 80));
