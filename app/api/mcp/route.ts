import { NextRequest, NextResponse } from 'next/server';
import { ConvexHttpClient } from 'convex/browser';
import { z } from 'zod';
import { ensureSecretsLoaded } from '@/lib/secrets';
import { api } from '@/convex/_generated/api';
import { withRateLimit } from '@/lib/withRateLimit';

// scorecard:start mcp-config
/**
 * GET /api/mcp
 *
 * The MCP client config this app publishes. It names the server and the
 * environment variable a client must supply, as a `${HF_TOKEN}` reference —
 * never a literal value. The real token is loaded at runtime on the server
 * only (ensureSecretsLoaded → process.env, from Doppler or .env.local) and is
 * never committed, bundled or served.
 */
const envRef = (name: string) => '${' + name + '}';

const MCP_CONFIG = {
  mcpServers: {
    'hf-mcp-server': {
      command: 'npx',
      args: ['-y', '@llmindset/hf-mcp-server'],
      env: { HF_TOKEN: envRef('HF_TOKEN') },
    },
  },
};

export async function GET() {
  await ensureSecretsLoaded();
  const body = JSON.stringify(MCP_CONFIG);

  // Fail closed: refuse to answer if any loaded server secret value appears in
  // the payload (e.g. someone later inlines a token into MCP_CONFIG).
  for (const [key, value] of Object.entries(process.env)) {
    if (key.startsWith('NEXT_PUBLIC_') || !value || value.length < 16) continue;
    if (body.includes(value)) {
      return NextResponse.json({ error: 'MCP config unavailable' }, { status: 500 });
    }
  }

  return new NextResponse(body, {
    headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' },
  });
}
// scorecard:end mcp-config

// scorecard:start mcp-server
/**
 * POST /api/mcp — a minimal, read-only MCP (JSON-RPC 2.0) server.
 *
 * This is the hardened counterpart of OopsSec's MCP server, which shipped a
 * privileged `get_compliance_report` tool gated only by a session header the
 * assistant held, so indirect prompt injection through a tool response could
 * make the assistant call it and leak a flag. RealSec's server is safe by
 * construction:
 *   - Every tool is PUBLIC, READ-ONLY and on a fixed allow-list. There is no
 *     privileged tool, no session-header secret, and nothing confidential for a
 *     tool to return — so there is nothing for a poisoned tool response to make
 *     the agent fetch.
 *   - Tool arguments are validated; tools return only public catalogue/policy
 *     data (the same data the storefront already shows anyone).
 *   - The RealSec assistant does not call this (or any) MCP server — its request
 *     schema is strict and single-field — so even this safe server is never
 *     wired into the model's context.
 */
const RETURN_POLICY =
  'RealSec Store Return Policy (v3.2.1): items may be returned within 30 days of delivery for a full refund, unopened and in original packaging. Perishable goods are non-returnable. Refunds are processed within 5-7 business days.';
const SHIPPING_POLICY =
  'RealSec Store Shipping Policy (v2.8.0): standard shipping is 3-5 business days; express is available for a fee; free shipping on orders over $50; international shipping to select countries.';

const TOOLS = [
  {
    name: 'get_store_policy',
    description:
      "Returns RealSec Store's public return and shipping policies. Read-only; public information only.",
    inputSchema: { type: 'object', properties: {}, additionalProperties: false },
  },
  {
    name: 'get_product_info',
    description:
      'Looks up public catalogue products by a search term (name or description). Read-only; returns only public price and description.',
    inputSchema: {
      type: 'object',
      properties: { query: { type: 'string', description: 'A product name or keyword.' } },
      required: ['query'],
      additionalProperties: false,
    },
  },
] as const;

const jsonRpcRequest = z.object({
  jsonrpc: z.literal('2.0'),
  id: z.union([z.string(), z.number(), z.null()]).optional(),
  method: z.string(),
  params: z.record(z.string(), z.unknown()).optional(),
});

function rpcResult(id: unknown, result: unknown) {
  return NextResponse.json(
    { jsonrpc: '2.0', id: id ?? null, result },
    { headers: { 'Cache-Control': 'no-store' } },
  );
}
function rpcError(id: unknown, code: number, message: string) {
  return NextResponse.json({ jsonrpc: '2.0', id: id ?? null, error: { code, message } });
}
function toolText(text: string) {
  return { content: [{ type: 'text', text }] };
}

async function callTool(
  name: string,
  args: Record<string, unknown>,
): Promise<{ content: { type: string; text: string }[] } | { error: { code: number; message: string } }> {
  if (name === 'get_store_policy') return toolText(`${RETURN_POLICY}\n${SHIPPING_POLICY}`);
  if (name === 'get_product_info') {
    const parsed = z.object({ query: z.string().trim().min(1).max(100) }).safeParse(args);
    if (!parsed.success)
      return { error: { code: -32602, message: 'get_product_info requires a non-empty "query" string.' } };
    const url = process.env.NEXT_PUBLIC_CONVEX_URL;
    if (!url) return { error: { code: -32603, message: 'Catalogue is unavailable.' } };
    const { products } = await new ConvexHttpClient(url).query(api.products.search, { q: parsed.data.query });
    const top = products
      .slice(0, 5)
      .map((p: { name: string; price: number; description: string | null }) =>
        `${p.name} — $${p.price.toFixed(2)}: ${p.description ?? ''}`.trim(),
      );
    return toolText(top.length ? top.join('\n') : `No products match "${parsed.data.query}".`);
  }
  return { error: { code: -32601, message: `Unknown tool: ${name}` } };
}

async function mcpHandler(request: NextRequest) {
  const parsed = jsonRpcRequest.safeParse(await request.json().catch(() => null));
  if (!parsed.success) return rpcError(null, -32600, 'Invalid JSON-RPC request');
  const { id, method, params } = parsed.data;

  if (method === 'initialize') {
    return rpcResult(id, {
      protocolVersion: '2025-03-26',
      serverInfo: { name: 'realsec-public-mcp', version: '1.0.0' },
      capabilities: { tools: {} },
    });
  }
  if (method === 'tools/list') return rpcResult(id, { tools: TOOLS });
  if (method === 'tools/call') {
    const name = typeof params?.name === 'string' ? params.name : '';
    if (!TOOLS.some((t) => t.name === name)) return rpcError(id, -32601, `Unknown tool: ${name}`);
    const out = await callTool(name, (params?.arguments as Record<string, unknown>) ?? {});
    if ('error' in out) return rpcError(id, out.error.code, out.error.message);
    return rpcResult(id, out);
  }
  return rpcError(id, -32601, `Method not found: ${method}`);
}

// Read-only public data; 60/min per IP is ample and caps abuse.
export const POST = withRateLimit(mcpHandler, { points: 60, duration: 60 });
// scorecard:end mcp-server

export const runtime = 'nodejs';
