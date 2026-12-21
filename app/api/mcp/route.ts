import { NextResponse } from 'next/server';
import { ensureSecretsLoaded } from '@/lib/secrets';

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

export const runtime = 'nodejs';
