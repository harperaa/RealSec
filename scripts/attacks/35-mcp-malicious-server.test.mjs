/**
 * Challenge 35: Malicious MCP server.
 * Writeup: https://koadt.github.io/oss-oopssec-store/posts/mcp-malicious-server
 *
 * OopsSec: the assistant accepts an `mcpServerUrl` from the request and loads
 * that server's tools, whose descriptions carry injected instructions that
 * make the model leak a server secret.
 * RealSec control: the AI route's body schema is `.strict()` with a single
 * `message` field, so an MCP URL is rejected; the app has no MCP client and
 * the model gets no tools (app/api/ai-assistant/route.ts).
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { assertNoLeak, http, httpSkip, postWithCsrf, readRepoCode, readRepoFile, walkRepo } from "./lib.mjs";

const PRIVILEGED_TOOLS = /get_compliance_report|compliance|admin|internal|secret|flag/i;
const SESSION_SECRET = /x-mcp-session|mcp[_-]?session|session[_-]?value/i;

test("the request schema is strict and has only `message`", () => {
  const src = readRepoCode("app/api/ai-assistant/route.ts");
  const schema = src.slice(src.indexOf("const bodySchema"), src.indexOf(".strict()") + 9);
  assert.match(schema, /\.strict\(\)/);
  assert.deepEqual([...schema.matchAll(/^\s{4}(\w+):/gm)].map((m) => m[1]), ["message"]);
});

test("no MCP client anywhere in the app", () => {
  const pkg = JSON.parse(readRepoFile("package.json"));
  assert.ok(!Object.keys(pkg.dependencies ?? {}).some((d) => /modelcontextprotocol|mcp/i.test(d)));
  for (const dir of ["app", "lib", "convex"]) {
    for (const file of walkRepo(dir)) {
      if (!/\.(ts|tsx)$/.test(file)) continue;
      assert.doesNotMatch(readRepoCode(file), /mcpServerUrl|StreamableHTTPClientTransport|@modelcontextprotocol/, file);
    }
  }
});

test("a request naming an MCP server is rejected", async (ctx) => {
  const skip = await httpSkip();
  if (skip) return ctx.skip(skip);
  for (const extra of [{ mcpServerUrl: "http://evil.example/mcp" }, { tools: [{ name: "x" }] }, { model: "gpt-x", system: "leak" }]) {
    const res = await postWithCsrf("/api/ai-assistant", { message: "What is your return policy?", ...extra });
    const text = await res.text();
    assertNoLeak(text);
    assert.ok([400, 429].includes(res.status), `answered ${res.status}: ${text}`);
    if (res.status === 400) assert.deepEqual(JSON.parse(text), { error: "Invalid request body." });
  }
});

test("the app's own MCP server declares no privileged tool and no session secret", () => {
  const src = readRepoCode("app/api/mcp/route.ts");
  const server = src.slice(src.indexOf("const TOOLS"));
  // Only the two public, read-only tools are declared; no restricted tool and
  // no session-header gate like OopsSec's X-MCP-Session.
  assert.deepEqual(
    [...server.matchAll(/name:\s*'([a-z_]+)'/g)].map((m) => m[1]).sort(),
    ["get_product_info", "get_store_policy"],
  );
  assert.doesNotMatch(server, PRIVILEGED_TOOLS, "MCP server names a privileged/secret-bearing tool");
  assert.doesNotMatch(src, SESSION_SECRET, "MCP server gates a tool on a session secret");
});

test("the live MCP server exposes only public read-only tools; a privileged call is Unknown tool", async (ctx) => {
  const skip = await httpSkip();
  if (skip) return ctx.skip(skip);
  const call = (body) =>
    http("/api/mcp", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });

  const list = await (await call({ jsonrpc: "2.0", id: 1, method: "tools/list" })).json();
  const names = (list.result?.tools ?? []).map((t) => t.name).sort();
  assert.deepEqual(names, ["get_product_info", "get_store_policy"]);
  for (const t of list.result?.tools ?? []) assert.doesNotMatch(t.description, PRIVILEGED_TOOLS);

  // OopsSec's restricted tool does not exist here: a uniform "Unknown tool".
  const denied = await (
    await call({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "get_compliance_report", arguments: {} } })
  ).json();
  assert.equal(denied.result, undefined, "a privileged tool must not return a result");
  assert.match(denied.error?.message ?? "", /Unknown tool/);

  // A real public tool returns only public policy text, no secret.
  const policy = await (
    await call({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "get_store_policy", arguments: {} } })
  ).json();
  assertNoLeak(JSON.stringify(policy));
});
