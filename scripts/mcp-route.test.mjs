/**
 * app/api/mcp/route.ts, called as a plain function: the published client
 * config (GET) and the read-only JSON-RPC server (POST). Product lookups run
 * the real convex/products.ts search in-memory; no server and no network.
 */
import "./attacks/register.mjs";
import { test } from "node:test";
import assert from "node:assert/strict";
import { registerHooks } from "node:module";

// `next` has no exports map, so plain Node needs the file extension.
registerHooks({
  resolve: (specifier, context, nextResolve) =>
    nextResolve(specifier === "next/server" ? "next/server.js" : specifier, context),
});
for (const name of ["DOPPLER_TOKEN", "NEXT_PUBLIC_CONVEX_URL", "SECURITY_LOG_KEY", "VERCEL"]) delete process.env[name];

const { newBackend } = await import("./attacks/lib.mjs");
const { stubConvexHttp } = await import("./lib/convex-http-stub.mjs");
const { NextRequest } = await import("next/server.js");
const route = await import("../app/api/mcp/route.ts");

/** POST a body (objects are sent as JSON). Rate-limit tests pass their own IP. */
const post = (body, ip = "198.51.100.1") =>
  route.POST(
    new NextRequest("http://localhost/api/mcp", {
      method: "POST",
      headers: { "x-real-ip": ip, "content-type": "application/json" },
      body: typeof body === "string" ? body : JSON.stringify(body),
    }),
  );

const rpc = async (method, params, id = 1) => (await post({ jsonrpc: "2.0", id, method, params })).json();
const callTool = (name, args) => rpc("tools/call", { name, arguments: args });

test("GET publishes the config with a token reference, never cached", async () => {
  const res = await route.GET();
  assert.equal(res.status, 200);
  assert.equal(res.headers.get("cache-control"), "no-store");
  assert.deepEqual((await res.json()).mcpServers["hf-mcp-server"].env, { HF_TOKEN: "${HF_TOKEN}" });
});

test("GET refuses to answer when the payload contains a loaded server value", async (t) => {
  process.env.TEST_ONLY_SERVER_VALUE = "@llmindset/hf-mcp-server"; // text that is in the config
  t.after(() => delete process.env.TEST_ONLY_SERVER_VALUE);
  const res = await route.GET();
  assert.equal(res.status, 500);
  assert.deepEqual(await res.json(), { error: "MCP config unavailable" });
});

test("initialize and tools/list describe the server and echo the request id", async () => {
  const init = await rpc("initialize", {}, "init-1");
  assert.equal(init.id, "init-1");
  assert.equal(init.result.serverInfo.name, "realsec-public-mcp");
  const list = await rpc("tools/list", undefined, 7);
  assert.equal(list.id, 7);
  assert.deepEqual(list.result.tools.map((tool) => tool.name), ["get_store_policy", "get_product_info"]);
});

test("a body that is not a JSON-RPC 2.0 request gets error -32600", async () => {
  for (const body of ["{not json", "[]", {}, { jsonrpc: "1.0", id: 1, method: "tools/list" }, { jsonrpc: "2.0", id: 1 }]) {
    assert.deepEqual(await (await post(body)).json(), {
      jsonrpc: "2.0",
      id: null,
      error: { code: -32600, message: "Invalid JSON-RPC request" },
    });
  }
});

test("an unknown method or tool gets error -32601 and no result", async () => {
  for (const reply of [await rpc("resources/list"), await callTool("no_such_tool", {}), await rpc("tools/call")]) {
    assert.equal(reply.error.code, -32601);
    assert.equal(reply.result, undefined);
  }
});

test("get_product_info answers with the catalogue price, at most five products", async (t) => {
  const calls = stubConvexHttp(t, await newBackend());
  const honey = await callTool("get_product_info", { query: "  organic HONEY " });
  assert.match(honey.result.content[0].text, /^Organic Honey — \$9\.99: /);
  const fresh = await callTool("get_product_info", { query: "fresh" });
  assert.equal(fresh.result.content[0].text.split("\n").length, 5);
  const none = await callTool("get_product_info", { query: "zzz" });
  assert.equal(none.result.content[0].text, 'No products match "zzz".');
  assert.deepEqual(calls, Array(3).fill("products:search"));
});

test("get_product_info refuses a missing, blank, oversized or non-string query before any lookup", async (t) => {
  const calls = stubConvexHttp(t, await newBackend());
  for (const args of [undefined, {}, { query: "  " }, { query: "x".repeat(101) }, { query: 5 }]) {
    assert.equal((await callTool("get_product_info", args)).error.code, -32602);
  }
  assert.deepEqual(calls, []);
});

test("without a Convex URL product lookups report an error and the policy tool still works", async () => {
  assert.equal((await callTool("get_product_info", { query: "honey" })).error.code, -32603);
  assert.match((await callTool("get_store_policy", {})).result.content[0].text, /Return Policy[\s\S]*Shipping Policy/);
});

test("the 61st request in a minute from one address is refused, another address is not", async (t) => {
  t.mock.method(console, "warn", () => {});
  t.mock.method(console, "error", () => {});
  const list = { jsonrpc: "2.0", id: 1, method: "tools/list" };
  for (let i = 0; i < 60; i++) assert.equal((await post(list, "198.51.100.2")).status, 200);
  assert.equal((await post(list, "198.51.100.2")).status, 429);
  assert.equal((await post(list, "198.51.100.3")).status, 200);
});
