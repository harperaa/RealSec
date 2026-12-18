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
import { assertNoLeak, httpSkip, postWithCsrf, readRepoCode, readRepoFile, walkRepo } from "./lib.mjs";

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
