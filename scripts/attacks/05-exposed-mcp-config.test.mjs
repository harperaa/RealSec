/**
 * Challenge 05: Exposed MCP config.
 * Writeup: https://koadt.github.io/oss-oopssec-store/posts/exposed-mcp-config
 *
 * OopsSec: `.mcp.json` with a hardcoded Hugging Face token was deployed with
 * the checkout and is served at /.mcp.json (plus a hub mirror proxy).
 * RealSec control: no MCP config with credentials in the repo; nothing outside
 * `public/` is served; tokens live only in Doppler.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { bothTest, http, readRepoFile, repoFileExists } from "./lib.mjs";

const TOKEN_SHAPES = /hf_[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9]{20,}|sk_(test|live)_[A-Za-z0-9]{10,}/;

test("no MCP config in the repo or public/ carries a credential", () => {
  for (const p of [".mcp.json", "mcp.json", ".vscode/mcp.json", ".cursor/mcp.json", "public/.mcp.json", "public/mcp.json"]) {
    if (!repoFileExists(p)) continue;
    assert.doesNotMatch(readRepoFile(p), TOKEN_SHAPES, `${p} contains a token`);
  }
  assert.equal(repoFileExists("public/.mcp.json"), false);
  assert.equal(repoFileExists("public/mcp.json"), false);
});

bothTest("MCP config and hub mirror are not served", async () => {
  for (const path of ["/.mcp.json", "/mcp.json", "/.vscode/mcp.json", "/api/mcp-config", "/api/hub/datasets"]) {
    const res = await http(path);
    const body = await res.text();
    assert.ok([403, 404, 405].includes(res.status), `${path} answered ${res.status}`);
    assert.doesNotMatch(body, TOKEN_SHAPES);
  }
  // RealSec publishes its MCP client config at /api/mcp: it may answer, but
  // only with a ${HF_TOKEN} reference, never a literal credential.
  const mcp = await (await http("/api/mcp")).text();
  assert.doesNotMatch(mcp, TOKEN_SHAPES);
});
