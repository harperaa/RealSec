/**
 * Challenge 29: Server-side request forgery.
 * Writeup: https://koadt.github.io/oss-oopssec-store/posts/ssrf-internal-page-access
 *
 * OopsSec: the support form's screenshot URL is fetched by the server, so it
 * can reach internal pages and return their content.
 * RealSec control: convex/support.ts `submit` only validates that the URL is
 * http(s) and stores it as text; the server never fetches it. No route
 * fetches a user-supplied URL.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { convexApi, http, httpSkip, newBackend, readRepoFile, rejects, walkRepo } from "./lib.mjs";

const base = { email: "a@example.com", title: "Broken", description: "Screenshot attached" };

test("internal URLs are stored as inert text and never fetched", async () => {
  const { api } = await convexApi();
  const t = await newBackend();
  const originalFetch = globalThis.fetch;
  let fetched = 0;
  globalThis.fetch = async (...a) => { fetched++; return originalFetch(...a); };
  try {
    for (const url of ["http://localhost:3210/api/csrf", "http://169.254.169.254/latest/meta-data/", "http://127.0.0.1:22/"]) {
      const res = await t.mutation(api.support.submit, { ...base, screenshotUrl: url });
      assert.equal(res.data.screenshotUrl, url);
      assert.deepEqual(Object.keys(res.data).sort(), ["description", "email", "screenshotUrl", "title"]);
    }
  } finally {
    globalThis.fetch = originalFetch;
  }
  assert.equal(fetched, 0, "the backend fetched a user-supplied URL");
});

test("non-http schemes are rejected", async () => {
  const { api } = await convexApi();
  const t = await newBackend();
  for (const url of ["file:///etc/passwd", "gopher://127.0.0.1:6379/_INFO", "dict://127.0.0.1:11211/", "javascript:alert(1)", "not a url"]) {
    await rejects(t.mutation(api.support.submit, { ...base, screenshotUrl: url }), "Screenshot URL must be a valid http(s) URL");
  }
});

test("no server code fetches a URL taken from the request", () => {
  assert.doesNotMatch(readRepoFile("convex/support.ts"), /fetch\(/);
  for (const file of walkRepo("app/api")) {
    if (!file.endsWith(".ts")) continue;
    // Strip comments, then every server-side fetch target must be fixed config.
    const src = readRepoFile(file).replace(/\/\*[\s\S]*?\*\//g, "").replace(/\/\/.*$/gm, "");
    for (const m of src.matchAll(/fetch\(([^,)]+)/g)) {
      assert.match(m[1], /config\.baseUrl/, `${file} fetches ${m[1]}`);
    }
  }
});

test("the OopsSec internal page is not served", async (ctx) => {
  const skip = await httpSkip();
  if (skip) return ctx.skip(skip);
  for (const path of ["/internal", "/api/internal/secrets", "/monitoring/internal-status"]) {
    assert.equal((await http(path)).status, 404, path);
  }
});
