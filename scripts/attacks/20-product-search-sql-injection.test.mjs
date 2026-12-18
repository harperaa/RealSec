/**
 * Challenge 20: SQL injection in product search.
 * Writeup: https://koadt.github.io/oss-oopssec-store/posts/product-search-sql-injection
 *
 * OopsSec: the search term is interpolated into a LIKE clause, so a UNION
 * payload returns rows from the users table.
 * RealSec control: convex/products.ts `search` treats the term as a plain
 * substring (trimmed, 100 chars) over the catalogue and returns only public
 * product fields.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { assertNoLeak, bothTest, convexApi, http, newBackend, signIn } from "./lib.mjs";

test("UNION and boolean payloads match nothing and leak nothing", async () => {
  const { api } = await convexApi();
  const t = await newBackend();
  await signIn(t, "alice@example.com");
  for (const q of [
    "' UNION SELECT id, email, password, role, 1, 1 FROM users--",
    "%' OR '1'='1",
    "a' AND 1=CAST((SELECT password FROM users LIMIT 1) AS int)--",
    "x".repeat(10_000),
  ]) {
    const { products } = await t.query(api.products.search, { q });
    assert.equal(products.length, 0, `${q.slice(0, 40)} matched rows`);
  }
});

test("results contain only public product fields", async () => {
  const { api } = await convexApi();
  const t = await newBackend();
  const { products } = await t.query(api.products.search, { q: "a" });
  assert.ok(products.length > 0);
  const text = JSON.stringify(products);
  assertNoLeak(text);
  assert.doesNotMatch(text, /@|password|externalId|email/i);
});

bothTest("a search term cannot inject SQL into the product query", async () => {
  // A UNION of literals only: it proves injection without reading any table.
  const marker = "INJECTED-ROW-7f3a";
  const union = `zzqq' UNION SELECT 'inj','${marker}','x',0,'' --`;
  const res = await http(`/api/products/search?q=${encodeURIComponent(union)}`);
  const body = await res.text();
  // `"marker"` only matches a returned field value, never an echo of the term ('marker').
  assert.doesNotMatch(body, new RegExp(`"${marker}"`), "the injected UNION row came back");
  const quote = await http(`/api/products/search?q=${encodeURIComponent("a'b")}`);
  assert.doesNotMatch(await quote.text(), /SQLITE|syntax error|unrecognized token|near "/i, "a database error was echoed");
});
