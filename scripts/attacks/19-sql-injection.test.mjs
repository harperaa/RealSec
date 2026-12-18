/**
 * Challenge 19: SQL injection in the order search.
 * Writeup: https://koadt.github.io/oss-oopssec-store/posts/sql-injection-writeup
 *
 * OopsSec: the order-status filter is concatenated into raw SQL, so a UNION
 * payload dumps other users' orders and credentials.
 * RealSec control: there is no SQL. convex/orders.ts `listMine` takes the
 * status through an enum validator and always scopes to the caller's own
 * orders via an index.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { convexApi, firstProductId, newBackend, placeOrder, readRepoFile, rejects, signIn, walkRepo } from "./lib.mjs";

const PAYLOADS = [
  "PENDING' OR '1'='1",
  "' UNION SELECT id, email, password, role, 1, 1 FROM users--",
  "PENDING; DROP TABLE orders;--",
];

test("injected status filters are rejected by the validator", async () => {
  const { api } = await convexApi();
  const t = await newBackend();
  const alice = await signIn(t, "alice@example.com");
  await placeOrder(alice, await firstProductId(t));
  const mallory = await signIn(t, "mallory@example.com");
  for (const status of PAYLOADS) await rejects(mallory.query(api.orders.listMine, { status }));
  assert.equal((await mallory.query(api.orders.listMine, {})).length, 0, "mallory sees none of alice's orders");
  assert.equal((await alice.query(api.orders.listMine, { status: "PENDING" })).length, 1);
});

test("no raw SQL anywhere in the app", () => {
  const pkg = JSON.parse(readRepoFile("package.json"));
  const deps = { ...pkg.dependencies, ...pkg.devDependencies };
  for (const d of ["pg", "mysql", "mysql2", "sqlite3", "better-sqlite3", "@prisma/client", "prisma", "knex"]) {
    assert.ok(!(d in deps), `${d} is a dependency`);
  }
  for (const dir of ["app", "convex", "lib"]) {
    for (const file of walkRepo(dir)) {
      if (!/\.(ts|tsx)$/.test(file) || file.includes("_generated")) continue;
      assert.doesNotMatch(readRepoFile(file), /\$queryRaw|\$executeRaw|SELECT\s+.+\s+FROM\s+\w/i, file);
    }
  }
});
