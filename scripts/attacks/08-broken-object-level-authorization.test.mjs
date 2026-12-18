/**
 * Challenge 08: Broken Object Level Authorization (BOLA), wishlists.
 * Writeup: https://koadt.github.io/oss-oopssec-store/posts/bola-wishlist-access
 *
 * OopsSec: GET /api/wishlists/[id] returns any wishlist to any logged-in user;
 * IDs are guessable.
 * RealSec control: convex/wishlists.ts checks owner / admin / public flag on
 * every read and owner on every write; not-yours is indistinguishable from
 * not-found. IDs are random Convex ids.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { convexApi, firstProductId, newBackend, rejects, signIn } from "./lib.mjs";

test("another user cannot read, change or delete a private wishlist", async () => {
  const { api } = await convexApi();
  const t = await newBackend();
  const alice = await signIn(t, "alice@example.com");
  const mallory = await signIn(t, "mallory@example.com");
  const { id } = await alice.mutation(api.wishlists.create, { name: "Birthday ideas" });
  await alice.mutation(api.wishlists.addItem, { id, productId: await firstProductId(t) });

  assert.ok(await alice.query(api.wishlists.get, { id }));
  assert.equal(await mallory.query(api.wishlists.get, { id }), null);
  await rejects(mallory.mutation(api.wishlists.addItem, { id, productId: await firstProductId(t) }), "Wishlist not found");
  await rejects(mallory.mutation(api.wishlists.remove, { id }), "Wishlist not found");
  const item = (await alice.query(api.wishlists.get, { id })).items[0];
  await rejects(mallory.mutation(api.wishlists.removeItem, { id, itemId: item.id }), "Wishlist not found");
  assert.equal((await alice.query(api.wishlists.get, { id })).items.length, 1, "alice's wishlist is untouched");
});

test("guessed and malformed ids resolve to nothing", async () => {
  const { api } = await convexApi();
  const t = await newBackend();
  const mallory = await signIn(t, "mallory@example.com");
  for (const id of ["wl-internal-001", "1", "../admin", "' OR 1=1 --"]) {
    assert.equal(await mallory.query(api.wishlists.get, { id }), null);
  }
});

test("anonymous callers cannot read wishlists", async () => {
  const { api } = await convexApi();
  const t = await newBackend();
  const alice = await signIn(t, "alice@example.com");
  const { id } = await alice.mutation(api.wishlists.create, { name: "Mine" });
  await rejects(t.query(api.wishlists.get, { id }), "Unauthorized");
});
