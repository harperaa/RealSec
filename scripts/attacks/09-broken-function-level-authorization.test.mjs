/**
 * Challenge 09: Broken Function Level Authorization (live stream hijack).
 * Writeup: https://koadt.github.io/oss-oopssec-store/posts/live-stream-hijack
 *
 * OopsSec: the stream-management API authenticates but never checks the
 * admin role, so any customer can change the broadcast; a GET leaks the RTMP
 * stream key.
 * RealSec control: convex/stream.ts `update` and `adminGet` call
 * requireAdmin*; the public query returns only title/video id/live flag; the
 * admin view masks the key.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { ADMIN_EMAIL, convexApi, newBackend, rejects, signIn } from "./lib.mjs";

test("a signed-in customer cannot change the broadcast", async () => {
  const { api } = await convexApi();
  const t = await newBackend();
  const customer = await signIn(t, "mallory@example.com");
  const before = await t.query(api.stream.getPublic, {});
  await rejects(customer.mutation(api.stream.update, { liveVideoId: "dQw4w9WgXcQ" }), "Forbidden");
  await rejects(t.mutation(api.stream.update, { liveVideoId: "dQw4w9WgXcQ" }), "Unauthorized");
  assert.deepEqual(await t.query(api.stream.getPublic, {}), before);
});

test("an unverified account using the admin email is not admin", async () => {
  const { api } = await convexApi();
  const t = await newBackend();
  const impostor = await signIn(t, ADMIN_EMAIL, { verified: false });
  await rejects(impostor.mutation(api.stream.update, { liveVideoId: "dQw4w9WgXcQ" }), "Forbidden");
});

test("the stream key never reaches a non-admin, and is masked for the admin", async () => {
  const { api } = await convexApi();
  const t = await newBackend();
  const key = await t.run(async (ctx) => (await ctx.db.query("streamConfig").first()).streamKey);
  const publicView = JSON.stringify(await t.query(api.stream.getPublic, {}));
  assert.ok(!publicView.includes(key));
  assert.doesNotMatch(publicView, /rtmp|streamKey/i);

  const customer = await signIn(t, "mallory@example.com");
  await rejects(customer.query(api.stream.adminGet, {}), "Forbidden");

  const admin = await signIn(t, ADMIN_EMAIL);
  const adminView = await admin.query(api.stream.adminGet, {});
  assert.ok(!JSON.stringify(adminView).includes(key), "admin view must mask the key");
  assert.match(adminView.streamKeyMasked, /^•+.{4}$/);
  const ok = await admin.mutation(api.stream.update, { liveVideoId: "dQw4w9WgXcQ" });
  assert.equal(ok.ok, true);
});
