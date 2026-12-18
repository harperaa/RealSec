/**
 * Challenge 16: Self-XSS in the profile bio.
 * Writeup: https://koadt.github.io/oss-oopssec-store/posts/self-xss-csrf-profile-takeover
 *
 * OopsSec: the bio "supports basic HTML" and is rendered as raw HTML on the
 * profile page.
 * RealSec control: convex/profile.ts stores the bio as text (max 500); the
 * profile page renders it as a React text node and tells the user it is
 * shown as plain text.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { convexApi, newBackend, readRepoFile, rejects, signIn } from "./lib.mjs";

const PAYLOAD = `<img src=x onerror=alert(document.domain)><svg onload=alert(1)>`;

test("an HTML bio round-trips as inert text", async () => {
  const { api } = await convexApi();
  const t = await newBackend();
  const mallory = await signIn(t, "mallory@example.com");
  await mallory.mutation(api.profile.update, { bio: PAYLOAD });
  const profile = await mallory.query(api.profile.get, {});
  assert.equal(profile.bio, PAYLOAD);
  await rejects(mallory.mutation(api.profile.update, { bio: "x".repeat(501) }), "500 characters");
});

test("the bio is rendered as text, never parsed as HTML", () => {
  const src = readRepoFile("app/profile/ProfileClient.tsx");
  assert.match(src, /\{profile\.bio\}/);
  assert.doesNotMatch(src, /dangerouslySetInnerHTML|supports basic HTML/);
  assert.match(src, /Your bio is displayed as plain text\./);
});
