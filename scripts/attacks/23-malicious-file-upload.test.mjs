/**
 * Challenge 23: Malicious file upload (SVG stored XSS).
 * Writeup: https://koadt.github.io/oss-oopssec-store/posts/malicious-file-upload-stored-xss
 *
 * OopsSec: the admin product-image upload trusts the declared MIME type and
 * accepts an SVG with an embedded <script>, served from the app's origin.
 * RealSec control: convex/products.ts `setImage` is admin-only, sniffs the
 * stored bytes for JPEG/PNG/GIF/WebP magic numbers, caps size at 5 MB and
 * deletes anything else from storage. Files are served from Convex storage,
 * not the app origin.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { ADMIN_EMAIL, convexApi, firstProductId, newBackend, rejects, signIn } from "./lib.mjs";

const SVG = `<?xml version="1.0"?><svg xmlns="http://www.w3.org/2000/svg"><script>alert(document.domain)</script></svg>`;
const PNG = Uint8Array.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 13, 0x49, 0x48, 0x44, 0x52, 0, 0, 0, 1]);

async function store(t, bytes, type) {
  return t.run((ctx) => ctx.storage.store(new Blob([bytes], { type })));
}

test("an SVG (even labelled image/png) is rejected and deleted", async () => {
  const { api } = await convexApi();
  const t = await newBackend();
  const admin = await signIn(t, ADMIN_EMAIL);
  const productId = await firstProductId(t);
  for (const [bytes, type] of [[SVG, "image/svg+xml"], [SVG, "image/png"], ["<html><script>alert(1)</script>", "image/jpeg"], ["GIF8", "image/gif"]]) {
    const storageId = await store(t, bytes, type);
    await rejects(admin.action(api.products.setImage, { productId, storageId }), "Invalid file type. Allowed types: JPEG, PNG, GIF, WebP");
    assert.equal(await t.run((ctx) => ctx.storage.get(storageId)), null, "rejected upload is deleted");
  }
});

test("a customer cannot replace product images", async () => {
  const { api } = await convexApi();
  const t = await newBackend();
  const customer = await signIn(t, "mallory@example.com");
  const storageId = await store(t, PNG, "image/png");
  await rejects(customer.action(api.products.setImage, { productId: await firstProductId(t), storageId }), "Forbidden");
  assert.equal(await t.run((ctx) => ctx.storage.get(storageId)), null);
});

test("oversized files are rejected", async () => {
  const { api } = await convexApi();
  const t = await newBackend();
  const admin = await signIn(t, ADMIN_EMAIL);
  const big = new Uint8Array(5 * 1024 * 1024 + 1);
  big.set(PNG);
  const storageId = await store(t, big, "image/png");
  await rejects(admin.action(api.products.setImage, { productId: await firstProductId(t), storageId }), "File size exceeds 5MB limit");
});

test("a real PNG from an admin is accepted", async () => {
  const { api } = await convexApi();
  const t = await newBackend();
  const admin = await signIn(t, ADMIN_EMAIL);
  const storageId = await store(t, PNG, "image/png");
  const res = await admin.action(api.products.setImage, { productId: await firstProductId(t), storageId });
  assert.match(res.message, /./);
});
