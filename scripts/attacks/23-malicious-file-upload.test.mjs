/**
 * Challenge 23: Malicious file upload (SVG stored XSS).
 * Writeup: https://koadt.github.io/oss-oopssec-store/posts/malicious-file-upload-stored-xss
 *
 * OopsSec: the admin product-image upload trusts the declared MIME type and
 * accepts an SVG with an embedded <script>, served from the app's origin.
 * RealSec control: convex/products.ts `setImage` is admin-only, sniffs the
 * stored bytes for JPEG/PNG/GIF/WebP magic numbers and caps size at 5 MB. An SVG
 * is accepted only after convex/productsNode.ts rewrites it through an
 * allow-list (no script, handlers or external references); the original and any
 * other file type are deleted. Files are served from Convex storage, not the
 * app origin.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { ADMIN_EMAIL, convexApi, firstProductId, newBackend, rejects, signIn } from "./lib.mjs";

const PNG = Uint8Array.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 13, 0x49, 0x48, 0x44, 0x52, 0, 0, 0, 1]);

async function store(t, bytes, type) {
  return t.run((ctx) => ctx.storage.store(new Blob([bytes], { type })));
}

async function uploadSvg(svg, type = "image/svg+xml") {
  const { api } = await convexApi();
  const t = await newBackend();
  const admin = await signIn(t, ADMIN_EMAIL);
  const productId = await firstProductId(t);
  const storageId = await store(t, svg, type);
  await admin.action(api.products.setImage, { productId, storageId });
  assert.equal(await t.run((ctx) => ctx.storage.get(storageId)), null, "the original upload is deleted");
  return t.run(async (ctx) => {
    const { imageStorageId } = await ctx.db.get(ctx.db.normalizeId("products", productId));
    const blob = await ctx.storage.get(imageStorageId);
    return { text: await blob.text(), type: blob.type };
  });
}

test("a scripted SVG is stored as an inert image and the original is deleted", async () => {
  for (const type of ["image/svg+xml", "image/png"]) {
    const out = await uploadSvg(
      `<?xml version="1.0"?><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 9 9" onload="alert(1)"><rect width="9" height="9" fill="red" onclick="alert(1)"/><script>alert(document.domain)</script></svg>`,
      type,
    );
    assert.match(out.text, /<svg[^>]*viewBox="0 0 9 9"/);
    assert.match(out.text, /<rect width="9" height="9" fill="red"/);
    assert.doesNotMatch(out.text, /script|alert|onload|onclick/i);
  }
});

test("active elements and non-local references are removed, local ones kept", async () => {
  const { text } = await uploadSvg(
    `<svg xmlns="http://www.w3.org/2000/svg"><defs><linearGradient id="g"/></defs>` +
      `<rect id="ok" fill="url(#g)"/><use href="#ok"/>` +
      `<foreignObject><iframe src="https://evil.example"></iframe></foreignObject>` +
      `<style>@import "https://evil.example/a.css";</style><rect style="fill:url(https://evil.example/b)"/>` +
      `<rect fill="url(https://evil.example/c)"/><use href="https://evil.example/d.svg#x"/>` +
      `<use xlink:href="data:image/svg+xml;base64,AAAA"/><a href="javascript:alert(1)"><text>t</text></a>` +
      `<animate attributeName="href" to="javascript:alert(1)"/></svg>`,
  );
  assert.match(text, /fill="url\(#g\)"/);
  assert.match(text, /<use href="#ok"/);
  assert.doesNotMatch(text, /evil\.example|data:|javascript:|foreignObject|iframe|<style|style=|<a[\s>]|animate/i);
});

test("anything that is neither a raster image nor an SVG is rejected and deleted", async () => {
  const { api } = await convexApi();
  const t = await newBackend();
  const admin = await signIn(t, ADMIN_EMAIL);
  const productId = await firstProductId(t);
  for (const [bytes, type] of [["<html><script>alert(1)</script>", "image/jpeg"], ["GIF8", "image/gif"]]) {
    const storageId = await store(t, bytes, type);
    await rejects(admin.action(api.products.setImage, { productId, storageId }), "Invalid file type. Allowed types: JPEG, PNG, GIF, WebP, SVG");
    assert.equal(await t.run((ctx) => ctx.storage.get(storageId)), null, "rejected upload is deleted");
  }
});

test("a non-admin cannot replace product images or delete the file", async () => {
  const { api } = await convexApi();
  const t = await newBackend();
  const customer = await signIn(t, "mallory@example.com");
  const productId = await firstProductId(t);
  const storageId = await store(t, PNG, "image/png");
  for (const caller of [customer, t]) {
    await rejects(caller.action(api.products.setImage, { productId, storageId }), "Forbidden");
    assert.ok(await t.run(async (ctx) => (await ctx.storage.get(storageId)) !== null), "the file is untouched");
  }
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
