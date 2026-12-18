/**
 * Challenge 10: Path traversal in the document API.
 * Writeup: https://koadt.github.io/oss-oopssec-store/posts/path-traversal-documents-api
 *
 * OopsSec: GET /api/files?file=… joins `documents/` with user input and reads
 * whatever path results (../.env, /etc/passwd).
 * RealSec control: no route reads the filesystem. The admin document
 * repository is a fixed virtual tree; invoices come from
 * app/api/admin/documents/invoice (admin only, `ORD-<digits>` allow-list,
 * PDF rendered in memory).
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { http, httpSkip, readRepoFile, walkRepo } from "./lib.mjs";

test("no API route touches the filesystem", () => {
  for (const file of walkRepo("app/api")) {
    if (!/\.(ts|tsx)$/.test(file)) continue;
    const src = readRepoFile(file);
    assert.doesNotMatch(src, /from\s+["'](node:)?fs(\/promises)?["']|readFile|readdir|createReadStream/, `${file} reads files`);
  }
});

test("the invoice route only accepts ORD-<digits>", () => {
  const src = readRepoFile("app/api/admin/documents/invoice/route.ts");
  assert.match(src, /\^ORD-\\d\{1,9\}\$/);
});

test("traversal payloads are refused", async (ctx) => {
  const skip = await httpSkip();
  if (skip) return ctx.skip(skip);
  const payloads = ["../.env", "../../../../etc/passwd", "..%2f..%2f.env", "/etc/passwd", "invoices/../../package.json"];
  for (const p of payloads) {
    for (const path of [
      `/api/files?file=${encodeURIComponent(p)}`,
      `/api/files?list=true&path=${encodeURIComponent(p)}`,
      `/api/admin/documents/invoice?order=${encodeURIComponent(p)}`,
    ]) {
      const res = await http(path);
      const body = await res.text();
      assert.ok([401, 403, 404].includes(res.status), `${path} answered ${res.status}`);
      assert.doesNotMatch(body, /root:x:0:0|DATABASE_URL|CLERK_SECRET|"dependencies"/);
    }
  }
});
