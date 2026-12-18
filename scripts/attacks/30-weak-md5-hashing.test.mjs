/**
 * Challenge 30: Weak MD5 password hashing.
 * Writeup: https://koadt.github.io/oss-oopssec-store/posts/weak-md5-hashing-admin-compromise
 *
 * OopsSec: passwords are stored as unsalted MD5, so a leaked hash is cracked
 * in seconds.
 * RealSec control: the app stores no passwords at all; Clerk holds
 * credentials (bcrypt, breach checks). Hashes the app does use are SHA-256
 * over high-entropy random tokens (gift-card codes, share tokens).
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { readRepoFile, walkRepo } from "./lib.mjs";

test("the schema has no password or hash-of-password column", () => {
  const schema = readRepoFile("convex/schema.ts");
  assert.doesNotMatch(schema, /^\s*(password|passwordHash|hashedPassword)\s*:/im);
});

test("no MD5 or SHA-1 anywhere in app code", () => {
  for (const dir of ["app", "convex", "lib", "components"]) {
    for (const file of walkRepo(dir)) {
      if (!/\.(ts|tsx)$/.test(file) || file.includes("_generated")) continue;
      assert.doesNotMatch(
        readRepoFile(file),
        /createHash\(\s*["'](md5|sha1)["']|\bmd5\(|["']SHA-1["']|CryptoJS\.(MD5|SHA1)|from\s+["']crypto-js/i,
        file,
      );
    }
  }
  const pkg = JSON.parse(readRepoFile("package.json"));
  for (const d of ["md5", "blueimp-md5"]) assert.ok(!(d in (pkg.dependencies ?? {})), d);
});
