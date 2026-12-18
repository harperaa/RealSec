/**
 * Challenge 36: npm supply chain, typosquatted dependency.
 * Writeup: https://koadt.github.io/oss-oopssec-store/posts/supply-chain-poisoned-rules-chain
 *
 * OopsSec: a near-miss package name (e.g. `react-toastfy`) in package.json
 * runs an install script that exfiltrates environment variables.
 * RealSec control: .npmrc enforces a 7-day release cooldown
 * (min-release-age), blocks install scripts unless allow-listed
 * (strict-allow-scripts) and requires a capable npm (engine-strict); every
 * locked package comes from the npm registry with an integrity hash.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { readRepoFile } from "./lib.mjs";

const POPULAR = ["react", "react-dom", "next", "react-toastify", "lodash", "axios", "zod", "convex", "express", "dotenv", "typescript", "eslint", "tailwindcss", "clsx", "date-fns", "sonner", "lucide-react", "framer-motion", "motion", "pdf-lib"];

function distance(a, b) {
  const d = Array.from({ length: a.length + 1 }, (_, i) => [i, ...Array(b.length).fill(0)]);
  for (let j = 1; j <= b.length; j++) d[0][j] = j;
  for (let i = 1; i <= a.length; i++)
    for (let j = 1; j <= b.length; j++)
      d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
  return d[a.length][b.length];
}

test("no direct dependency is a near-miss of a popular package", () => {
  const pkg = JSON.parse(readRepoFile("package.json"));
  const names = Object.keys({ ...pkg.dependencies, ...pkg.devDependencies });
  for (const name of names) {
    for (const real of POPULAR) {
      const dist = distance(name, real);
      assert.ok(dist === 0 || dist > 2 || names.includes(real) && name === real, `${name} looks like ${real}`);
    }
  }
  assert.ok(!names.includes("react-toastfy"));
});

test("install-time protections are on", () => {
  const npmrc = readRepoFile(".npmrc");
  assert.match(npmrc, /^min-release-age=\d+/m);
  assert.match(npmrc, /^strict-allow-scripts=true/m);
  assert.match(npmrc, /^engine-strict=true/m);
  assert.doesNotMatch(npmrc, /^ignore-scripts=false|^registry=(?!https:\/\/registry\.npmjs\.org)/m);
});

test("every locked package comes from the npm registry with an integrity hash", () => {
  const lock = JSON.parse(readRepoFile("package-lock.json"));
  for (const [path, meta] of Object.entries(lock.packages ?? {})) {
    if (!path || meta.link) continue;
    if (path.startsWith("packages/")) continue; // workspace sources in this repo
    if (!meta.resolved) continue;
    assert.match(meta.resolved, /^https:\/\/registry\.npmjs\.org\//, `${path} resolved from ${meta.resolved}`);
    assert.match(meta.integrity ?? "", /^sha512-/, `${path} has no sha512 integrity`);
  }
});
