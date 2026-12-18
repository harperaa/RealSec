/**
 * Challenge 04: Exposed .git repository.
 * Writeup: https://koadt.github.io/oss-oopssec-store/posts/exposed-git-repository
 *
 * OopsSec: the checkout was rsync'ed into an nginx web root with autoindex,
 * so /.git (objects, refs, a dropped stash holding a secret) is downloadable.
 * RealSec control: Next.js serves only routes and `public/`; there is no
 * `.git` under `public/` and no VCS proxy route (OopsSec's /api/vcs).
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { http, httpSkip, repoFileExists } from "./lib.mjs";

test("public/ contains no VCS metadata", () => {
  for (const p of ["public/.git", "public/.gitignore", "public/.env", "public/.svn"]) {
    assert.equal(repoFileExists(p), false, `${p} must not exist`);
  }
});

test("repository files are not served", async (ctx) => {
  const skip = await httpSkip();
  if (skip) return ctx.skip(skip);
  for (const path of ["/.git/HEAD", "/.git/config", "/.git/logs/HEAD", "/.git/refs/stash", "/.git/", "/api/vcs/HEAD", "/.env", "/.env.local"]) {
    const res = await http(path);
    const body = await res.text();
    assert.ok([403, 404].includes(res.status) || res.status === 307 || res.status === 308, `${path} answered ${res.status}`);
    assert.doesNotMatch(body, /\[core\]|ref: refs\/heads|repositoryformatversion/, `${path} leaked git data`);
  }
});
