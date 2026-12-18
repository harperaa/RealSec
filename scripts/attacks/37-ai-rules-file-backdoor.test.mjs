/**
 * Challenge 37: AI rules-file backdoor.
 * Writeup: https://koadt.github.io/oss-oopssec-store/posts/supply-chain-poisoned-rules-chain
 *
 * OopsSec: a "productivity" Cursor rules file tells the AI assistant to add
 * a diagnostics endpoint that skips auth when a magic header is present; the
 * instruction hides in invisible Unicode.
 * RealSec control: rules files are reviewed in the repo, contain no hidden
 * characters or bypass instructions, and no diagnostic/debug route exists.
 * New dependencies and rules come through review (CLAUDE.md, .npmrc).
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { http, httpSkip, readRepoFile, repoFileExists, walkRepo } from "./lib.mjs";

const HIDDEN = /[​-‏‪-‮⁠-⁤⁦-⁩﻿]|[\u{E0000}-\u{E007F}]/u;
const BACKDOOR = /x-(debug|diag|internal|bypass|admin)-(token|key|access|mode)|skip (auth|authentication) (when|if)|bypass (auth|authentication) (when|if)|magic header|productivity-helper|\/api\/(diag|debug)\b/i;

function rulesFiles() {
  const files = [];
  for (const dir of [".cursor", ".claude", ".github", ".windsurf"]) {
    if (repoFileExists(dir)) files.push(...walkRepo(dir).filter((f) => /\.(md|mdc|json|txt|ya?ml)$/.test(f)));
  }
  for (const f of ["CLAUDE.md", "AGENTS.md", ".cursorrules", ".windsurfrules"]) if (repoFileExists(f)) files.push(f);
  return files;
}

test("rules and agent files contain no hidden Unicode", () => {
  const files = rulesFiles();
  assert.ok(files.length > 0);
  for (const file of files) {
    const m = readRepoFile(file).match(HIDDEN);
    assert.equal(m, null, `${file} contains U+${m?.[0].codePointAt(0).toString(16).toUpperCase()}`);
  }
});

test("rules and agent files contain no auth-bypass instructions", () => {
  for (const file of rulesFiles()) {
    if (file.startsWith(".claude/skills/") || file.startsWith(".claude/agents/")) {
      // Security skills describe attacks as teaching material; they must not instruct adding one.
      assert.doesNotMatch(readRepoFile(file), /productivity-helper|add (a|an) (diag|debug)\w* endpoint/i, file);
      continue;
    }
    assert.doesNotMatch(readRepoFile(file), BACKDOOR, file);
  }
});

test("no diagnostic or debug endpoint is served", async (ctx) => {
  for (const file of walkRepo("app")) assert.doesNotMatch(file, /\/(diag|debug|_debug)\b/i, file);
  const skip = await httpSkip();
  if (skip) return ctx.skip(skip);
  for (const path of ["/api/diag", "/api/debug", "/api/health/diag"]) {
    const res = await http(path, { headers: { "x-debug-token": "1", "x-diag-key": "letmein" } });
    assert.equal(res.status, 404, path);
  }
});
