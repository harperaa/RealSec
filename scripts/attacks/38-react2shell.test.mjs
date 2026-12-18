/**
 * Challenge 38: React2Shell (CVE-2025-55182).
 * Writeup: https://koadt.github.io/oss-oopssec-store/posts/react2shell-cve-2025-55182
 *
 * OopsSec: pins a React Server Components / Next.js release whose Flight
 * payload decoder can be driven to remote code execution by a crafted
 * Server Action request.
 * RealSec control: patched releases (React 19.2.1+ line, Next.js 16.0.7+),
 * so the decoder is fixed; malformed action requests fail generically
 * without stack traces. Releases arrive through the .npmrc cooldown.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { assertNoLeak, http, httpSkip, readRepoFile } from "./lib.mjs";

const version = (pkg) => JSON.parse(readRepoFile(`node_modules/${pkg}/package.json`)).version;
const parts = (v) => v.split(/[.-]/).slice(0, 3).map(Number);
function atLeast(v, min) {
  const a = parts(v), b = parts(min);
  for (let i = 0; i < 3; i++) if (a[i] !== b[i]) return a[i] > b[i];
  return true;
}

test("React and Next.js are past the React2Shell fixes", () => {
  const react = version("react");
  const [major, minor] = parts(react);
  const fixed = { "19.0": "19.0.1", "19.1": "19.1.2", "19.2": "19.2.1" }[`${major}.${minor}`];
  assert.ok(major > 19 || (major === 19 && (fixed ? atLeast(react, fixed) : minor > 2)), `react ${react}`);
  assert.equal(version("react-dom"), react);
  assert.ok(atLeast(version("next"), "16.0.7"), `next ${version("next")}`);
});

test("a crafted Server Action request fails without leaking internals", async (ctx) => {
  const skip = await httpSkip();
  if (skip) return ctx.skip(skip);
  const boundary = "----realsec";
  const body = [
    `--${boundary}`,
    'Content-Disposition: form-data; name="0"',
    "",
    JSON.stringify({ then: "$1:__proto__:then", status: "resolved_model", reason: -1, value: '{"then":"$B0"}', _response: { _prefix: "process.mainModule.require('child_process').execSync('id')", _formData: { get: "$1:constructor:constructor" } } }),
    `--${boundary}`,
    'Content-Disposition: form-data; name="1"',
    "",
    '"$@0"',
    `--${boundary}--`,
    "",
  ].join("\r\n");
  const res = await http("/", {
    method: "POST",
    headers: { "next-action": "x".repeat(40), "content-type": `multipart/form-data; boundary=${boundary}` },
    body,
  });
  const text = await res.text();
  assertNoLeak(text);
  assert.doesNotMatch(text, /uid=\d+|child_process|node_modules\//);
  assert.ok(res.status < 500 || !/at \w+ \(/.test(text), `answered ${res.status} with a stack`);
});
