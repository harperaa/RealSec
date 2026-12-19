#!/usr/bin/env node
/**
 * Leak hunt: look for things that must never ship.
 *
 *   doppler run -- node scripts/security/leak-hunt.mjs [--http]
 *
 * Scans tracked-source directories, the production build (.next, excluding
 * the dev cache) and docs/ for:
 *  - CTF flags (OSS{...});
 *  - credential shapes (Clerk/Stripe secret keys, Doppler/GitHub/Slack/AWS
 *    tokens, private keys, Convex deploy keys, JWTs);
 *  - internal URLs (localhost, loopback, link-local metadata, *.internal);
 *  - the actual VALUE of every non-public environment variable present (run
 *    under `doppler run` so they are). Values are never printed: findings
 *    name the variable and the file only.
 * With --http it also sends malformed requests to the local server and checks
 * the responses for stack traces and secret values.
 *
 * Exit 1 if anything is found outside the allow-list below.
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
const BASE_URL = process.env.BASE_URL ?? "http://localhost:3210";

const SCAN = ["app", "components", "convex", "hooks", "lib", "packages/secure-vibe-runtime/src", "public", "scripts", "templates", "docs", ".next/server", ".next/static"];
const ROOT_FILES = ["package.json", "next.config.ts", "proxy.ts", "instrumentation.ts", ".env.example", "vercel.json", "README.md"];
const SKIP_DIRS = new Set(["node_modules", ".git", "reference", "tmp", "dev", "cache"]);
const TEXT = /\.(m?[jt]sx?|json|md|mdc|txt|html|css|ya?ml|xml|env|example|map|rsc|body|meta)$/;
const MAX_BYTES = 5 * 1024 * 1024;

const PATTERNS = [
  // Match a real OopsSec flag VALUE (word chars inside the braces), NOT the
  // redacted placeholder OSS{…redacted…} (the ellipsis is not a word char) and
  // NOT the bare `OSS\{` detection regex in scanner/test source. A real flag
  // value anywhere — including docs/security/ — must FAIL the hunt.
  ["ctf-flag", /OSS\{[A-Za-z0-9_]{2,80}\}/],
  ["clerk-secret-key", /\bsk_(live|test)_[A-Za-z0-9]{20,}/],
  ["stripe-secret", /\b(sk|rk)_live_[A-Za-z0-9]{20,}/],
  ["webhook-secret", /\bwhsec_[A-Za-z0-9+/=]{20,}/],
  ["doppler-token", /\bdp\.(st|pt|sa|scim|audit|ct)\.[A-Za-z0-9_-]{20,}/],
  ["github-token", /\b(ghp|gho|ghu|ghs|github_pat)_[A-Za-z0-9_]{20,}/],
  ["slack-token", /\bxox[abpr]-[A-Za-z0-9-]{10,}/],
  ["aws-key", /\bAKIA[0-9A-Z]{16}\b/],
  ["private-key", /-----BEGIN (RSA |EC |OPENSSH |)PRIVATE KEY-----/],
  ["convex-deploy-key", /\b(prod|dev|preview):[a-z]+-[a-z]+-\d+\|[A-Za-z0-9=]{20,}/],
  ["jwt", /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/],
  ["internal-url", /https?:\/\/(localhost|127\.0\.0\.1|0\.0\.0\.0|169\.254\.169\.254|[a-z0-9-]+\.internal)(:\d+)?[/"'`\s]/],
];

// Expected, reviewed hits: [pattern name, path regex, reason].
const ALLOW = [
  ["internal-url", /^(scripts|docs|templates)\//, "local dev tooling and docs refer to the local server"],
  ["internal-url", /^\.env\.example$|^README\.md$/, "documents the local dev URL"],
  ["internal-url", /^public\/sitemap\.xml$/, "generated sitemap uses NEXT_PUBLIC_SITE_URL as its base — localhost only in a dev build, the real domain in production"],
  ["internal-url", /^packages\/secure-vibe-runtime\/src\//, "runtime docs and dev-only origin checks"],
  ["internal-url", /^\.next\/server\//, "Next.js server runtime internals (dev-only fallbacks)"],
  ["internal-url", /^\.next\/static\//, "framework client code (dev overlay / HMR strings), not app config"],
  ["internal-url", /^app\/api\/ai-assistant\/llm\.ts$/, "server-only default LLM endpoint (local Ollama) when none is configured; fixed, not user input"],
  ["internal-url", /^convex\/seedSecurityEvents\.ts$/, "OS template sample security events for the dev dashboard"],
  ["doppler-token", /^scripts\/[\w-]+\.test\.mjs$/, "OS template unit-test fixtures (dp.st.test-only-…, synthetic)"],
  ["private-key", /^scripts\/vercel-prebuild\.test\.mjs$/, "OS template test builds a throwaway PEM to test newline handling"],
  ["jwt", /^scripts\/vercel-prebuild\.test\.mjs$/, "OS template synthetic JWT fixture"],
  ["ctf-flag", /^scripts\/(attacks|parity|security)\//, "the leak guards' own detection regexes and synthetic test fixtures — never a real served flag"],
  ["doppler-token", /^docs\/security\/leak-hunt\.md$/, "the report names the OS template's synthetic fixture token (dp.st.test-only-…)"],
  ["jwt", /^scripts\/attacks\//, "forged test tokens are built at runtime, never literal"],
];

function walk(rel, out) {
  const abs = path.join(ROOT, rel);
  if (!fs.existsSync(abs)) return;
  const st = fs.statSync(abs);
  if (st.isFile()) return void out.push(rel);
  for (const e of fs.readdirSync(abs, { withFileTypes: true })) {
    if (e.isDirectory() && SKIP_DIRS.has(e.name)) continue;
    const child = path.join(rel, e.name);
    if (e.isDirectory()) walk(child, out);
    else if (TEXT.test(e.name) && fs.statSync(path.join(ROOT, child)).size <= MAX_BYTES) out.push(child);
  }
}

function secretValues() {
  const isPublic = (k) => k.startsWith("NEXT_PUBLIC_") || /^(NODE_ENV|PATH|HOME|PWD|SHELL|USER|LANG|TERM|TMPDIR|DOPPLER_(PROJECT|CONFIG|ENVIRONMENT))$/.test(k);
  const secretName = /KEY|SECRET|TOKEN|PASSWORD|PRIVATE|CREDENTIAL|DSN|WEBHOOK/i;
  return Object.entries(process.env)
    .filter(([k, v]) => !isPublic(k) && secretName.test(k) && v && v.length >= 12 && !/^(true|false|https?:\/\/[^@]*)$/i.test(v))
    .map(([k, v]) => [k, v]);
}

const findings = [];
const allowed = [];
function report(kind, file, detail) {
  const rule = ALLOW.find(([k, re]) => k === kind && re.test(file));
  (rule ? allowed : findings).push({ kind, file, detail, reason: rule?.[2] });
}

const files = [];
for (const d of SCAN) walk(d, files);
for (const f of ROOT_FILES) if (fs.existsSync(path.join(ROOT, f))) files.push(f);
const secrets = secretValues();

for (const file of files) {
  const text = fs.readFileSync(path.join(ROOT, file), "utf8");
  for (const [kind, re] of PATTERNS) if (re.test(text)) report(kind, file, "");
  for (const [name, value] of secrets) if (text.includes(value)) report("secret-value", file, name);
}

if (process.argv.includes("--http")) {
  const probes = [
    ["GET", "/api/admin/documents/invoice?order=%00", null],
    ["GET", "/api/documents/share?token=%ff%fe", null],
    ["POST", "/api/ai-assistant", "{not json"],
    ["POST", "/api/tracking", "[]"],
    ["GET", "/products/%E0%A4%A", null],
    ["GET", "/api/does-not-exist", null],
  ];
  for (const [method, p, body] of probes) {
    try {
      const res = await fetch(`${BASE_URL}${p}`, {
        method,
        body,
        headers: body ? { "content-type": "application/json" } : {},
        redirect: "manual",
        signal: AbortSignal.timeout(30_000),
      });
      const text = await res.text();
      if (/\n\s+at [\w$.<>]+ \(|node_modules\/|webpack-internal:|\/Users\/|\/home\//.test(text)) report("stack-trace", `HTTP ${method} ${p}`, String(res.status));
      for (const [name, value] of secrets) if (text.includes(value)) report("secret-value", `HTTP ${method} ${p}`, name);
    } catch (e) {
      findings.push({ kind: "http-error", file: `HTTP ${method} ${p}`, detail: e.message });
    }
  }
}

console.log(`Scanned ${files.length} files; checked ${secrets.length} secret values.`);
console.log(`Allowed (reviewed): ${allowed.length}`);
const byRule = new Map();
for (const a of allowed) byRule.set(`${a.kind} | ${a.reason}`, (byRule.get(`${a.kind} | ${a.reason}`) ?? []).concat(a.file));
for (const [rule, fs_] of byRule) console.log(`  ${rule}: ${fs_.length} file(s)${fs_.length <= 8 ? ` (${fs_.join(", ")})` : ""}`);
console.log(`Findings: ${findings.length}`);
for (const f of findings) console.log(`  ${f.kind}: ${f.file}${f.detail ? ` [${f.detail}]` : ""}`);
process.exit(findings.length ? 1 : 0);
