/**
 * Shared redaction for the Security Scorecard evidence (curl commands + HTTP
 * output + labels + alt text). Imported by BOTH the capture script
 * (scripts/parity/capture-scorecard-exploits.mjs) and the build-time generator
 * (scripts/security/build-scorecard-data.mjs), so the command, its output and
 * the on-page text are redacted by one source of truth and cannot drift.
 *
 * Fail-closed: the generator re-applies this and then asserts nothing sensitive
 * survived. Nothing here must EMIT a literal `OSS{` (the leak-hunt ctf-flag
 * regex would match a placeholder that contains it), so placeholders are plain.
 *
 * Demo identities that may appear (training data, not secrets): the OopsSec
 * public demo users and the RealSec dev demo accounts, all @example.com. Any
 * other email (e.g. a real owner address) is masked.
 */

import { SECRET_VALUE_RULES, SECRET_VALUE_LEAKS } from "./mask-flags.mjs";

const DEMO_EMAILS = new Set([
  "alice@example.com",
  "bob@example.com",
  "mallory@example.com",
  "admin@example.com",
  "admin@oss.com",
  "parity.customer@example.com",
  "parity.scorecard@example.com",
  "parity.scoreadmin@example.com",
  "parity.owner@example.com",
  "parity.attacker@example.com",
]);

export function redactEvidence(input) {
  if (input == null) return input;
  let s = String(input);

  // Hosts → stable placeholders (also keeps localhost out of committed data).
  s = s
    .replace(/https?:\/\/localhost:3211/g, "$OOPSSEC")
    .replace(/https?:\/\/localhost:3210/g, "$REALSEC")
    .replace(/https?:\/\/127\.0\.0\.1:3211/g, "$OOPSSEC")
    .replace(/https?:\/\/127\.0\.0\.1:3210/g, "$REALSEC")
    // Any other loopback port (a capture run on an alternate port, whose origin
    // can surface inside recorded data such as a security event's metadata).
    .replace(/https?:\/\/(?:localhost|127\.0\.0\.1):\d{2,5}/g, "$LOCAL_ORIGIN")
    .replace(/https?:\/\/[a-z0-9-]+\.convex\.cloud/g, "$REALSEC_CONVEX");

  // IP addresses (v4, compressed v6, ::1 loopback) and browser user-agents that
  // appear in captured analytics / visit-log HTTP output. Runs AFTER the host
  // rules above so localhost:3210/3211 keep their $REALSEC/$OOPSSEC placeholders.
  s = s
    .replace(/\b\d{1,3}(?:\.\d{1,3}){3}\b/g, "[ip redacted]")
    .replace(/\b(?:[0-9a-fA-F]{1,4}:){3,}[0-9a-fA-F]{0,4}\b/g, "[ip redacted]")
    .replace(/::1\b/g, "[ip redacted]")
    .replace(/Mozilla\/5\.0[^"\\<]*/g, "[user-agent redacted]");

  // CTF flags, provider tokens, JWTs, hashes.
  s = s
    .replace(/OSS\{[^}]*\}/g, "[flag redacted]")
    .replace(/hf_[A-Za-z0-9]+/g, "[token redacted]")
    .replace(/eyJ[A-Za-z0-9._-]{10,}/g, "[jwt redacted]")
    .replace(/\b[a-f0-9]{32,}\b/g, "[hash redacted]");

  // Auth material in curl headers / Set-Cookie / bodies. A value that is already
  // a placeholder — a `$UPPER_SNAKE` shell variable ($CLERK_TOKEN, $FORGED_JWT,
  // $SESSION_COOKIE …) or an earlier `[… redacted]` mask — is kept as is, so
  // re-running the redactor never garbles its own output (no
  // "Bearer $CLERK_TOKEN redacted]" / "token=[redacted] redacted]").
  const KEEP = String.raw`(?!\$[A-Z][A-Z0-9_]*(?![A-Za-z0-9_])|<forged-token>|<redacted>|\[[a-z][a-z -]*redacted\])`;
  s = s
    .replace(/(authorization:\s*Basic\s+)[^'"\s]+/gi, "$1<redacted>")
    .replace(new RegExp(String.raw`(-H\s+['"]?authorization:\s*Bearer\s+)${KEEP}[^'"\s]+`, "gi"), "$1$CLERK_TOKEN")
    // (the whole header value must BE a placeholder — optionally `name=$VAR` —
    // to be kept; anything else in a cookie header is replaced wholesale)
    .replace(/(-H\s+['"]?cookie:\s*)(?!\s*(?:[A-Za-z_]+=)?(?:\$[A-Z][A-Z0-9_]*|\[[a-z][a-z -]*redacted\])['"])[^'"]+/gi, "$1$SESSION_COOKIE")
    .replace(new RegExp(String.raw`(authorization":\s*"Bearer\s+)${KEEP}[^"]+`, "gi"), "$1$CLERK_TOKEN")
    .replace(/((?:x-csrf-token|csrf-token|x-xsrf-token):\s*)[^'"\s,}<]+/gi, "$1$CSRF")
    .replace(new RegExp(String.raw`((?:authToken|siem_session|__session|__client_uat|_vercel_jwt)=)${KEEP}[^;"'\s<]+`, "gi"), "$1$SESSION_COOKIE")
    // A `${UPPER_SNAKE}` or bare `$UPPER_SNAKE` shell/env placeholder (e.g. a
    // cookie value authToken=$FORGED_JWT) is not a secret value — keep it, so
    // the redactor never clobbers a placeholder another rule just wrote (which
    // also keeps it idempotent). An unquoted `{` is a JSON object (its own
    // token fields are redacted individually), not a value to replace.
    .replace(
      new RegExp(String.raw`("?(?:password|secret|token|supportToken|apiKey|api_key)"?\s*[:=]\s*(?!\{)"?)(?!\$\{[A-Z0-9_]+\}"|\$[A-Z][A-Z0-9_]*(?![A-Za-z0-9_])|\[[a-z][a-z -]*redacted\])[^"'\s,}&<]+`, "gi"),
      "$1[redacted]",
    );

  // Local filesystem paths (home dirs, worktrees).
  s = s
    .replace(/\/Users\/[^/\s"']+/g, "~")
    .replace(/\/home\/[^/\s"']+/g, "~")
    // Negative lookahead keeps this idempotent: the replacement itself starts
    // `file://[`, so a second pass must not re-match and append again.
    .replace(/file:\/\/(?!\[)[^\s"'<>]+/g, "file://[path redacted]");

  // Mask any non-demo email.
  s = s.replace(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, (m) =>
    DEMO_EMAILS.has(m.toLowerCase()) ? m : "[email redacted]",
  );

  // Secret VALUE classes shared with the screenshot mask (marked secrets,
  // canary tokens, gift-card / coupon codes, cracked plaintexts, partial tokens).
  for (const [src, flags, rep] of SECRET_VALUE_RULES) s = s.replace(new RegExp(src, flags), rep);

  return s;
}

/** Throw if anything sensitive survived (fail-closed guard for the generator). */
export function assertClean(s, where) {
  const checks = [
    [/OSS\{/, "OSS{ flag"],
    [/hf_[A-Za-z0-9]/, "hf_ token"],
    [/eyJ[A-Za-z0-9._-]{10,}/, "JWT"],
    [/Bearer\s+(?!\$CLERK_TOKEN)[A-Za-z0-9._-]{12,}/, "bearer token"],
    [/\/Users\/[A-Za-z0-9]/, "local path"],
    [/\b\d{1,3}(?:\.\d{1,3}){3}\b/, "IP address"],
    [/::1\b/, "IPv6 loopback"],
    [/Mozilla\/5\.0/, "user-agent"],
  ];
  for (const src of SECRET_VALUE_LEAKS) checks.push([new RegExp(src), `secret value /${src}/`]);
  // Never echo the offending text: it is, by definition, the secret.
  for (const [re, name] of checks) {
    if (re.test(s)) throw new Error(`Redaction failed (${name}) in ${where}`);
  }
}
