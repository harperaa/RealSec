/**
 * Shared screenshot masking for the Security Scorecard evidence capture.
 *
 * Every scorecard screenshot (OopsSec AND RealSec) is scrubbed in the DOM before
 * the browser takes the picture, so no CTF flag, provider token, JWT, hash, IP,
 * user-agent, session cookie or token-shaped key is ever rasterised into a
 * committed JPEG. This module is the ONE source of those rules, imported by the
 * capture script (scripts/parity/capture-scorecard-exploits.mjs) and unit-tested
 * by scripts/scorecard-page.test.mjs, so the in-page scrub and the test cannot
 * drift.
 *
 * Visible mask: a flag is replaced with a VISIBLE placeholder so a viewer sees
 * that a flag sat there and was redacted, rather than it vanishing silently. The
 * placeholder deliberately contains NO literal `OSS{` — the owner's no-flag
 * guardrail and every `OSS\{` scan (data file, built bundle, and OCR of every
 * committed image) must stay green, and a glyph like `OSS{… redacted …}` would
 * itself match `OSS\{`. `OSS[ redacted ]` reads as a redacted OSS flag and
 * matches none of those scans.
 */

export const VISIBLE_FLAG_MASK = "OSS[ redacted ]";

// [regexp source, flags, replacement]. Kept as data (not RegExp objects) so the
// identical rule set can be rebuilt inside page.evaluate() in the browser and in
// Node for the unit test. Order matters: flags/tokens first, then generic shapes.
export const MASK_RULES = [
  ["OSS\\{[^}]*\\}", "g", VISIBLE_FLAG_MASK],
  // A base64-encoded OSS flag (row #1's leaked X-Payment-Auth value is
  // base64("OSS{…")). base64 of the literal "OSS{" always begins "T1NTe", so a
  // string with that prefix decodes to an OSS flag and must be masked too.
  ["T1NTe[A-Za-z0-9+/]{4,}={0,2}", "g", VISIBLE_FLAG_MASK],
  ["hf_[A-Za-z0-9]+", "g", "[token redacted]"],
  ["eyJ[A-Za-z0-9._-]{10,}", "g", "[jwt redacted]"],
  ["\\b[a-f0-9]{32,}\\b", "g", "[hash redacted]"],
  ["\\b\\d{1,3}(?:\\.\\d{1,3}){3}\\b", "g", "[ip redacted]"],
  ["::1\\b", "g", "[ip redacted]"],
  ["Mozilla\\/5\\.0[^\"\\\\<]*", "g", "[user-agent redacted]"],
  // Token/key-shaped values a product may render in its UI (e.g. OopsSec's
  // hardcoded demo live-stream ingest key, a gift-card code, a support token).
  ["\\blive_[A-Za-z0-9][A-Za-z0-9_-]{5,}", "g", "[key redacted]"],
  ["\\b(?:sk|pk|rk|api)_[A-Za-z0-9][A-Za-z0-9_-]{8,}", "g", "[key redacted]"],
  // Session-cookie values that can surface in a rendered devtools/cookie view.
  ["(authToken|__session|__client_uat|siem_session|_vercel_jwt)=[^;\"'\\s<]+", "g", "$1=[cookie redacted]"],
];

/** Apply the mask rules to a string (Node side; mirrors the in-page scrub). */
export function maskScreenshotText(input) {
  if (input == null) return input;
  let s = String(input);
  for (const [src, flags, rep] of MASK_RULES) s = s.replace(new RegExp(src, flags), rep);
  return s;
}

/** True if a string still carries anything the mask must have removed. */
export function hasUnmasked(s) {
  const str = String(s ?? "");
  return (
    /OSS\{/.test(str) ||
    /T1NTe[A-Za-z0-9+/]{4,}={0,2}/.test(str) ||
    /hf_[A-Za-z0-9]/.test(str) ||
    /eyJ[A-Za-z0-9._-]{10,}/.test(str) ||
    /\b\d{1,3}(?:\.\d{1,3}){3}\b/.test(str) ||
    /::1\b/.test(str)
  );
}

/**
 * The in-page scrub, as a string of source injected with page.evaluate(). It
 * rebuilds MASK_RULES from the data above (passed as the argument), walks every
 * text node AND form field value, applies the rules, and returns { ok } — false
 * if anything the mask must remove still survives, so the caller fails closed
 * and refuses to write the screenshot. Also strips OopsSec's floating CTF
 * widgets so they never appear in evidence.
 */
export const IN_PAGE_SCRUB = `(RULES_DATA) => {
  document
    .querySelectorAll("div.fixed.bottom-6.right-6, div.fixed.bottom-6.left-6, button.group.fixed, nextjs-portal, [data-nextjs-toast], [data-nextjs-dialog-overlay]")
    .forEach((el) => el.remove());
  const RULES = RULES_DATA.map(([src, flags, rep]) => [new RegExp(src, flags), rep]);
  const apply = (s) => RULES.reduce((acc, [re, rep]) => acc.replace(re, rep), s);
  const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  const nodes = [];
  while (walker.nextNode()) nodes.push(walker.currentNode);
  for (const n of nodes) {
    const t = apply(n.nodeValue);
    if (t !== n.nodeValue) n.nodeValue = t;
  }
  document.querySelectorAll("input, textarea").forEach((i) => {
    if (typeof i.value === "string") {
      const v = apply(i.value);
      if (v !== i.value) i.value = v;
    }
  });
  const hay = document.documentElement.innerText + " " +
    [...document.querySelectorAll("input, textarea")].map((i) => i.value || "").join(" ");
  const leak =
    /OSS\\{/.test(hay) ||
    /T1NTe[A-Za-z0-9+/]{4,}={0,2}/.test(hay) ||
    /hf_[A-Za-z0-9]/.test(hay) ||
    /eyJ[A-Za-z0-9._-]{10,}/.test(hay) ||
    /\\b\\d{1,3}(?:\\.\\d{1,3}){3}\\b/.test(hay) ||
    /::1\\b/.test(hay);
  return { ok: !leak, sample: leak ? hay.slice(0, 0) : "" };
}`;
