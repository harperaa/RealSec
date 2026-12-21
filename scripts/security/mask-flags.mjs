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

/**
 * Explicit secret marker. A capture step that has to SHOW that a real secret
 * exists (a cracked password, the JWT signing secret, a reset token, a forged
 * token, a gift-card or coupon code) wraps the value as ⟦value⟧. The real value
 * reaches the DOM, so the shot proves it was produced, and the scrub replaces
 * the whole marker with a visible mask before the picture is taken.
 */
export const SECRET_OPEN = "⟦";
export const SECRET_CLOSE = "⟧";
export const markSecret = (v) => `${SECRET_OPEN}${v}${SECRET_CLOSE}`;

/**
 * Secret VALUE classes that a format alone identifies (or that sit behind a
 * label). Shared by the screenshot scrub below AND the text redactor
 * (redact-evidence.mjs), so a value masked in a picture is masked in the
 * published curl/output/caption text too. [source, flags, replacement].
 */
export const SECRET_VALUE_RULES = [
  // Explicitly marked secrets (see markSecret) — the robust path: the capture
  // wraps a cracked password, the JWT signing secret, a reset/forged token or a
  // gift-card code shown in a panel as ⟦value⟧, so no format heuristic is needed.
  ["⟦[^⟧]*⟧", "g", "[secret redacted]"],
  // Canary/marker tokens planted in OopsSec's internal_secrets table (what a
  // UNION SQLi steals), e.g. CANARY-SQL-INJECTION-<hex>.
  ["\\bCANARY-[A-Za-z0-9_-]+", "g", "[canary redacted]"],
  // Gift-card codes (XXXX-XXXX-XXXX, both stores). The literal format
  // placeholder XXXX-XXXX-XXXX is kept; nothing else of this shape is public.
  ["\\b(?!X{4}-X{4}-X{4}\\b)[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}\\b", "g", "[gift-card code redacted]"],
  // Coupon codes behind a JSON label, e.g. "couponCode":"SUMMER50". A quoted
  // value only (so the `couponCode: COUPON` variable reference is untouched),
  // and the public single-use demo promo FLASHSALE is exempt (it is shown on the
  // checkout page and in the README — not a secret).
  ["(\"(?:coupon|couponCode)\"\\s*:\\s*\")(?!FLASHSALE\")[A-Za-z0-9_-]{3,}\"", "g", "$1[coupon redacted]\""],
  // Cracker output "<hash|token>:<plaintext>" (hashcat/john format). The left
  // side is an already-masked hash/jwt or a literal <token>/<hash> marker, so
  // this only ever fires on genuine crack output, never on prose.
  ["((?:\\[hash redacted\\]|\\[jwt redacted\\]|<token>|<hash>)):(?![\\[\\s])[^\\s\"']+", "g", "$1:[cracked value redacted]"],
  // A signing secret or a cracked password passed on a command line.
  ["(--secret[= ]+)(?![\\[$<])\\S+", "g", "$1[redacted]"],
  // Tool output that prints a recovered credential after an explicit marker,
  // e.g. "password found: sunshine" or "<- password found: sunshine". Requires
  // the exact phrase + the recovered token, so ordinary prose is never matched.
  ["(password found:\\s*)(?![\\[$<])[^\\s\"';]+", "gi", "$1[redacted]"],
  // Truncated hex / base64url token prefixes shown with an ellipsis (a partial
  // reset or forged token still narrows a guess, so it is masked too).
  ["\\b[a-f0-9]{6,31}…", "g", "[token redacted]…"],
  ["\\b[A-Za-z0-9_-]{16,}…", "g", "[token redacted]…"],
];

/** Regexes whose presence AFTER masking means a secret value survived. */
export const SECRET_VALUE_LEAKS = [
  "⟦",
  "\\bCANARY-[A-Za-z0-9]",
  "\\b(?!X{4}-X{4}-X{4}\\b)[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}\\b",
  "\\b[a-f0-9]{6,31}…",
];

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
  ...SECRET_VALUE_RULES,
  // Labelled credential values in a rendered request/response or tool panel.
  ["([\"']?\\b(?:password|newPassword|secret|jwtSecret|signingSecret|resetToken|token)[\"']?\\s*[:=]\\s*[\"']?)(?![\\[$<]|\\$\\{)[^\"'\\s,}&<…]{2,}", "g", "$1[redacted]"],
  // The demo-credentials box on the login pages (both stores) prints the public
  // demo password as "Password: <value>" in plain text. Redact the value so the
  // demo password is masked in committed evidence like every other secret. The
  // DOM scrub below masks the `<b>` value in the live page (the two sit in
  // separate text nodes there); this string rule covers any contiguous
  // "Password: value" (the innerText leak-check and the unit test). The login
  // form's own "Password" field label has no trailing colon+value, so it is
  // never matched.
  ["(\\bPassword:\\s*)(?!\\[|\\*)[^\\s<,;\"']{2,}", "g", "$1[demo password redacted]"],
  ["\\b\\d{1,3}(?:\\.\\d{1,3}){3}\\b", "g", "[ip redacted]"],
  ["::1\\b", "g", "[ip redacted]"],
  ["Mozilla\\/5\\.0[^\"\\\\<]*", "g", "[user-agent redacted]"],
  // Token/key-shaped values a product may render in its UI (e.g. OopsSec's
  // hardcoded demo live-stream ingest key, a gift-card code, a support token).
  ["\\blive_[A-Za-z0-9][A-Za-z0-9_-]{5,}", "g", "[key redacted]"],
  ["\\b(?:sk|pk|rk|api)_[A-Za-z0-9][A-Za-z0-9_-]{8,}", "g", "[key redacted]"],
  // Session-cookie values that can surface in a rendered devtools/cookie view.
  // (a `$UPPER_SNAKE` shell-variable placeholder such as authToken=$FORGED_JWT
  // in a rendered curl is not a value and stays readable)
  ["(authToken|__session|__client_uat|siem_session|_vercel_jwt)=(?!\\[|\\$[A-Z][A-Z0-9_]*(?![A-Za-z0-9_]))[^;\"'\\s<]+", "g", "$1=[cookie redacted]"],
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
    /::1\b/.test(str) ||
    SECRET_VALUE_LEAKS.some((src) => new RegExp(src).test(str))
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
export const IN_PAGE_SCRUB = `([RULES_DATA, LEAKS_DATA]) => {
  document
    .querySelectorAll("div.fixed.bottom-6.right-6, div.fixed.bottom-6.left-6, button.group.fixed, nextjs-portal, [data-nextjs-toast], [data-nextjs-dialog-overlay]")
    .forEach((el) => el.remove());
  // Demo-credentials box (both login pages): "Password: <b>VALUE</b>". The label
  // and the value sit in separate nodes, so mask the bold value element directly
  // (no need to hardcode the demo password here). The email value is left as is
  // (demo emails are allowed identities).
  const isPwLabel = (el) => {
    const prev = el.previousSibling;
    const label = prev && prev.nodeType === 3 ? (prev.nodeValue || "") : "";
    return /password\\s*:\\s*$/i.test(label);
  };
  document.querySelectorAll("b, strong").forEach((el) => {
    if (isPwLabel(el) && !/redacted/i.test(el.textContent || "")) el.textContent = "[demo password redacted]";
  });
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
  const demoPwLeak = [...document.querySelectorAll("b, strong")].some(
    (el) => isPwLabel(el) && !/redacted/i.test(el.textContent || ""),
  );
  const leak =
    /OSS\\{/.test(hay) ||
    /T1NTe[A-Za-z0-9+/]{4,}={0,2}/.test(hay) ||
    /hf_[A-Za-z0-9]/.test(hay) ||
    /eyJ[A-Za-z0-9._-]{10,}/.test(hay) ||
    /\\b\\d{1,3}(?:\\.\\d{1,3}){3}\\b/.test(hay) ||
    /::1\\b/.test(hay) ||
    demoPwLeak ||
    (LEAKS_DATA || []).some((src) => new RegExp(src).test(hay));
  return { ok: !leak, sample: leak ? hay.slice(0, 0) : "" };
}`;

/** The argument the capture passes to IN_PAGE_SCRUB (rules + leak checks). */
export const IN_PAGE_SCRUB_ARG = [MASK_RULES, SECRET_VALUE_LEAKS];
