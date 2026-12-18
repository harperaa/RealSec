# Leak hunt, 2026-12-17

Goal: confirm that nothing that must not ship does ship: OopsSec CTF flags,
secrets or keys, internal URLs, or stack traces in error responses.

## How

- `scripts/security/leak-hunt.mjs` (committed, runs in CI): pattern scan of
  `app/ components/ convex/ hooks/ lib/ packages/secure-vibe-runtime/src public/
  scripts/ templates/ docs/` and the production build (`.next/server`,
  `.next/static`), 1,476 text files. Under `doppler run` it also checks for the
  literal **value** of every non-public variable whose name looks secret (6 at
  run time, among them `CLERK_SECRET_KEY`, `CLERK_WEBHOOK_SECRET`,
  `CSRF_SECRET`, `SESSION_SECRET` and `SECURITY_LOG_KEY`) in all of those files
  and in live responses. Values are never printed.
- `--http` against a production build (`next start` on localhost) sends
  malformed requests (NUL and invalid-UTF-8 query strings, a broken JSON body,
  a wrong-shape body, an unknown API route) and checks the responses for stack
  traces, module paths and secret values.
- Semgrep `p/secrets` over the 180 files this branch adds or changes.
- `detect-secrets` (the repo's pre-commit/CI secrets tool) is not installed on
  this machine and was not installed; CI's `secrets` job runs it on every push.

## Results

| Check | Result |
|---|---|
| `OSS{` flag strings in source, build output, docs, parity screenshots | **none** |
| Secret values in source, build output, docs, HTTP responses | **none** (6 values checked) |
| Credential-shaped strings | only the OS template's synthetic test fixtures (`dp.st.test-only-not-a-real-token`, a generated PEM, a dummy JWT) in `scripts/*.test.mjs` |
| Internal URLs in app code | `app/api/ai-assistant/llm.ts`: server-only default LLM endpoint (local Ollama) used when none is configured; fixed, not user-controlled. `convex/seedSecurityEvents.ts`: OS template sample data. Others are dev tooling, docs and Next.js internals. |
| Stack traces in production error responses | **none** |
| Semgrep `p/secrets` (180 branch files) | **0 findings** |
| Attack suite against the production build | 105 / 105 pass |

Observation (not a leak, OS dev-server behaviour): the **dev** server's 404
page carries framework module paths in its RSC payload. Production does not;
nothing to fix in RealSec.

## detect-secrets baseline (`.secrets.baseline`)

The CI `secrets` job runs `detect-secrets-hook` over every tracked file. Four
RealSec additions trip its heuristics but are **not secrets**, so they are
recorded in the baseline (none is a live credential):

| Location | Flagged as | Why it is not a secret |
|---|---|---|
| `app/login/authShared.ts` | Secret Keyword | `iloveduck` — the **public demo password** for the `alice@example.com` demo account, shown in the login demo box (dev only, `NEXT_PUBLIC_SHOW_DEMO_CREDENTIALS`). Intentionally public. |
| `scripts/attacks/28-insecure-password-reset.test.mjs` | Secret Keyword | `pwned123` — an obviously-fake password in an attack-test request body. |
| `convex/giftCards.ts` | Base64 High Entropy String | `CODE_ALPHABET` — a 32-char base32 alphabet (no secret; a character set for generating codes). |
| `.github/workflows/ci.yml` | Secret Keyword | the `DOPPLER_TOKEN == ''` workflow condition — a variable name in a guard, no value. |

## Fixed as part of this pass

- `.gitignore` now also ignores `*.key` and `secrets.json` (the
  `/scan-secrets` check; `.env*` was already covered). No tracked file matched.
