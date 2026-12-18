# Changes to pass back to Secure Vibe Coding OS

While securing RealSec's monitoring, the owner asked that any security-monitoring
improvements be sent back to the OS "for improvement and increased monitoring and
alerting." These changes were made in the OS runtime **source**
(`packages/secure-vibe-runtime/src/`, the upstream package) rather than in app
shims, so they can be published and adopted by every app built from the template.
They are validated by the package's own `node --test` suite, which CI runs.

> Scope note: this worktree only pushes to `harperaa/RealSec`. Publishing the
> package and opening the wiring PR against `secure-vibe-coding-OS` is a separate,
> owner-driven release (see `CLAUDE.md` → "Publishing secure-vibe-runtime"). This
> file records exactly what to upstream.

## 1. New reusable primitive: `logSecurityEventFromServer`

`packages/secure-vibe-runtime/src/securityLog.ts` (exported from the package root
and as `secure-vibe-runtime/securityLog`).

A single, `SECURITY_LOG_KEY`-gated, fail-soft helper any Next.js server route or
middleware can call to record a **blocked** request on the admin security
dashboard:

```ts
import { logSecurityEventFromServer } from "secure-vibe-runtime/securityLog";

logSecurityEventFromServer({
  eventType: "prompt_injection_attempt",
  severity: "high",
  metadata: { endpoint, ipAddress, errorMessage },
});
```

Before this, the Convex-client + key handshake was duplicated inline in both
`withCsrf.ts` and `withRateLimit.ts`. Both now call the shared helper, so there
is one place to maintain the logging path (and one place to add alerting later).

## 2. Multi-admin `ADMIN_EMAIL`

`convex/users.ts` `isAdminUser` now accepts a comma/space-separated `ADMIN_EMAIL`
(e.g. `owner@acme.dev,ops@acme.dev`) so a deployment can grant admin to more than
one account without a code change. A single address is unchanged. Recommended for
the template; the install/validation flow should allow a list.

## 3. Suggested OS follow-ups (not done here, flagged for the template)

- Have the template's example AI-assistant route log `prompt_injection_attempt`
  when its guard rejects a message, using `logSecurityEventFromServer`. RealSec
  does this today via a local app stand-in (`lib/serverSecurityLog.ts`) only
  because the published `secure-vibe-runtime@8.2.0` predates the new export; once
  the dependency is bumped, replace that module with a re-export of
  `secure-vibe-runtime/securityLog`.
- Consider logging other control-blocks where they can persist (origin blocks,
  input-validation rejections at the HTTP layer) through the same helper, and add
  an alerting hook (email/webhook) on `critical`/`high` events.

## Wiring at release

1. Publish `secure-vibe-runtime@<next>` (adds `securityLog` + the `./securityLog`
   export; refactors `withCsrf`/`withRateLimit`).
2. Bump the root dependency, delete `lib/serverSecurityLog.ts`, and import
   `logSecurityEventFromServer` from `secure-vibe-runtime/securityLog` in
   `app/api/ai-assistant/route.ts`.
