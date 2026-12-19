# RealSec Store

A **more secure** e-commerce application for modern web security training — a
from-scratch, secure port of the deliberately vulnerable
[**OSS OopsSec Store**](https://github.com/kOaDT/oss-oopssec-store), built with
[**Secure Vibe Coding OS**](https://github.com/harperaa/secure-vibe-coding-OS).

RealSec keeps the same storefront, features and copy as OopsSec, but rebuilds
the implementation so that each of OopsSec's 38 documented vulnerabilities is
either **refused by a security control** or the **vulnerable surface does not
exist**. The proof is public and reproducible on the in-app
[**Security Scorecard**](https://realsec.vercel.app/security/scorecard).

> **Colour convention:** **blue = RealSec** (the hardened app), **green =
> OopsSec** (the vulnerable reference). You'll see this throughout the scorecard.

> RealSec is itself a demo, not a real shop — no real orders, payments or
> fulfilment, and only seeded demo accounts and sample data. See
> [`/terms`](https://realsec.vercel.app/terms).

---

## The two projects, side by side

| | OSS OopsSec Store | RealSec Store |
|---|---|---|
| Purpose | Learn to **attack** — deliberately vulnerable | Learn to **defend** — the same store, hardened |
| Status | The valuable insecure reference | A more secure port |
| Repo | https://github.com/kOaDT/oss-oopssec-store | https://github.com/harperaa/RealSec |
| Brand colour | Green | Blue |

They complement each other: exploit a challenge on OopsSec, then open the same
challenge on RealSec's scorecard to see the attack stopped and **which control
stops it**. The OopsSec Store is an excellent training target — RealSec exists
to show the defensive other half, not to replace it.

---

## The Security Scorecard — the proof

[`/security/scorecard`](https://realsec.vercel.app/security/scorecard) lists all
**38** OopsSec challenges. For the executed rows it runs the real attack against
**both** stores' equivalent feature and shows, per cell:

- the exact **curl** request (generated from the request actually sent),
- the real **HTTP response** (status, headers, truncated body),
- a **screenshot** of the application UI where there is one,
- the **RealSec control** that refuses the attack, with the real source snippet,
- the **test script** that exercises it, and
- the **security event** RealSec's SIEM recorded (or an honest logging-gap note).

Evidence is committed, redacted and read-only: no flags, secrets, tokens,
cookies or local paths appear in any request, response, screenshot, caption or
alt text. The matrix is laid out **OopsSec-left (red) / RealSec-right (green)**,
with the same actor (rightful user vs attacker) aligned across the two columns.

The deviations between the two stores — every intentional difference and why it
is safe — are documented in
[`docs/parity/DEVIATIONS.md`](docs/parity/DEVIATIONS.md), and the feature- and
vulnerability-level mapping in [`docs/port-map.md`](docs/port-map.md).

---

## How this secure version was produced

RealSec was built with **Secure Vibe Coding OS**, a security-hardened Next.js 16
+ Convex + Clerk SaaS starter
([harperaa/secure-vibe-coding-OS](https://github.com/harperaa/secure-vibe-coding-OS)).
The process:

1. **Install the OS.** Start from Secure Vibe Coding OS, whose security backend
   (secret loading, CSRF, rate limiting, security headers, the security-event
   log and SIEM, server-side authorization helpers) ships always-on.
2. **Port the old site.** Rebuild the OopsSec Store's pages, catalogue and copy
   on top of the OS — UI and content ported, vulnerable implementation **not**.
   Each OopsSec feature maps to a RealSec route/file and a control in
   [`docs/port-map.md`](docs/port-map.md).
3. **Replace each vulnerability with a control.** Authentication and sessions
   move to Clerk (hashed passwords, lockout); authorization is checked
   server-side in Convex; inputs are validated and output escaped; secrets stay
   out of the client bundle; requests are CSRF-protected and rate-limited.
4. **Prove it.** The attack suite in [`scripts/attacks/`](scripts/attacks/) (43
   scripts) runs each documented OopsSec attack against the real equivalent on
   both stores; the capture tooling renders the redacted evidence that powers
   the scorecard.

"More secure" means measurably hardened against those 38 documented attacks, as
evidenced on the scorecard — **not** a guarantee. The software is provided
"as is".

---

## Run it locally

### RealSec

RealSec supports two secret modes (see
[`docs/security/README.md`](docs/security/README.md)); both run the same app.

```bash
git clone https://github.com/harperaa/RealSec.git
cd RealSec
npm install
cp .env.example .env.local   # fill in your own Clerk + Convex dev values
```

Required values are documented (without secrets) in
[`.env.example`](.env.example) — your own Clerk publishable/secret keys, Convex
deployment URL, and the generated `CSRF_SECRET` / `SESSION_SECRET` /
`SECURITY_LOG_KEY`. Then:

```bash
# Doppler mode (recommended): secrets come from Doppler
npm run convex:doppler      # start Convex (dev)
npm run dev:doppler         # start Next.js

# or legacy .env.local mode
npx convex dev
npm run dev
```

RealSec runs on `http://localhost:3000` (or `http://localhost:3210` for a
production build via `npm run build && npm run start -- -p 3210`). Sign in with
the seeded demo accounts shown on the login page — never with a real account.

### Run both, to practise attacks

To compare the vulnerable and hardened behaviour side by side, run the upstream
OopsSec Store locally as well, following **its own README**:

```bash
git clone https://github.com/kOaDT/oss-oopssec-store.git
# then start it per that repo's instructions, on a different port (e.g. 3211)
```

Attack your **own local copies only** — RealSec on one port, the OopsSec
reference on another, both bound to loopback.

> ⚠️ **Never deploy the OopsSec Store (or any vulnerable copy) to a public or
> shared network.** It is intentionally exploitable and is meant to run only on
> an isolated local machine. RealSec is the version built to be deployed.

### Reproduce the scorecard evidence

```bash
npm test                                   # runs scripts/*.test.mjs, incl. guards
node --test scripts/attacks/               # the 43 two-site attack scripts
```

Regenerating the committed screenshots additionally needs both stores running
locally and a Playwright browser; the capture entry point and its safety gates
are documented at the top of
[`scripts/parity/capture-scorecard-exploits.mjs`](scripts/parity/capture-scorecard-exploits.mjs).

---

## Post-quantum readiness

RealSec negotiates hybrid post-quantum key exchange (`X25519MLKEM768`) where the
platform supports it. Which links are hybrid, which are still classical and
vendor-dependent, and the plan, are in
[`docs/security/POST-QUANTUM.md`](docs/security/POST-QUANTUM.md).

---

## License

RealSec Store is released under the [MIT License](LICENSE). It is a derived work
of the MIT-licensed OopsSec Store; upstream's copyright notice is preserved
alongside RealSec's in [`LICENSE`](LICENSE). To report a security issue in
RealSec, use the repository's
[security advisories](https://github.com/harperaa/RealSec/security/advisories)
(see [`SECURITY.md`](SECURITY.md)) — please do not open a public issue.
