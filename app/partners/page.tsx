import Link from "next/link";
import Header from "../components/Header";
import Footer from "../components/Footer";

/**
 * Partner API — RealSec's port-and-strip of the OopsSec `/partners` page.
 *
 * OopsSec kept this as a public marketing page but wired it to a genuinely
 * vulnerable partner API: it published the RSA public key at
 * `/.well-known/partner-signing-key.pem`, its verifier also accepted `HS256`
 * keyed off that public key (algorithm confusion), it authorized solely on the
 * token's `sub` claim (BOLA, leaking another supplier's orders and a flag), and
 * it minted sandbox tokens with no auth. See
 * scripts/attacks/33-jwt-algorithm-confusion.test.mjs.
 *
 * RealSec keeps the page's path and marketing look and ships a hardened
 * equivalent of the API: GET /api/partner/orders authenticates with an opaque
 * hashed bearer key (convex/partners.ts) — no JWT, so no RS256→HS256 algorithm
 * confusion; the partner is the key's own stored supplierId, never a request
 * value, so no BOLA. There is no published key material, no JWKS/PEM links, no
 * anonymous sandbox-token minting, and no partner directory (which leaked real
 * partner IDs). Keys are issued to approved suppliers out of band (admin-only
 * partners.issueKey), so the page keeps a contact-our-team panel rather than a
 * public "generate a token" button. This page is marketing copy only; it
 * exposes no data.
 */

export const metadata = {
  title: "Partner API — RealSec Store",
  description:
    "Integrate your supply chain with RealSec Store. Pull purchase orders, track fulfilment and verify signed webhooks from a documented, access-controlled REST API.",
};

const CAPABILITIES = [
  {
    title: "Purchase orders on tap",
    body: "Every PO we raise with you, with totals, payment terms and buyer notes, available the moment procurement signs it off.",
  },
  {
    title: "Scoped, per-partner access",
    body: "Credentials are issued to your organisation and are scoped to your own data. You only ever see the orders that belong to you.",
  },
  {
    title: "Signed webhooks",
    body: "We push order events to your endpoint and sign every callback, so your systems can prove the payload came from us.",
  },
];

function SectionHeading({
  eyebrow,
  title,
  children,
}: {
  eyebrow: string;
  title: string;
  children?: React.ReactNode;
}) {
  return (
    <div className="mb-8 max-w-3xl">
      <p className="mb-2 text-sm font-semibold uppercase tracking-wide text-primary-600 dark:text-primary-400">
        {eyebrow}
      </p>
      <h2 className="text-3xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
        {title}
      </h2>
      {children && (
        <div className="mt-4 space-y-4 leading-relaxed text-slate-600 dark:text-slate-400">
          {children}
        </div>
      )}
    </div>
  );
}

export default function PartnersPage() {
  return (
    <div className="flex min-h-screen flex-col bg-white dark:bg-slate-900">
      <Header />
      <main className="flex-1">
        <section className="border-b border-slate-200 bg-gradient-to-br from-primary-500 via-primary-600 to-secondary-600 dark:border-slate-800">
          <div className="container mx-auto px-4 py-20 text-center text-white">
            <p className="mb-3 text-sm font-semibold uppercase tracking-wide text-white/80">
              For suppliers
            </p>
            <h1 className="text-4xl font-bold tracking-tight md:text-5xl">
              Partner API
            </h1>
            <p className="mx-auto mt-4 max-w-2xl text-lg text-white/90">
              Wholesale, wired in. Sync purchase orders straight into your ERP and
              reconcile fulfilment without a spreadsheet in sight.
            </p>
          </div>
        </section>

        <section className="container mx-auto px-4 py-16">
          <div className="grid gap-6 md:grid-cols-3">
            {CAPABILITIES.map((c) => (
              <div
                key={c.title}
                className="rounded-2xl border border-slate-200 bg-white p-6 shadow-sm dark:border-slate-700 dark:bg-slate-800"
              >
                <h3 className="text-lg font-semibold text-slate-900 dark:text-slate-100">
                  {c.title}
                </h3>
                <p className="mt-3 leading-relaxed text-slate-600 dark:text-slate-400">
                  {c.body}
                </p>
              </div>
            ))}
          </div>
        </section>

        <section className="border-y border-slate-200 bg-slate-50 dark:border-slate-800 dark:bg-slate-800/40">
          <div className="container mx-auto px-4 py-16">
            <SectionHeading eyebrow="Authentication" title="Access-controlled by design">
              <p>
                Production credentials are issued to your organisation after
                onboarding. Every request is authenticated and authorised against
                the partner the credentials belong to — never against a value in
                the request — so a partner can only ever read its own purchase
                orders. Tokens are short-lived, scoped to read access, and signed
                with a vetted library using a single approved algorithm.
              </p>
              <p>
                We do not publish signing keys, offer anonymous sandbox tokens, or
                list other partners&apos; identifiers. Commercially sensitive
                fields (landed costs, margins, contract terms) are never returned
                through this API.
              </p>
            </SectionHeading>

            <div className="rounded-2xl border border-slate-200 bg-white p-6 dark:border-slate-700 dark:bg-slate-900">
              <h3 className="text-lg font-semibold text-slate-900 dark:text-slate-100">
                Getting partner access
              </h3>
              <p className="mt-3 leading-relaxed text-slate-600 dark:text-slate-400">
                Partner onboarding, sandbox access and API reference are shared
                with approved suppliers after a short review — contact support for
                details. We&apos;ll verify your organisation and issue scoped
                credentials bound to your account.
              </p>
              <Link
                href="/contact"
                className="mt-5 inline-flex items-center rounded-lg bg-primary-600 px-4 py-2 text-sm font-semibold text-white transition-colors hover:bg-primary-700"
              >
                Talk to our partnerships team
              </Link>
            </div>
          </div>
        </section>
      </main>
      <Footer />
    </div>
  );
}
