import Link from "next/link";
import Header from "../components/Header";
import Footer from "../components/Footer";
import PageHero from "../components/PageHero";
import {
  GITHUB_REPO,
  REALSEC_LICENSE_URL,
  REALSEC_REPO,
  REALSEC_SECURITY_URL,
  SECURE_VIBE_OS_URL,
} from "@/lib/config";

export const metadata = {
  title: "Terms of Service — RealSec Store",
  description:
    "RealSec Store is a more secure e-commerce demo for web security training. How it relates to the deliberately insecure OopsSec Store, acceptable use, and the MIT license.",
};

const LINK =
  "font-medium text-primary-600 underline-offset-2 hover:underline dark:text-primary-400";
const CARD =
  "rounded-2xl border border-slate-200 bg-slate-50 p-8 dark:border-slate-800 dark:bg-slate-800/50";
const H2 = "mb-6 text-2xl font-bold text-slate-900 dark:text-slate-100";
const PROSE = "space-y-4 text-slate-700 dark:text-slate-300";

export default function Terms() {
  return (
    <div className="flex min-h-screen flex-col bg-white dark:bg-slate-900">
      <Header />
      <main className="flex-1">
        <PageHero
          title="Terms of Service"
          subtitle="What RealSec Store is, how to use it, and the license it ships under"
        />

        <section className="container mx-auto px-4 py-16">
          <div className="mx-auto max-w-4xl space-y-12">
            <p className="text-sm text-slate-500 dark:text-slate-400">
              Plain-language terms for a demo site. This is not legal advice and
              creates no formal agreement.
            </p>

            {/* What it is */}
            <div className={CARD}>
              <h2 className={H2}>What this is</h2>
              <div className={PROSE}>
                <p className="leading-relaxed">
                  RealSec Store is a <strong>more secure</strong> e-commerce
                  application built for modern web security training and
                  education. It is a demonstration, not a real shop: there are no
                  real orders, payments or fulfilment, and it runs on seeded demo
                  accounts and sample data only.
                </p>
                <p className="leading-relaxed">
                  Please do not enter real personal information or real payment
                  details anywhere on this site. Use the provided demo accounts.
                </p>
              </div>
            </div>

            {/* The insecure reference */}
            <div className={CARD}>
              <h2 className={H2}>The insecure reference it is ported from</h2>
              <div className={PROSE}>
                <p className="leading-relaxed">
                  RealSec is a secure port of the{" "}
                  <a
                    href={GITHUB_REPO}
                    target="_blank"
                    rel="noopener noreferrer"
                    className={LINK}
                  >
                    OSS OopsSec Store
                  </a>
                  , an excellent, deliberately vulnerable training project built
                  for learning how to <em>attack</em> web applications. The two
                  complement each other: you learn an attack against OopsSec,
                  then see here how the same attack is stopped and which control
                  stops it.
                </p>
                <p className="leading-relaxed">
                  They share the same storefront and features. The difference is
                  the security posture: on RealSec each of the 38 OopsSec
                  challenges is either refused by a control or the vulnerable
                  surface does not exist. The evidence — the exact requests,
                  responses and the control that stops each attack — is published
                  on the{" "}
                  <Link href="/security/scorecard" className={LINK}>
                    Security Scorecard
                  </Link>
                  . Blue is RealSec; green is the OopsSec reference. RealSec is
                  built with{" "}
                  <a
                    href={SECURE_VIBE_OS_URL}
                    target="_blank"
                    rel="noopener noreferrer"
                    className={LINK}
                  >
                    Secure Vibe Coding OS
                  </a>
                  .
                </p>
              </div>
            </div>

            {/* Features */}
            <div className={CARD}>
              <h2 className={H2}>What it does</h2>
              <div className={PROSE}>
                <p className="leading-relaxed">Store features (demo):</p>
                <ul className="ml-6 list-disc space-y-2">
                  <li>Product catalogue, cart and a simulated checkout</li>
                  <li>Accounts and sign-in, with seeded demo users</li>
                  <li>Support pages and an AI assistant</li>
                  <li>An admin panel and a partner-API marketing page</li>
                </ul>
                <p className="leading-relaxed">
                  Security features and controls (as implemented and evidenced on
                  the scorecard):
                </p>
                <ul className="ml-6 list-disc space-y-2">
                  <li>
                    Authentication and session handling through Clerk (hashed
                    passwords, lockout), with authorization checked server-side
                  </li>
                  <li>CSRF protection, rate limiting and security headers</li>
                  <li>
                    Input validation and output escaping against injection and
                    XSS
                  </li>
                  <li>Secret handling that keeps credentials out of the app bundle</li>
                  <li>
                    Security event logging viewable in the in-app SIEM / security
                    dashboard
                  </li>
                </ul>
                <p className="leading-relaxed">
                  &quot;More secure&quot; means measurably hardened against the 38
                  documented OopsSec attacks, as shown on the scorecard — not a
                  guarantee. The software is provided &quot;as is&quot;, without
                  warranties of any kind.
                </p>
              </div>
            </div>

            {/* Acceptable use */}
            <div className="rounded-2xl border border-amber-200 bg-amber-50 p-8 dark:border-amber-800/50 dark:bg-amber-900/20">
              <h2 className={H2}>Acceptable use</h2>
              <div className={PROSE}>
                <p className="leading-relaxed">
                  This public demo is <strong>not</strong> an open pentest target.
                  Please do not run automated scanners, exploit attempts or
                  denial-of-service traffic against the hosted site.
                </p>
                <p className="leading-relaxed">
                  To practise attacks, run both stores locally from the source.
                  Clone the{" "}
                  <a
                    href={REALSEC_REPO}
                    target="_blank"
                    rel="noopener noreferrer"
                    className={LINK}
                  >
                    RealSec repository
                  </a>{" "}
                  and the{" "}
                  <a
                    href={GITHUB_REPO}
                    target="_blank"
                    rel="noopener noreferrer"
                    className={LINK}
                  >
                    OopsSec reference
                  </a>
                  , and attack your own local copies — where you can compare the
                  vulnerable and the hardened behaviour side by side.
                </p>
              </div>
            </div>

            {/* Reporting */}
            <div className={CARD}>
              <h2 className={H2}>Reporting a security issue</h2>
              <div className={PROSE}>
                <p className="leading-relaxed">
                  If you find a security issue in RealSec itself, please report it
                  privately through GitHub rather than opening a public issue. Use
                  the repository&apos;s{" "}
                  <a
                    href={REALSEC_SECURITY_URL}
                    target="_blank"
                    rel="noopener noreferrer"
                    className={LINK}
                  >
                    security advisories
                  </a>{" "}
                  (&quot;Report a vulnerability&quot;), as described in the
                  repository&apos;s <code>SECURITY.md</code>.
                </p>
              </div>
            </div>

            {/* License + attribution */}
            <div className={CARD}>
              <h2 className={H2}>Attribution and license</h2>
              <div className={PROSE}>
                <p className="leading-relaxed">
                  RealSec Store is released under the MIT License and is a derived
                  work of the{" "}
                  <a
                    href={GITHUB_REPO}
                    target="_blank"
                    rel="noopener noreferrer"
                    className={LINK}
                  >
                    OopsSec Store
                  </a>
                  , which is also MIT-licensed. Upstream&apos;s copyright notice is
                  preserved alongside RealSec&apos;s in the license file. The MIT
                  License lets you use, copy, modify, redistribute and sell the
                  code, commercial training included, as long as the copyright
                  notices and license text stay with every copy.
                </p>
                <p className="leading-relaxed">
                  <a
                    href={REALSEC_LICENSE_URL}
                    target="_blank"
                    rel="noopener noreferrer"
                    className={LINK}
                  >
                    Read the full license
                  </a>
                </p>
              </div>
            </div>
          </div>
        </section>
      </main>
      <Footer />
    </div>
  );
}
