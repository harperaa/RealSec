import type { Metadata } from "next";
import Header from "../../components/Header";
import Footer from "../../components/Footer";
import data from "@/docs/security/scorecard-data.json";

/**
 * Public Security Scorecard.
 *
 * One row per OopsSec challenge: the exploit that works against the vulnerable
 * OopsSec reference copy (run locally, localhost-only, NEVER deployed) and the
 * result of the identical probe against RealSec. This page reads ONLY the
 * committed, redacted data file (docs/security/scorecard-data.json) generated
 * by scripts/security/build-scorecard-data.mjs — it never calls or links to the
 * OopsSec copy, and every flag, credential, hash and secret was redacted at
 * generation time. All evidence is rendered as React text (auto-escaped) with
 * no raw-HTML injection sink anywhere, so a payload in the evidence is inert.
 */

export const metadata: Metadata = {
  title: "Security Scorecard",
  description:
    "The 38 OopsSec Store challenges, each exploited against a local vulnerable reference copy and blocked on RealSec. Redacted, read-only evidence.",
};

type Challenge = (typeof data.challenges)[number];

const OSS_LABEL_STYLE: Record<string, string> = {
  Exploited: "border-red-500/40 bg-red-500/10 text-red-300",
  Inspection: "border-amber-500/40 bg-amber-500/10 text-amber-300",
  "Writeup-only": "border-slate-500/40 bg-slate-500/10 text-slate-300",
};

const RS_LABEL_STYLE =
  "border-emerald-500/40 bg-emerald-500/10 text-emerald-300";

function Badge({ text, className }: { text: string; className: string }) {
  return (
    <span
      className={`rounded border px-1.5 py-0.5 text-[10px] font-semibold tracking-wide uppercase ${className}`}
    >
      {text}
    </span>
  );
}

function Row({ c }: { c: Challenge }) {
  return (
    <details className="group border-b border-slate-800/70">
      <summary className="flex cursor-pointer list-none flex-wrap items-center gap-x-3 gap-y-2 px-2 py-3 hover:bg-slate-800/30">
        <span className="w-8 shrink-0 text-right text-xs text-slate-500">
          #{c.n}
        </span>
        <span className="min-w-0 flex-1 text-sm text-slate-200">{c.name}</span>
        <span className="hidden text-xs text-slate-500 sm:inline">
          {c.category}
        </span>
        <Badge
          text={`OopsSec: ${c.ossLabel}`}
          className={
            OSS_LABEL_STYLE[c.ossLabel] ?? OSS_LABEL_STYLE["Writeup-only"]
          }
        />
        <Badge text={`RealSec: ${c.rsResult}`} className={RS_LABEL_STYLE} />
        <span className="text-xs text-slate-600 transition-transform group-open:rotate-90">
          ▶
        </span>
      </summary>

      <div className="space-y-3 px-2 pb-5 pl-10 text-xs">
        <div className="sm:hidden">
          <span className="text-slate-500">Category: </span>
          <span className="text-slate-400">{c.category}</span>
        </div>

        <div className="rounded border border-red-500/20 bg-red-500/5 p-3">
          <div className="mb-1 font-semibold text-red-300">
            OopsSec — local vulnerable reference copy (never deployed) ·{" "}
            {c.ossLabel}
          </div>
          <p className="break-words text-slate-300">{c.ossProof}</p>
          {c.shots ? (
            // eslint-disable-next-line @next/next/no-img-element -- static same-origin evidence JPEG, no optimization needed
            <img
              src={c.shots.oopssec}
              alt={`OopsSec evidence for challenge #${c.n}`}
              loading="lazy"
              decoding="async"
              className="mt-2 w-full rounded border border-red-500/20"
            />
          ) : null}
        </div>

        <div className="rounded border border-emerald-500/20 bg-emerald-500/5 p-3">
          <div className="mb-1 font-semibold text-emerald-300">
            RealSec · {c.rsResult}
          </div>
          <p className="break-words text-slate-300">{c.rsProof}</p>
          {c.shots ? (
            // eslint-disable-next-line @next/next/no-img-element -- static same-origin evidence JPEG, no optimization needed
            <img
              src={c.shots.realsec}
              alt={`RealSec evidence for challenge #${c.n}`}
              loading="lazy"
              decoding="async"
              className="mt-2 w-full rounded border border-emerald-500/20"
            />
          ) : null}
        </div>

        {c.shotNote ? (
          <p className="text-[11px] text-slate-500 italic">{c.shotNote}</p>
        ) : null}

        <div className="text-slate-400">
          <span className="text-slate-500">RealSec control: </span>
          {c.control}
        </div>
        <div className="text-slate-500">
          <span>Verified by </span>
          <code className="text-cyan-400">{c.test}</code>
          <span> · </span>
          <a
            href={c.writeup}
            target="_blank"
            rel="noopener noreferrer"
            className="text-cyan-400 hover:text-cyan-300"
          >
            challenge writeup ↗
          </a>
        </div>
      </div>
    </details>
  );
}

function Tile({ value, label }: { value: string | number; label: string }) {
  return (
    <div className="rounded-lg border border-slate-700/60 bg-[#111827] px-4 py-3">
      <div className="text-2xl font-bold text-cyan-400">{value}</div>
      <div className="text-xs text-slate-500">{label}</div>
    </div>
  );
}

export default function SecurityScorecardPage() {
  const { capturedAt, coverage, challenges, note } = data;

  return (
    <div className="flex min-h-screen flex-col bg-white dark:bg-slate-900">
      <Header />
      <main className="flex-1 bg-[#0a0e17] text-slate-200">
        <div className="container mx-auto max-w-5xl px-4 py-12 font-mono">
          <h1 className="text-2xl font-bold text-cyan-400">
            Security Scorecard
          </h1>
          <p className="mt-3 max-w-3xl text-sm leading-relaxed text-slate-400">
            Each row is one challenge from the deliberately-vulnerable OopsSec
            Store. The <span className="text-red-300">OopsSec</span> column is
            the exploit run against a local, localhost-only copy of the
            vulnerable app that is never deployed; the{" "}
            <span className="text-emerald-300">RealSec</span> column is the
            identical probe against this app. Expand any row for the captured
            output from both sides.
          </p>
          <p className="mt-3 max-w-3xl text-xs leading-relaxed text-slate-500">
            {note}
          </p>

          <div className="mt-6 grid grid-cols-2 gap-3 sm:grid-cols-4">
            <Tile value={coverage.total} label="challenges" />
            <Tile value={coverage.executed} label="two-site scripts executed" />
            <Tile value={coverage.writeup} label="writeup-backed" />
            <Tile value={capturedAt} label="captured" />
          </div>

          <div className="mt-6 flex flex-wrap gap-2 text-[10px]">
            <Badge text="OopsSec: Exploited" className={OSS_LABEL_STYLE.Exploited} />
            <Badge
              text="OopsSec: Inspection"
              className={OSS_LABEL_STYLE.Inspection}
            />
            <Badge
              text="OopsSec: Writeup-only"
              className={OSS_LABEL_STYLE["Writeup-only"]}
            />
            <Badge text="RealSec: Blocked / Not present / Controlled" className={RS_LABEL_STYLE} />
          </div>

          <div className="mt-8 rounded-lg border border-slate-800 bg-[#0d1220]">
            {challenges.map((c) => (
              <Row key={c.n} c={c} />
            ))}
          </div>

          <p className="mt-6 text-xs leading-relaxed text-slate-600">
            Flags, demo passwords, hashes, tokens and secrets are redacted in
            this data at generation time; the unredacted evidence lives only in
            the repository under <code>docs/security/</code> and is never served
            by RealSec.
          </p>
        </div>
      </main>
      <Footer />
    </div>
  );
}
