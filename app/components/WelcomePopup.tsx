"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import Link from "next/link";
import { GITHUB_REPO, REALSEC_REPO, SECURE_VIBE_OS_URL } from "@/lib/config";

/**
 * First-visit purpose walkthrough. Explains what RealSec is, credits the
 * deliberately-vulnerable OSS OopsSec Store it is a secure port of, and shows
 * how the two complement and differ. NOT a feature tour — it only states
 * purpose and points at the Security Scorecard + source as proof.
 *
 * Privacy: dismissal is remembered in localStorage ONLY (no cookies, no
 * tracking, no PII). CSP-safe: no inline scripts and no raw-HTML injection
 * sink — all links are real React/Next elements.
 *
 * Reopen: any element can dispatch `window` CustomEvent "realsec:open-welcome"
 * (see AboutSiteButton in the footer).
 */

const STORAGE_KEY = "realsec_welcome_dismissed";
const OPEN_EVENT = "realsec:open-welcome";

const EXTERNAL_LINK_CLASS =
  "font-medium text-primary-600 underline decoration-primary-300 underline-offset-2 transition-colors hover:text-primary-700 dark:text-primary-400 dark:hover:text-primary-300";

type Step = {
  title: string;
  body: React.ReactNode;
};

const STEPS: Step[] = [
  {
    title: "Welcome to RealSec",
    body: (
      <p>
        RealSec is a <strong>more secure e-commerce storefront</strong>, built
        for modern web-security education on{" "}
        <a
          href={SECURE_VIBE_OS_URL}
          target="_blank"
          rel="noopener noreferrer"
          className={EXTERNAL_LINK_CLASS}
        >
          Secure Vibe Coding OS
        </a>
        . It is a teaching demo, not a real shop — nothing here ships and no
        payment is ever taken.
      </p>
    ),
  },
  {
    title: "The insecure reference",
    body: (
      <p>
        RealSec is a secure rebuild of the{" "}
        <a
          href={GITHUB_REPO}
          target="_blank"
          rel="noopener noreferrer"
          className={EXTERNAL_LINK_CLASS}
        >
          OSS OopsSec Store
        </a>{" "}
        — a valuable, deliberately-vulnerable reference project. We credit it
        openly: studying a flaw next to its fix is one of the best ways to learn
        web security.
      </p>
    ),
  },
  {
    title: "How they complement each other",
    body: (
      <p>
        The two apps rebuild the <em>same storefront and features</em> — the
        reference leaves the classic flaws in; RealSec closes them. Put them
        side by side and you can see exactly what each control changes, feature
        by feature.
      </p>
    ),
  },
  {
    title: "How they differ",
    body: (
      <p>
        Throughout the evidence,{" "}
        <span className="font-semibold text-primary-600 dark:text-primary-400">
          blue is RealSec
        </span>{" "}
        (this app) and{" "}
        <span className="font-semibold text-emerald-600 dark:text-emerald-400">
          green is OopsSec
        </span>{" "}
        (the reference). RealSec is deployed and built with Secure Vibe Coding
        OS; the vulnerable reference is only ever run locally and is never
        deployed publicly.
      </p>
    ),
  },
  {
    title: "Where to look",
    body: (
      <p>
        The{" "}
        <Link href="/security/scorecard" className={EXTERNAL_LINK_CLASS}>
          Security Scorecard
        </Link>{" "}
        shows the side-by-side proof: the same attack against the reference and
        against RealSec. The full source is on{" "}
        <a
          href={REALSEC_REPO}
          target="_blank"
          rel="noopener noreferrer"
          className={EXTERNAL_LINK_CLASS}
        >
          GitHub
        </a>
        .
      </p>
    ),
  },
];

const FOCUSABLE =
  'a[href], button:not([disabled]), [tabindex]:not([tabindex="-1"])';

export default function WelcomePopup() {
  const [open, setOpen] = useState(false);
  const [step, setStep] = useState(0);
  const dialogRef = useRef<HTMLDivElement>(null);
  const previouslyFocused = useRef<HTMLElement | null>(null);

  const close = useCallback(() => {
    try {
      localStorage.setItem(STORAGE_KEY, "1");
    } catch {
      // localStorage unavailable (private mode / disabled) — still close.
    }
    setOpen(false);
  }, []);

  const openPopup = useCallback(() => {
    setStep(0);
    setOpen(true);
  }, []);

  // First-visit check runs only in the browser, after mount, to avoid any
  // hydration mismatch (the server renders nothing).
  useEffect(() => {
    let dismissed = false;
    try {
      dismissed = localStorage.getItem(STORAGE_KEY) === "1";
    } catch {
      dismissed = false;
    }
    if (!dismissed) openPopup();
  }, [openPopup]);

  // Listen for an explicit reopen request from anywhere on the page.
  useEffect(() => {
    window.addEventListener(OPEN_EVENT, openPopup);
    return () => window.removeEventListener(OPEN_EVENT, openPopup);
  }, [openPopup]);

  // Focus management, Esc, scroll lock, focus trap — only while open.
  useEffect(() => {
    if (!open) return;
    previouslyFocused.current = document.activeElement as HTMLElement | null;

    const node = dialogRef.current;
    node?.focus();

    const prevOverflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";

    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        close();
        return;
      }
      if (e.key !== "Tab" || !node) return;
      const focusables = Array.from(
        node.querySelectorAll<HTMLElement>(FOCUSABLE),
      ).filter((el) => el.offsetParent !== null || el === document.activeElement);
      if (focusables.length === 0) {
        e.preventDefault();
        node.focus();
        return;
      }
      const first = focusables[0];
      const last = focusables[focusables.length - 1];
      const active = document.activeElement;
      if (e.shiftKey && (active === first || active === node)) {
        e.preventDefault();
        last.focus();
      } else if (!e.shiftKey && active === last) {
        e.preventDefault();
        first.focus();
      }
    };

    document.addEventListener("keydown", onKeyDown);
    return () => {
      document.removeEventListener("keydown", onKeyDown);
      document.body.style.overflow = prevOverflow;
      previouslyFocused.current?.focus?.();
    };
  }, [open, close]);

  if (!open) return null;

  const isLast = step === STEPS.length - 1;
  const current = STEPS[step];

  return (
    <div
      className="fixed inset-0 z-[100] flex items-start justify-center overflow-y-auto bg-slate-900/60 p-4 pt-[6vh] backdrop-blur-sm motion-safe:animate-in motion-safe:fade-in"
      onMouseDown={(e) => {
        // Click on the backdrop (not the dialog) dismisses.
        if (e.target === e.currentTarget) close();
      }}
    >
      <div
        ref={dialogRef}
        role="dialog"
        aria-modal="true"
        aria-labelledby="welcome-popup-title"
        aria-describedby="welcome-popup-body"
        tabIndex={-1}
        className="relative w-full max-w-lg rounded-2xl border border-primary-200 bg-white shadow-xl outline-none dark:border-primary-900 dark:bg-slate-900 motion-safe:animate-in motion-safe:zoom-in-95"
      >
        {/* Blue brand header */}
        <div className="flex items-start justify-between gap-4 rounded-t-2xl bg-gradient-to-r from-primary-600 to-secondary-600 px-6 py-5">
          <div>
            <p className="text-xs font-semibold uppercase tracking-wide text-primary-100">
              About this site
            </p>
            <h2
              id="welcome-popup-title"
              className="mt-1 text-xl font-bold text-white"
            >
              {current.title}
            </h2>
          </div>
          <button
            type="button"
            onClick={close}
            aria-label="Close"
            className="-mr-1 -mt-1 rounded-full p-1.5 text-primary-100 transition-colors hover:bg-white/15 hover:text-white focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-white"
          >
            <svg
              className="h-5 w-5"
              viewBox="0 0 20 20"
              fill="none"
              stroke="currentColor"
              strokeWidth="2"
              aria-hidden="true"
            >
              <path
                strokeLinecap="round"
                strokeLinejoin="round"
                d="M5 5l10 10M15 5L5 15"
              />
            </svg>
          </button>
        </div>

        {/* Body */}
        <div
          id="welcome-popup-body"
          className="px-6 py-5 text-sm leading-relaxed text-slate-700 dark:text-slate-300"
        >
          {current.body}
        </div>

        {/* Footer: progress dots + controls */}
        <div className="flex items-center justify-between gap-4 border-t border-slate-200 px-6 py-4 dark:border-slate-800">
          <div className="flex items-center gap-1.5" aria-hidden="true">
            {STEPS.map((_, i) => (
              <span
                key={i}
                className={`h-2 rounded-full transition-all ${
                  i === step
                    ? "w-6 bg-primary-600 dark:bg-primary-400"
                    : "w-2 bg-slate-300 dark:bg-slate-700"
                }`}
              />
            ))}
          </div>
          <p className="sr-only" aria-live="polite">
            Step {step + 1} of {STEPS.length}
          </p>
          <div className="flex items-center gap-2">
            {step > 0 && (
              <button
                type="button"
                onClick={() => setStep((s) => Math.max(0, s - 1))}
                className="rounded-lg px-3 py-2 text-sm font-medium text-slate-600 transition-colors hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800"
              >
                Back
              </button>
            )}
            {isLast ? (
              <button
                type="button"
                onClick={close}
                className="rounded-lg bg-primary-600 px-4 py-2 text-sm font-semibold text-white transition-colors hover:bg-primary-700 focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-600"
              >
                Got it
              </button>
            ) : (
              <button
                type="button"
                onClick={() => setStep((s) => Math.min(STEPS.length - 1, s + 1))}
                className="rounded-lg bg-primary-600 px-4 py-2 text-sm font-semibold text-white transition-colors hover:bg-primary-700 focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-600"
              >
                Next
              </button>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
