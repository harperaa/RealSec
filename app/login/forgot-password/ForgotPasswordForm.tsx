"use client";

import { useState, FormEvent } from "react";
import Link from "next/link";
import { useSignIn } from "@clerk/nextjs/legacy";
import { BUTTON_CLASS, INPUT_CLASS, LABEL_CLASS } from "../authShared";

const LINK_BLOCK_CLASS =
  "block text-center text-sm font-medium text-primary-600 hover:text-primary-500 dark:text-primary-400 dark:hover:text-primary-300";

// scorecard:start password-reset
/**
 * Password reset request via Clerk's `reset_password_email_code` flow. Clerk
 * generates a single-use random code, emails it and enforces its expiry; the
 * app never builds or stores a reset token. The confirmation is identical
 * whether or not the account exists (no enumeration, no timestamp echo).
 */
export default function ForgotPasswordForm() {
  const { isLoaded, signIn } = useSignIn();
  const [email, setEmail] = useState("");
  const [isLoading, setIsLoading] = useState(false);
  const [submitted, setSubmitted] = useState(false);

  const handleSubmit = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    if (!isLoaded || !signIn) return;
    setIsLoading(true);

    try {
      await signIn.create({ strategy: "reset_password_email_code", identifier: email });
    } catch {
      // Deliberately ignored: unknown and known emails get the same response.
    } finally {
      setIsLoading(false);
      setSubmitted(true);
    }
  };
  // scorecard:end password-reset

  if (submitted) {
    return (
      <div className="space-y-6">
        <div className="rounded-lg border border-green-200 bg-green-50 p-4 dark:border-green-800/50 dark:bg-green-900/20">
          <p className="text-sm text-green-800 dark:text-green-200">
            If an account with that email exists, a password reset code has
            been sent to your inbox.
          </p>
        </div>
        <div className="rounded-lg border border-amber-200 bg-amber-50 p-4 dark:border-amber-800/50 dark:bg-amber-900/20">
          <p className="text-xs text-amber-700 dark:text-amber-300">
            The code expires shortly and can be used once. Enter it on the next
            page together with your new password.
          </p>
        </div>
        <Link href="/login/reset-password" className={LINK_BLOCK_CLASS}>
          Enter reset code
        </Link>
        <Link href="/login" className={LINK_BLOCK_CLASS}>
          Back to login
        </Link>
      </div>
    );
  }

  return (
    <form onSubmit={handleSubmit} className="space-y-6">
      <p className="text-sm text-slate-700 dark:text-slate-300">
        Enter your email address and we&apos;ll send you a code to reset your
        password. Each emailed code works once and expires.
      </p>

      <div>
        <label htmlFor="email" className={LABEL_CLASS}>
          Email
        </label>
        <input
          id="email"
          type="email"
          value={email}
          onChange={(e) => setEmail(e.target.value)}
          required
          autoComplete="email"
          className={INPUT_CLASS}
          placeholder="your@email.com"
        />
      </div>

      <button type="submit" disabled={isLoading} className={BUTTON_CLASS}>
        {isLoading ? "Sending..." : "Send Reset Link"}
      </button>

      <Link href="/login" className={LINK_BLOCK_CLASS}>
        Back to login
      </Link>
    </form>
  );
}
