"use client";

import { useState, FormEvent } from "react";
import Link from "next/link";
import { useSignIn } from "@clerk/nextjs/legacy";
import { BUTTON_CLASS, INPUT_CLASS, LABEL_CLASS, clerkMessage } from "../authShared";

const LINK_BLOCK_CLASS =
  "block text-center text-sm font-medium text-primary-600 hover:text-primary-500 dark:text-primary-400 dark:hover:text-primary-300";

/** Clerk's default minimum password length. */
const MIN_PASSWORD_LENGTH = 8;

/**
 * Completes Clerk's `reset_password_email_code` flow started on the forgot
 * password page. There is no token in the URL: the user types the single-use
 * code Clerk emailed, and Clerk verifies it (expiry, attempts) server-side.
 */
export default function ResetPasswordForm() {
  const { isLoaded, signIn, setActive } = useSignIn();

  const [code, setCode] = useState("");
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [error, setError] = useState("");
  const [isLoading, setIsLoading] = useState(false);
  const [success, setSuccess] = useState(false);

  if (!isLoaded) {
    return <div className="py-8 text-center text-slate-500">Loading...</div>;
  }

  const resetInProgress =
    signIn?.status === "needs_first_factor" &&
    signIn.supportedFirstFactors?.some((f) => f.strategy === "reset_password_email_code");

  if (!success && !resetInProgress) {
    return (
      <div className="space-y-6">
        <div className="rounded-lg border border-red-200 bg-red-50 p-4 dark:border-red-800/50 dark:bg-red-900/20">
          <p className="text-sm text-red-800 dark:text-red-200">
            Invalid reset link. Please request a new password reset.
          </p>
        </div>
        <Link href="/login/forgot-password" className={LINK_BLOCK_CLASS}>
          Request new reset link
        </Link>
      </div>
    );
  }

  const handleSubmit = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    setError("");

    if (password !== confirmPassword) {
      setError("Passwords do not match");
      return;
    }

    if (password.length < MIN_PASSWORD_LENGTH) {
      setError(`Password must be at least ${MIN_PASSWORD_LENGTH} characters`);
      return;
    }

    if (!signIn) return;
    setIsLoading(true);

    try {
      const result = await signIn.attemptFirstFactor({
        strategy: "reset_password_email_code",
        code: code.trim(),
        password,
      });

      if (result.status === "complete" && result.createdSessionId) {
        await setActive({ session: result.createdSessionId });
      }

      setSuccess(true);
    } catch (err) {
      setError(clerkMessage(err));
    } finally {
      setIsLoading(false);
    }
  };

  if (success) {
    return (
      <div className="space-y-6">
        <div className="rounded-lg border border-green-200 bg-green-50 p-4 dark:border-green-800/50 dark:bg-green-900/20">
          <p className="text-sm text-green-800 dark:text-green-200">
            Your password has been reset successfully. You can now log in with
            your new password.
          </p>
        </div>
        <Link
          href="/login"
          className="block w-full rounded-lg bg-primary-600 px-4 py-3 text-center font-semibold text-white transition-colors hover:bg-primary-700 focus:outline-none focus:ring-2 focus:ring-primary-500 focus:ring-offset-2 dark:bg-primary-500 dark:hover:bg-primary-600"
        >
          Go to Login
        </Link>
      </div>
    );
  }

  return (
    <form onSubmit={handleSubmit} className="space-y-6">
      <p className="text-sm text-slate-700 dark:text-slate-300">
        Enter the code from your email and your new password below.
      </p>

      <div>
        <label htmlFor="code" className={LABEL_CLASS}>
          Reset Code
        </label>
        <input
          id="code"
          type="text"
          inputMode="numeric"
          autoComplete="one-time-code"
          value={code}
          onChange={(e) => setCode(e.target.value)}
          required
          className={INPUT_CLASS}
          placeholder="Enter the code from your email"
        />
      </div>

      <div>
        <label htmlFor="password" className={LABEL_CLASS}>
          New Password
        </label>
        <input
          id="password"
          type="password"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          required
          minLength={MIN_PASSWORD_LENGTH}
          autoComplete="new-password"
          className={INPUT_CLASS}
          placeholder="Enter new password"
        />
      </div>

      <div>
        <label htmlFor="confirmPassword" className={LABEL_CLASS}>
          Confirm Password
        </label>
        <input
          id="confirmPassword"
          type="password"
          value={confirmPassword}
          onChange={(e) => setConfirmPassword(e.target.value)}
          required
          minLength={MIN_PASSWORD_LENGTH}
          autoComplete="new-password"
          className={INPUT_CLASS}
          placeholder="Confirm new password"
        />
      </div>

      {error && (
        <div className="rounded-lg border border-red-200 bg-red-50 p-4 dark:border-red-800/50 dark:bg-red-900/20">
          <p className="text-sm text-red-800 dark:text-red-200">{error}</p>
        </div>
      )}

      <button type="submit" disabled={isLoading} className={BUTTON_CLASS}>
        {isLoading ? "Resetting..." : "Reset Password"}
      </button>

      <Link href="/login" className={LINK_BLOCK_CLASS}>
        Back to login
      </Link>
    </form>
  );
}
