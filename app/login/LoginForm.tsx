"use client";

import { useEffect, useState, FormEvent } from "react";
import { useRouter, useSearchParams } from "next/navigation";
import Link from "next/link";
import { useSignIn } from "@clerk/nextjs/legacy";
import { useConvexAuth, useQuery } from "convex/react";
import { api } from "@/convex/_generated/api";
import CopyButton from "./CopyButton";
import { GoogleButton } from "./GoogleButton";
import { DEMO_CREDENTIALS, SHOW_DEMO_CREDENTIALS } from "./authShared";
import {
  BUTTON_CLASS,
  INPUT_CLASS,
  INVALID_CREDENTIALS,
  LABEL_CLASS,
  LINK_CLASS,
  safeRedirect,
} from "./authShared";

/**
 * Store login on Clerk (custom flow). Credentials go straight to Clerk, which
 * hashes, rate-limits and protects them; this app never sees or logs a
 * password and never mints its own session token.
 */
export default function LoginForm() {
  const { isLoaded, signIn, setActive } = useSignIn();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [needsCode, setNeedsCode] = useState(false);
  const [error, setError] = useState("");
  const [isLoading, setIsLoading] = useState(false);
  const [signedIn, setSignedIn] = useState(false);
  const router = useRouter();
  const searchParams = useSearchParams();
  const redirect = safeRedirect(searchParams.get("redirect"));
  const { isAuthenticated } = useConvexAuth();
  const isAdmin = useQuery(
    api.users.checkIsAdmin,
    signedIn && isAuthenticated && !redirect ? {} : "skip"
  );

  // Post-login navigation: an authorized destination (safeRedirect allowlist), else admin → /admin, others → /.
  useEffect(() => {
    if (!signedIn) return;
    if (redirect) {
      router.push(redirect);
      router.refresh();
      return;
    }
    if (isAdmin === undefined) return;
    router.push(isAdmin ? "/admin" : "/");
    router.refresh();
  }, [signedIn, redirect, isAdmin, router]);

  const finish = async (sessionId: string | null) => {
    if (!setActive || !sessionId) {
      setError(INVALID_CREDENTIALS);
      setIsLoading(false);
      return;
    }
    await setActive({ session: sessionId });
    setSignedIn(true);
  };

  const handleGoogle = () => {
    if (!isLoaded || !signIn) return;
    // Clerk takes over the page: it bounces to Google, then back to
    // /sso-callback, which completes sign-in and navigates to redirectUrlComplete.
    void signIn.authenticateWithRedirect({
      strategy: "oauth_google",
      redirectUrl: "/sso-callback",
      redirectUrlComplete: redirect ?? "/",
    });
  };

  const handleSubmit = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    if (!isLoaded || !signIn) return;
    setError("");
    setIsLoading(true);

    try {
      const result = await signIn.create({ identifier: email, password });
      if (result.status === "complete") {
        await finish(result.createdSessionId);
        return;
      }
      if (result.status === "needs_second_factor" || result.status === "needs_client_trust") {
        const emailFactor = result.supportedSecondFactors?.find(
          (f) => f.strategy === "email_code"
        );
        if (emailFactor && "emailAddressId" in emailFactor) {
          await signIn.prepareSecondFactor({
            strategy: "email_code",
            emailAddressId: emailFactor.emailAddressId,
          });
          setNeedsCode(true);
          setIsLoading(false);
          return;
        }
      }
      setError(INVALID_CREDENTIALS);
      setIsLoading(false);
    } catch {
      // Same message for unknown email, wrong password, locked account, etc.
      setError(INVALID_CREDENTIALS);
      setIsLoading(false);
    }
  };

  const handleCode = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    if (!isLoaded || !signIn) return;
    setError("");
    setIsLoading(true);
    try {
      const result = await signIn.attemptSecondFactor({ strategy: "email_code", code });
      if (result.status === "complete") {
        await finish(result.createdSessionId);
        return;
      }
      setError("Invalid verification code");
    } catch {
      setError("Invalid verification code");
    }
    setIsLoading(false);
  };

  if (needsCode) {
    return (
      <form onSubmit={handleCode} className="space-y-6">
        <p className="text-sm text-slate-700 dark:text-slate-300">
          We sent a verification code to <b>{email}</b>. Enter it below to
          finish signing in.
        </p>
        <div>
          <label htmlFor="code" className={LABEL_CLASS}>
            Verification code
          </label>
          <input
            id="code"
            type="text"
            inputMode="numeric"
            autoComplete="one-time-code"
            value={code}
            onChange={(e) => setCode(e.target.value.trim())}
            required
            maxLength={10}
            className={INPUT_CLASS}
            placeholder="123456"
          />
        </div>
        {error && (
          <div className="rounded-lg border border-red-200 bg-red-50 p-4 dark:border-red-800/50 dark:bg-red-900/20">
            <p className="text-sm text-red-800 dark:text-red-200">{error}</p>
          </div>
        )}
        <button type="submit" disabled={isLoading} className={BUTTON_CLASS}>
          {isLoading ? "Verifying..." : "Verify"}
        </button>
      </form>
    );
  }

  return (
    <form onSubmit={handleSubmit} className="space-y-6">
      {SHOW_DEMO_CREDENTIALS && (
        <>
          <p className="text-sm text-slate-700 dark:text-slate-300">
            Use the following credentials to login:
          </p>
          <p className="text-sm text-slate-700 dark:text-slate-300">
            Email: <b>{DEMO_CREDENTIALS.email}</b>{" "}
            <CopyButton text={DEMO_CREDENTIALS.email} label="email" />
            <br />
            Password: <b>{DEMO_CREDENTIALS.password}</b>{" "}
            <CopyButton text={DEMO_CREDENTIALS.password} label="password" />
          </p>
        </>
      )}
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

      <div>
        <label htmlFor="password" className={LABEL_CLASS}>
          Password
        </label>
        <input
          id="password"
          type="password"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          required
          autoComplete="current-password"
          className={INPUT_CLASS}
          placeholder="Enter your password"
        />
      </div>

      <div className="flex justify-end">
        <Link href="/login/forgot-password" className={LINK_CLASS}>
          Forgot password?
        </Link>
      </div>

      {error && (
        <div className="rounded-lg border border-red-200 bg-red-50 p-4 dark:border-red-800/50 dark:bg-red-900/20">
          <p className="text-sm text-red-800 dark:text-red-200">{error}</p>
        </div>
      )}

      {/* Sign In is the form's only submit button, so Enter in the email/password
          fields still submits the email/password flow — the Google button below
          stays type=button and never becomes the implicit submit. */}
      <button type="submit" disabled={isLoading || signedIn} className={BUTTON_CLASS}>
        {isLoading || signedIn ? "Signing in..." : "Sign In"}
      </button>

      <GoogleButton
        onClick={handleGoogle}
        disabled={!isLoaded || isLoading || signedIn}
        dividerPosition="above"
      />
    </form>
  );
}
