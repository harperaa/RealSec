"use client";

import { useState, FormEvent } from "react";
import { useRouter } from "next/navigation";
import { useSignUp } from "@clerk/nextjs/legacy";
import { BUTTON_CLASS, INPUT_CLASS, LABEL_CLASS, clerkMessage } from "../login/authShared";
import { GoogleButton } from "../login/GoogleButton";

/** Clerk's default minimum; Clerk also rejects known-breached passwords. */
const MIN_PASSWORD_LENGTH = 8;

/**
 * Store sign-up on Clerk (custom flow). Only email + password are sent: there
 * is no role or any other attribute the client could mass-assign. Admin is
 * decided server-side (verified ADMIN_EMAIL), never by the sign-up request.
 */
export default function SignupForm() {
  const { isLoaded, signUp, setActive } = useSignUp();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [passwordConfirmation, setPasswordConfirmation] = useState("");
  const [code, setCode] = useState("");
  const [verifying, setVerifying] = useState(false);
  const [error, setError] = useState("");
  const [isLoading, setIsLoading] = useState(false);
  const router = useRouter();

  const handleGoogle = () => {
    if (!isLoaded || !signUp) return;
    void signUp.authenticateWithRedirect({
      strategy: "oauth_google",
      redirectUrl: "/sso-callback",
      redirectUrlComplete: "/",
    });
  };

  const handleSubmit = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    if (!isLoaded || !signUp) return;
    setError("");

    if (password !== passwordConfirmation) {
      setError("Passwords do not match");
      return;
    }

    if (password.length < MIN_PASSWORD_LENGTH) {
      setError(`Password must be at least ${MIN_PASSWORD_LENGTH} characters long`);
      return;
    }

    setIsLoading(true);

    try {
      await signUp.create({ emailAddress: email, password });
      await signUp.prepareEmailAddressVerification({ strategy: "email_code" });
      setVerifying(true);
    } catch (error) {
      setError(clerkMessage(error));
    }
    setIsLoading(false);
  };

  const handleVerify = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    if (!isLoaded || !signUp || !setActive) return;
    setError("");
    setIsLoading(true);
    try {
      const result = await signUp.attemptEmailAddressVerification({ code });
      if (result.status === "complete" && result.createdSessionId) {
        await setActive({ session: result.createdSessionId });
        router.push("/");
        router.refresh();
        return;
      }
      setError("Invalid verification code");
    } catch (error) {
      setError(clerkMessage(error, "Invalid verification code"));
    }
    setIsLoading(false);
  };

  if (verifying) {
    return (
      <form onSubmit={handleVerify} className="space-y-6">
        <p className="text-sm text-slate-700 dark:text-slate-300">
          We sent a verification code to <b>{email}</b>. Enter it below to
          activate your account.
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
          {isLoading ? "Verifying..." : "Verify Email"}
        </button>
      </form>
    );
  }

  return (
    <form onSubmit={handleSubmit} className="space-y-6">
      <GoogleButton onClick={handleGoogle} disabled={!isLoaded || isLoading} label="Sign up with Google" />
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
          minLength={MIN_PASSWORD_LENGTH}
          autoComplete="new-password"
          className={INPUT_CLASS}
          placeholder="Enter your password"
        />
      </div>

      <div>
        <label htmlFor="passwordConfirmation" className={LABEL_CLASS}>
          Confirm Password
        </label>
        <input
          id="passwordConfirmation"
          type="password"
          value={passwordConfirmation}
          onChange={(e) => setPasswordConfirmation(e.target.value)}
          required
          minLength={MIN_PASSWORD_LENGTH}
          autoComplete="new-password"
          className={INPUT_CLASS}
          placeholder="Confirm your password"
        />
      </div>

      {error && (
        <div className="rounded-lg border border-red-200 bg-red-50 p-4 dark:border-red-800/50 dark:bg-red-900/20">
          <p className="text-sm text-red-800 dark:text-red-200">{error}</p>
        </div>
      )}

      <button type="submit" disabled={isLoading} className={BUTTON_CLASS}>
        {isLoading ? "Creating account..." : "Sign Up"}
      </button>
    </form>
  );
}
