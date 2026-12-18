"use client";

import { AuthenticateWithRedirectCallback } from "@clerk/nextjs";

/**
 * OAuth return handler. Clerk redirects here after Google (or any social)
 * sign-in; AuthenticateWithRedirectCallback completes the sign-in/up and then
 * navigates to the redirectUrlComplete the auth form passed.
 */
export default function SSOCallback() {
  return (
    <div className="flex min-h-screen items-center justify-center bg-white dark:bg-slate-900">
      <p className="text-sm text-slate-500 dark:text-slate-400">Completing sign-in…</p>
      <AuthenticateWithRedirectCallback />
    </div>
  );
}
