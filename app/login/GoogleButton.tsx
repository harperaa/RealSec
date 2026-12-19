"use client";

/**
 * "Continue with Google" button + divider for the store's custom auth forms.
 *
 * Google is enabled on the Clerk instance (dev uses Clerk's shared Google
 * credentials; production needs its own OAuth app — see docs/security/README.md).
 * The custom forms render it so the social option is visible in-app, not only on
 * Clerk's hosted page. OopsSec had no social login, so this is an intentional
 * branding/SSO deviation (see docs/parity/DEVIATIONS.md).
 */
export function GoogleButton({
  onClick,
  disabled,
  label = "Continue with Google",
  dividerPosition = "below",
}: {
  onClick: () => void;
  disabled?: boolean;
  label?: string;
  // Where the "or" divider sits relative to the Google button. Signup keeps the
  // default ("below", Google at the top of the form); login's reordered widget
  // puts Google last, so the divider renders "above" it (after the Sign In button).
  dividerPosition?: "above" | "below";
}) {
  const divider = (
    <div className="flex items-center gap-3">
      <div className="h-px flex-1 bg-slate-200 dark:bg-slate-700" />
      <span className="text-xs font-medium uppercase tracking-wide text-slate-400">or</span>
      <div className="h-px flex-1 bg-slate-200 dark:bg-slate-700" />
    </div>
  );
  return (
    <div className="space-y-6">
      {dividerPosition === "above" ? divider : null}
      <button
        type="button"
        onClick={onClick}
        disabled={disabled}
        className="flex w-full cursor-pointer items-center justify-center gap-3 rounded-lg border border-slate-300 bg-white px-4 py-3 font-semibold text-slate-700 transition-colors hover:bg-slate-50 focus:outline-none focus:ring-2 focus:ring-primary-500 focus:ring-offset-2 disabled:cursor-not-allowed disabled:opacity-50 dark:border-slate-600 dark:bg-slate-700 dark:text-slate-100 dark:hover:bg-slate-600"
      >
        <svg className="h-5 w-5" viewBox="0 0 24 24" aria-hidden="true">
          <path
            fill="#4285F4"
            d="M22.56 12.25c0-.78-.07-1.53-.2-2.25H12v4.26h5.92a5.06 5.06 0 0 1-2.2 3.32v2.77h3.57c2.08-1.92 3.28-4.74 3.28-8.1Z"
          />
          <path
            fill="#34A853"
            d="M12 23c2.97 0 5.46-.98 7.28-2.66l-3.57-2.77c-.98.66-2.23 1.06-3.71 1.06-2.86 0-5.29-1.93-6.16-4.53H2.18v2.84A11 11 0 0 0 12 23Z"
          />
          <path
            fill="#FBBC05"
            d="M5.84 14.1a6.6 6.6 0 0 1 0-4.2V7.06H2.18a11 11 0 0 0 0 9.88l3.66-2.84Z"
          />
          <path
            fill="#EA4335"
            d="M12 5.38c1.62 0 3.06.56 4.21 1.64l3.15-3.15C17.45 2.09 14.97 1 12 1 7.7 1 3.99 3.47 2.18 7.06l3.66 2.84C6.71 7.3 9.14 5.38 12 5.38Z"
          />
        </svg>
        {label}
      </button>
      {dividerPosition === "below" ? divider : null}
    </div>
  );
}
