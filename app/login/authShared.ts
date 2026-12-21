import { isClerkAPIResponseError } from "@clerk/nextjs/errors";

/** Input styling shared by the store's auth forms (OopsSec markup). */
export const INPUT_CLASS =
  "mt-2 block w-full rounded-lg border border-slate-300 bg-white px-4 py-3 text-slate-900 placeholder-slate-400 focus:border-primary-500 focus:outline-none focus:ring-2 focus:ring-primary-500 dark:border-slate-600 dark:bg-slate-700 dark:text-slate-100 dark:placeholder-slate-500 dark:focus:border-primary-400 dark:focus:ring-primary-400";

export const LABEL_CLASS = "block text-sm font-medium text-slate-700 dark:text-slate-300";

export const BUTTON_CLASS =
  "w-full cursor-pointer rounded-lg bg-primary-600 px-4 py-3 font-semibold text-white transition-colors hover:bg-primary-700 focus:outline-none focus:ring-2 focus:ring-primary-500 focus:ring-offset-2 disabled:cursor-not-allowed disabled:opacity-50 dark:bg-primary-500 dark:hover:bg-primary-600";

export const LINK_CLASS =
  "text-sm font-medium text-primary-600 hover:text-primary-500 dark:text-primary-400 dark:hover:text-primary-300";

/** One message for every credential failure, so the form never reveals which accounts exist. */
export const INVALID_CREDENTIALS = "Invalid email or password";

/**
 * Demo-credentials box on /login (a demo feature ported from OopsSec, not a
 * vulnerability). Gated by NEXT_PUBLIC_SHOW_DEMO_CREDENTIALS: on for local and
 * the dev preview (Doppler dev), off by default so production hides it. These
 * are throwaway PUBLIC demo credentials for a seeded demo customer, so they
 * live in the page source, not a secret store. The seeded account holds demo
 * data only. The displayed account is a customer, never an admin.
 */
export const SHOW_DEMO_CREDENTIALS =
  process.env.NEXT_PUBLIC_SHOW_DEMO_CREDENTIALS === "true" ||
  process.env.NEXT_PUBLIC_SHOW_DEMO_CREDENTIALS === "1";

export const DEMO_CREDENTIALS = {
  email: "alice@example.com",
  password: "iloveduck",
} as const;

// scorecard:start safe-redirect
/**
 * The authorized post-login destinations: the in-app pages that send a
 * signed-out user to `/login?redirect=…`. Same-origin is necessary but not
 * sufficient: an unlisted same-origin path (an internal or callback page) is
 * just as unauthorized as an off-site URL. No external destination is
 * authorized; the only off-site hop is Google OAuth, which Clerk runs and
 * checks against its own allowed redirect origins.
 */
export const POST_LOGIN_DESTINATIONS: ReadonlySet<string> = new Set([
  "/profile",
  "/profile/gift-cards",
  "/gift-cards",
  "/checkout/redeem",
  "/admin",
  "/admin/analytics",
  "/admin/documents",
  "/admin/live",
  "/admin/products",
  "/admin/reviews",
  "/admin/suppliers",
]);

/**
 * Open-redirect guard for `?redirect=`. The target must be a same-origin
 * relative path (a single leading "/", no "//" or "/\" protocol-relative /
 * backslash tricks, no control characters) AND its path must be one of the
 * authorized POST_LOGIN_DESTINATIONS. Only that path is returned (attacker
 * query/fragment is dropped); anything else is ignored.
 */
export function safeRedirect(value: string | null | undefined): string | null {
  if (!value || typeof value !== "string") return null;
  if (value.length > 2048) return null;
  if (!value.startsWith("/")) return null;
  if (value.startsWith("//") || value.startsWith("/\\")) return null;
  if (/[\u0000-\u001f\u007f\\]/.test(value)) return null;
  try {
    const url = new URL(value, "https://realsec.invalid");
    if (url.origin !== "https://realsec.invalid") return null;
    if (!POST_LOGIN_DESTINATIONS.has(url.pathname)) return null;
    return url.pathname;
  } catch {
    return null;
  }
}
// scorecard:end safe-redirect

/**
 * Message for a Clerk error outside the login form (sign-up, password reset):
 * Clerk's own user-facing text, else the generic fallback.
 */
export function clerkMessage(error: unknown, fallback = "An error occurred. Please try again."): string {
  if (isClerkAPIResponseError(error)) {
    const first = error.errors[0];
    return first?.longMessage || first?.message || fallback;
  }
  return fallback;
}
