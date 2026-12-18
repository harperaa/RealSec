import { ConvexError } from "convex/values";

/**
 * The user-facing message of a failed Convex call. Only ConvexError carries a
 * message meant for users (fixed strings from convex/lib/store.ts `fail`);
 * anything else gets the caller's generic fallback, so internal errors never
 * reach the UI.
 */
export function errorMessage(error: unknown, fallback: string): string {
  if (error instanceof ConvexError && typeof error.data === "string") return error.data;
  return fallback;
}
