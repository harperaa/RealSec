import { ConvexHttpClient } from "convex/browser";
import type { FunctionArgs } from "convex/server";
import { api } from "@/convex/_generated/api";

type LogArgs = FunctionArgs<typeof api.security.logSecurityViolation>;

export interface ServerSecurityEvent {
  /** A value from convex/security.ts eventTypeValidator (e.g. "prompt_injection_attempt"). */
  eventType: string;
  severity: "low" | "medium" | "high" | "critical";
  /**
   * Only the keys convex/security.ts accepts are stored (endpoint, origin,
   * ipAddress, fingerprint, errorMessage, actionType, requestPayload, …); the
   * mutation caps and PII-sanitizes every one.
   */
  metadata: Record<string, string | undefined>;
}

/**
 * Record a security event from a Next.js server route when a control BLOCKS a
 * request, so it surfaces on the admin security views (/dashboard/security and
 * /monitoring/siem). The write is gated by the shared SECURITY_LOG_KEY
 * (server-only, in Doppler or .env.local, never the browser bundle), so only
 * this server — not anyone holding the public Convex URL — can write to the log.
 *
 * Fire-and-forget and fail-soft: a missing key/URL or a network error degrades
 * the dashboard trail, never the request being served.
 *
 * This is the app-level counterpart of secure-vibe-runtime's
 * `logSecurityEventFromServer` (added to the OS runtime package for CSRF and
 * rate-limit logging). It lives here because the published runtime
 * (secure-vibe-runtime@8.2.0) does not yet export that helper; once the
 * dependency is bumped past it, replace this module with a re-export of
 * `secure-vibe-runtime/securityLog`.
 */
export function logSecurityEventFromServer(event: ServerSecurityEvent): void {
  const key = process.env.SECURITY_LOG_KEY;
  const url = process.env.NEXT_PUBLIC_CONVEX_URL;
  if (!key || !url) {
    if (url && !key) {
      console.error(
        `SECURITY_LOG_KEY is not set; ${event.eventType} not logged to Convex`
      );
    }
    return;
  }
  // eventType is validated against convex/security.ts's eventTypeValidator at
  // runtime; the cast narrows our string to that union for the typed client.
  void new ConvexHttpClient(url)
    .mutation(api.security.logSecurityViolation, {
      key,
      eventType: event.eventType as LogArgs["eventType"],
      severity: event.severity,
      metadata: event.metadata,
    })
    .catch((err) =>
      console.error(`Failed to log security event ${event.eventType}:`, err)
    );
}
