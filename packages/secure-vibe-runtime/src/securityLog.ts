import { ConvexHttpClient } from 'convex/browser';
import { makeFunctionReference } from 'convex/server';

/**
 * The app's public security-log mutation. Named rather than imported from the
 * app's generated api so this file can live in a package; the app registers
 * `logSecurityViolation` in convex/security.ts with exactly these args.
 */
const logSecurityViolation = makeFunctionReference<
  'mutation',
  {
    key: string;
    eventType: string;
    severity: string;
    metadata: Record<string, string | undefined>;
  }
>('security:logSecurityViolation');

// Lazy-initialized Convex client for security logging, shared by every
// server-side control that records a blocked request (CSRF, rate limiting, and
// any API route that rejects an attack — e.g. a prompt-injection guard).
let convexClient: ConvexHttpClient | null = null;

function getConvexClient(): ConvexHttpClient | null {
  if (!process.env.NEXT_PUBLIC_CONVEX_URL) {
    return null;
  }
  if (!convexClient) {
    convexClient = new ConvexHttpClient(process.env.NEXT_PUBLIC_CONVEX_URL);
  }
  return convexClient;
}

export interface ServerSecurityEvent {
  /** A value from convex/security.ts eventTypeValidator (e.g. 'csrf_validation_failed'). */
  eventType: string;
  severity: 'low' | 'medium' | 'high' | 'critical';
  /**
   * Free-form string fields. Only the keys convex/security.ts accepts are
   * stored (endpoint, origin, ipAddress, fingerprint, errorMessage,
   * endUserEmail, endUserName, endUserId, actionType, requestPayload); the
   * mutation caps and PII-sanitizes every one.
   */
  metadata: Record<string, string | undefined>;
}

/**
 * Record a security event from the Next.js server when a control BLOCKS a
 * request, so it surfaces on the admin security dashboard (/dashboard/security).
 *
 * This centralizes the client+key handshake that CSRF and rate limiting each
 * used to inline, so any API route that rejects an attack can log it in one
 * call. The mutation is gated by the shared SECURITY_LOG_KEY (server-only, in
 * Doppler or .env.local, never the browser bundle), so only this server — not
 * anyone holding the public Convex URL — can write to the security log.
 *
 * Fail-soft: a missing key or a logging error degrades the dashboard trail,
 * never the request being served. The returned promise rejects for nothing;
 * callers on a latency-sensitive path fire-and-forget it with `void`.
 */
export async function logSecurityEventFromServer(
  event: ServerSecurityEvent
): Promise<void> {
  const client = getConvexClient();
  const key = process.env.SECURITY_LOG_KEY;
  if (client && !key) {
    console.error(
      `SECURITY_LOG_KEY is not set; ${event.eventType} not logged to Convex`
    );
    return;
  }
  if (!client || !key) return;
  try {
    await client.mutation(logSecurityViolation, {
      key,
      eventType: event.eventType,
      severity: event.severity,
      metadata: event.metadata,
    });
  } catch (err) {
    console.error(`Failed to log security event ${event.eventType}:`, err);
  }
}
