import { NextRequest, NextResponse } from "next/server.js";
import { csrfCookieName, validateCsrfToken } from "./csrf.js";
import { clientIp } from "./withRateLimit.js";
import { logSecurityEventFromServer } from "./securityLog.js";

/**
 * Log a CSRF violation to the security dashboard (non-blocking).
 *
 * Fire-and-forget via the shared server-side logger so the 403 is returned
 * without waiting on the log write.
 */
function logCsrfViolation(request: NextRequest, reason: string): void {
  // Same trusted-header resolution as the rate limiter. The leftmost
  // X-Forwarded-For entry is whatever the client sent, so reading it here let a
  // caller choose the IP recorded against a critical event.
  const ip = clientIp(request) ?? 'unknown';
  void logSecurityEventFromServer({
    eventType: 'csrf_validation_failed',
    severity: 'critical',
    metadata: {
      endpoint: request.nextUrl.pathname,
      ipAddress: ip,
      origin: request.headers.get('origin') || undefined,
      errorMessage: reason,
    },
  });
}

/**
 * Higher-order function that wraps API route handlers with CSRF protection
 * Validates the CSRF token from the request header against the stored cookie
 * and against the request's session (the `temp-session` or `session` cookie the
 * token was issued for)
 * Tokens are single-use and cleared after validation
 *
 * @param handler - The API route handler to wrap
 * @returns A wrapped handler with CSRF protection
 *
 * @example
 * ```typescript
 * import { withCsrf } from '@/lib/withCsrf';
 *
 * async function loginHandler(request: NextRequest) {
 *   // Your login logic here
 *   return NextResponse.json({ success: true });
 * }
 *
 * export const POST = withCsrf(loginHandler);
 * ```
 */
export function withCsrf(
  handler: (request: NextRequest) => Promise<NextResponse>
) {
  return async (request: NextRequest) => {
    try {
      const csrfToken = request.headers.get("x-csrf-token");
      const cookieName = csrfCookieName();
      const storedToken = request.cookies.get(cookieName)?.value;
      // Same lookup as the route that issues the token (app/api/csrf/route.ts).
      const sessionId = request.cookies.get("temp-session")?.value || request.cookies.get("session")?.value;

      if (!csrfToken || !storedToken) {
        const reason = !csrfToken ? "Missing CSRF token in header" : "Missing CSRF cookie";
        console.error("CSRF check failed: Missing token", {
          sent: csrfToken ? "[present]" : "[missing]",
          stored: storedToken ? "[present]" : "[missing]",
        });
        logCsrfViolation(request, reason);
        return NextResponse.json(
          { error: "Invalid CSRF token" },
          { status: 403 }
        );
      }

      if (!sessionId || !validateCsrfToken(csrfToken, storedToken, sessionId)) {
        console.error("CSRF check failed: Token mismatch or not valid for this session");
        logCsrfViolation(request, "CSRF token mismatch or not valid for this session");
        return NextResponse.json(
          { error: "Invalid CSRF token" },
          { status: 403 }
        );
      }

      // Call the original handler
      const response = await handler(request);

      // Clear the CSRF token after use (single-use tokens)
      // A `__Host-` cookie can only be changed by a Secure Set-Cookie.
      response.cookies.set(cookieName, "", {
        maxAge: 0,
        path: "/",
        secure: cookieName.startsWith("__Host-"),
      });

      return response;
    } catch (err: any) {
      console.error("CSRF middleware error:", err.message);
      return NextResponse.json({ error: "Server error" }, { status: 500 });
    }
  };
}
