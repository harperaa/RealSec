import { NextResponse } from "next/server";

/**
 * /monitoring -> /monitoring/siem, matching the OopsSec original's redirect.
 * The destination is admin-gated (see app/monitoring/siem/page.tsx and
 * proxy.ts), so this redirect exposes nothing on its own.
 */
export function GET(request: Request) {
  return NextResponse.redirect(new URL("/monitoring/siem", request.url));
}
