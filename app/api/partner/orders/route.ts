import { NextRequest, NextResponse } from "next/server";
import { ConvexHttpClient } from "convex/browser";
import { api } from "@/convex/_generated/api";
import { withRateLimit } from "@/lib/withRateLimit";

const UNAUTHORIZED = { error: "Invalid or missing partner credentials" };

/**
 * GET /api/partner/orders — a partner's own purchase orders.
 *
 * Hardened port of OopsSec's partner API (JWT algorithm confusion + BOLA):
 *  - Authenticates with an opaque `Authorization: Bearer <key>`; there is no
 *    JWT, no `alg` to confuse and no published signing key.
 *  - The partner is the key's own stored `supplierId` (partners.ordersForKey),
 *    never a value in the request, so one partner can only read its own orders.
 *  - Every failure — no header, malformed key, unknown or revoked key — is the
 *    same 401, so a caller cannot probe which keys exist.
 */
async function handler(request: NextRequest) {
  const header = request.headers.get("authorization") ?? "";
  const match = /^Bearer\s+(.+)$/i.exec(header.trim());
  if (!match) return NextResponse.json(UNAUTHORIZED, { status: 401 });
  const url = process.env.NEXT_PUBLIC_CONVEX_URL;
  if (!url) return NextResponse.json(UNAUTHORIZED, { status: 401 });
  try {
    const result = await new ConvexHttpClient(url).query(api.partners.ordersForKey, { key: match[1] });
    if (!result) return NextResponse.json(UNAUTHORIZED, { status: 401 });
    return NextResponse.json(result, { headers: { "Cache-Control": "no-store" } });
  } catch {
    return NextResponse.json(UNAUTHORIZED, { status: 401 });
  }
}

// A partner integration polls occasionally; 60/min per IP is ample and caps
// credential-stuffing against the key space.
export const GET = withRateLimit(handler, { points: 60, duration: 60 });
