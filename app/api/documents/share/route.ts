import { NextRequest, NextResponse } from "next/server";
import { ConvexHttpClient } from "convex/browser";
import { api } from "@/convex/_generated/api";
import { withRateLimit } from "@/lib/withRateLimit";

const NOT_FOUND = { error: "Shared resource not found" };

/**
 * GET /api/documents/share?token=… — public view of a shared order.
 *
 * Replaces the OopsSec AES-CBC share tokens (padding oracle): tokens are 256
 * random bits, only their SHA-256 is stored, they expire after 30 days, and
 * every failure (malformed, unknown, expired) is the same 404. The public view
 * carries no email and no street address.
 */
async function handler(request: NextRequest) {
  const token = request.nextUrl.searchParams.get("token") ?? "";
  if (!/^[0-9a-f]{64}$/.test(token)) {
    return NextResponse.json(NOT_FOUND, { status: 404 });
  }
  const url = process.env.NEXT_PUBLIC_CONVEX_URL;
  if (!url) return NextResponse.json(NOT_FOUND, { status: 404 });
  try {
    const shared = await new ConvexHttpClient(url).query(api.orders.getShared, { token });
    if (!shared) return NextResponse.json(NOT_FOUND, { status: 404 });
    return NextResponse.json(shared, { headers: { "Cache-Control": "no-store" } });
  } catch {
    return NextResponse.json(NOT_FOUND, { status: 404 });
  }
}

// Token guessing is hopeless at 2^256, but cap lookups anyway.
export const GET = withRateLimit(handler, { points: 30, duration: 60 });
