import { NextRequest, NextResponse } from "next/server";
import { ConvexHttpClient } from "convex/browser";
import { z } from "zod";
import { api } from "@/convex/_generated/api";
import { withCsrf } from "@/lib/withCsrf";
import { clientIp, withRateLimit } from "@/lib/withRateLimit";

const bodySchema = z.object({ path: z.string().startsWith("/").max(512) });

/**
 * POST /api/tracking — page-view analytics.
 *
 * Replaces the OopsSec raw-SQL insert that trusted X-Forwarded-For: the IP is
 * resolved by the shared trusted-proxy logic (clientIp), values are stored as
 * data through a key-gated Convex mutation, and the response carries nothing
 * but `{ success }`.
 */
async function handler(request: NextRequest) {
  const parsed = bodySchema.safeParse(await request.json().catch(() => null));
  if (!parsed.success) return NextResponse.json({ error: "Invalid request" }, { status: 400 });
  const key = process.env.SECURITY_LOG_KEY;
  const url = process.env.NEXT_PUBLIC_CONVEX_URL;
  if (!key || !url) return NextResponse.json({ success: false }, { status: 503 });
  try {
    const client = new ConvexHttpClient(url);
    await client.mutation(api.analytics.logVisit, {
      key,
      ip: clientIp(request) ?? "unknown",
      userAgent: request.headers.get("user-agent")?.slice(0, 512) ?? undefined,
      path: parsed.data.path,
    });
    return NextResponse.json({ success: true });
  } catch {
    return NextResponse.json({ error: "Failed to log visit" }, { status: 500 });
  }
}

// Page views are frequent; 60/minute per IP is ample for real navigation.
export const POST = withRateLimit(withCsrf(handler), { points: 60, duration: 60 });
