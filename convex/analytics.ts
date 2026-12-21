import { v } from "convex/values";
import { mutation, query } from "./_generated/server";
import { enforceRateLimit, requireAdminQuery } from "./lib/store";
import { timingSafeEqual } from "./security";

/**
 * Record a page view. Called only by the Next.js /api/tracking route, which
 * holds SECURITY_LOG_KEY (server-only) and derives the client IP from the
 * platform, not from a client-supplied X-Forwarded-For. Values are stored as
 * data (no SQL) and rendered as text by the admin UI.
 */
// @public-endpoint: server-to-server call from /api/tracking with no user session; gated by SECURITY_LOG_KEY (timing-safe compare) and rate limited per IP.
export const logVisit = mutation({
  args: { key: v.string(), ip: v.string(), userAgent: v.optional(v.string()), path: v.string() },
  handler: async (ctx, args) => {
    const expected = process.env.SECURITY_LOG_KEY;
    if (!expected || !timingSafeEqual(args.key, expected)) throw new Error("Unauthorized");
    await enforceRateLimit(ctx, `visit:${args.ip}`, 120, 60_000);
    await ctx.db.insert("visitorLogs", {
      ip: args.ip.slice(0, 64),
      userAgent: args.userAgent?.slice(0, 512),
      path: args.path.slice(0, 512),
      createdAt: Date.now(),
    });
    return { success: true };
  },
});

const MAX_SCAN = 10_000;

// scorecard:start analytics-adminstats
/** Admin analytics: totals, top 10 IPs, latest 100 visits (optional IP filter). */
export const adminStats = query({
  args: { ip: v.optional(v.string()) },
  handler: async (ctx, { ip }) => {
    // XFF-SQL-injection defence: admin-only, and the IP filter is a plain
    // Array.includes() over typed Convex documents — Convex has no SQL, so no
    // value (filter or stored IP) is ever concatenated into a query, and a
    // SQL-shaped payload is inert data. The stored IP comes from /api/tracking
    // via the shared trusted-proxy resolver (clientIp): on Vercel the
    // platform-set x-vercel-forwarded-for; elsewhere the rightmost x-forwarded-for
    // entry with a plausibility check — so a client CAN influence the stored
    // string off-platform, but because it is only ever matched/compared as data
    // (never executed), the injection class does not exist here regardless.
    await requireAdminQuery(ctx);
    const rows = await ctx.db.query("visitorLogs").withIndex("byCreatedAt").order("desc").take(MAX_SCAN);
    const counts = new Map<string, number>();
    for (const r of rows) counts.set(r.ip, (counts.get(r.ip) ?? 0) + 1);
    const topIps = [...counts.entries()]
      .sort((a, b) => b[1] - a[1])
      .slice(0, 10)
      .map(([address, count]) => ({ ip: address, count }));
    const filter = ip?.trim().slice(0, 64);
    const visits = (filter ? rows.filter((r) => r.ip.includes(filter)) : rows).slice(0, 100).map((r) => ({
      id: r._id as string,
      ip: r.ip,
      userAgent: r.userAgent ?? null,
      path: r.path,
      createdAt: new Date(r.createdAt).toISOString(),
    }));
    return { stats: { totalVisits: rows.length, uniqueVisitors: counts.size }, topIps, visits };
  },
});
// scorecard:end analytics-adminstats
