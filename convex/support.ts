import { v } from "convex/values";
import { mutation, query } from "./_generated/server";
import { enforceRateLimit, fail, requireAdminQuery } from "./lib/store";
import { getCurrentUser } from "./users";

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

// scorecard:start support-submit
/**
 * Submit a support request. The ticket is persisted; an optional screenshot
 * URL is validated as an http(s) URL and stored as text only. The server never
 * fetches it, so there is no SSRF surface, and the UI renders it as text.
 */
export const submit = mutation({
  args: {
    email: v.string(),
    title: v.string(),
    description: v.string(),
    screenshotUrl: v.optional(v.string()),
  },
  handler: async (ctx, args) => {
    const user = await getCurrentUser(ctx);
    const email = args.email.trim();
    const title = args.title.trim();
    const description = args.description.trim();
    if (!EMAIL_RE.test(email) || email.length > 254) fail("A valid email is required");
    if (!title || title.length > 200) fail("Title is required (max 200 characters)");
    if (!description || description.length > 5000)
      fail("Description is required (max 5000 characters)");
    let screenshotUrl: string | undefined;
    if (args.screenshotUrl && args.screenshotUrl.trim()) {
      const raw = args.screenshotUrl.trim();
      let parsed: URL;
      try {
        parsed = new URL(raw);
      } catch {
        fail("Screenshot URL must be a valid http(s) URL");
      }
      if ((parsed.protocol !== "https:" && parsed.protocol !== "http:") || raw.length > 2048)
        fail("Screenshot URL must be a valid http(s) URL");
      screenshotUrl = raw;
    }
    // scorecard:end support-submit
    // Anonymous submissions share one global bucket; signed-in users get their own.
    await enforceRateLimit(ctx, user ? `support:${user._id}` : "support:anon", user ? 5 : 30, 60 * 60_000);
    await ctx.db.insert("supportTickets", {
      email,
      title,
      description,
      screenshotUrl,
      userId: user?._id,
      status: "OPEN",
      createdAt: Date.now(),
    });
    return { success: true, data: { email, title, description, screenshotUrl: screenshotUrl ?? null } };
  },
});

/** Admin: latest support tickets. */
export const adminList = query({
  args: {},
  handler: async (ctx) => {
    await requireAdminQuery(ctx);
    const rows = await ctx.db.query("supportTickets").order("desc").take(200);
    return rows.map((t) => ({
      id: t._id as string,
      email: t.email,
      title: t.title,
      description: t.description,
      screenshotUrl: t.screenshotUrl ?? null,
      status: t.status,
      createdAt: new Date(t.createdAt).toISOString(),
    }));
  },
});
