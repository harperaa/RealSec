import { v } from "convex/values";
import { mutation, query } from "./_generated/server";
import { fail, requireAdmin, requireAdminQuery } from "./lib/store";

export const OFFICIAL_VIDEO_ID = "mQJ6q1ZCzsg";
const DEFAULTS = {
  title: "RealSec Live — Ducks quacking on a river in the forest",
  liveVideoId: OFFICIAL_VIDEO_ID,
  rtmpUrl: "rtmp://ingest.oopssec.store/live",
};
const VIDEO_ID_RE = /^[A-Za-z0-9_-]{11}$/;

/** Public stream info for /live. Never includes the RTMP URL or stream key. */
// @public-endpoint: the /live page is public; returns title, video id and live flag only.
export const getPublic = query({
  args: {},
  handler: async (ctx) => {
    const cfg = await ctx.db.query("streamConfig").first();
    return {
      title: cfg?.title ?? DEFAULTS.title,
      liveVideoId: cfg?.liveVideoId ?? DEFAULTS.liveVideoId,
      isLive: cfg?.isLive ?? true,
    };
  },
});

/** Admin view. The stream key is masked to its last 4 characters. */
export const adminGet = query({
  args: {},
  handler: async (ctx) => {
    await requireAdminQuery(ctx);
    const cfg = await ctx.db.query("streamConfig").first();
    const key = cfg?.streamKey ?? "";
    return {
      title: cfg?.title ?? DEFAULTS.title,
      liveVideoId: cfg?.liveVideoId ?? DEFAULTS.liveVideoId,
      rtmpUrl: cfg?.rtmpUrl ?? DEFAULTS.rtmpUrl,
      streamKeyMasked: key ? `••••••••${key.slice(-4)}` : "(not set)",
      isLive: cfg?.isLive ?? true,
    };
  },
});

// scorecard:start stream-update
/** Admin only (function-level authorization enforced server-side). */
export const update = mutation({
  args: { liveVideoId: v.string() },
  handler: async (ctx, { liveVideoId }) => {
    // BFLA defence: requireAdmin runs server-side on every call, so a
    // non-privileged customer calling this mutation is refused ("Forbidden").
    await requireAdmin(ctx);
    if (!VIDEO_ID_RE.test(liveVideoId)) fail("liveVideoId must be a valid YouTube video id");
    // scorecard:end stream-update
    const cfg = await ctx.db.query("streamConfig").first();
    if (!cfg) fail("Stream is not configured");
    await ctx.db.patch(cfg._id, { liveVideoId, updatedAt: Date.now() });
    return { ok: true, message: "Broadcast updated." };
  },
});
