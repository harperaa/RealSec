import { v } from "convex/values";
import { mutation, query } from "./_generated/server";
import { DEFAULT_ADDRESS, enforceRateLimit, fail, requireUser, requireUserQuery } from "./lib/store";
import { isCurrentUserAdmin } from "./users";

const MAX_DISPLAY_NAME = 50;
const MAX_BIO = 500;

/** The caller's own profile (no other user's profile is ever readable). */
export const get = query({
  args: {},
  handler: async (ctx) => {
    const user = await requireUserQuery(ctx);
    return {
      id: user._id as string,
      email: user.email ?? "",
      role: (await isCurrentUserAdmin(ctx)) ? "ADMIN" : "CUSTOMER",
      displayName: user.displayName ?? null,
      bio: user.bio ?? null,
      creditBalance: user.creditBalance ?? 0,
      address: user.address ?? DEFAULT_ADDRESS,
    };
  },
});

// scorecard:start profile-update
/**
 * Update display name / bio. Only these two fields are writable (no mass
 * assignment); both are stored and rendered as plain text, never HTML.
 */
export const update = mutation({
  // Mass-assignment defence: the validator accepts ONLY displayName and bio.
  // role / isAdmin / email / creditBalance args are rejected outright, so a
  // user cannot self-promote or write privileged fields.
  args: { displayName: v.optional(v.string()), bio: v.optional(v.string()) },
  handler: async (ctx, { displayName, bio }) => {
    const user = await requireUser(ctx);
    await enforceRateLimit(ctx, `profile:${user._id}`, 10, 60_000);
    // scorecard:end profile-update
    const patch: { displayName?: string; bio?: string } = {};
    if (displayName !== undefined) {
      const d = displayName.trim();
      if (d.length > MAX_DISPLAY_NAME) fail("Display name must be 50 characters or fewer");
      patch.displayName = d;
    }
    if (bio !== undefined) {
      if (bio.length > MAX_BIO) fail("Bio must be 500 characters or fewer");
      patch.bio = bio;
    }
    await ctx.db.patch(user._id, patch);
    return {
      message: "Profile updated successfully",
      user: {
        id: user._id as string,
        email: user.email ?? "",
        displayName: patch.displayName ?? user.displayName ?? null,
        bio: patch.bio ?? user.bio ?? null,
      },
    };
  },
});

export const EXPORT_FIELDS = ["id", "email", "role", "displayName", "bio", "address"] as const;

// scorecard:start profile-export
/**
 * GDPR-style export of the caller's own data. Fields come from a fixed
 * allow-list (never a password or secret); errors are generic.
 */
export const exportData = query({
  args: { format: v.string(), fields: v.array(v.string()) },
  handler: async (ctx, { format, fields }) => {
    const user = await requireUserQuery(ctx);
    if (!format) fail("Missing required fields: format and fields");
    if (fields.length === 0) fail("Fields must be a non-empty array");
    // Information-disclosure defence: an unknown/__proto__ field is rejected with
    // one generic message — no diagnostics, stack or internal state is leaked.
    const allowed = new Set<string>(EXPORT_FIELDS);
    if (fields.some((f) => !allowed.has(f))) fail("Invalid field names in export request");
    // scorecard:end profile-export
    const address = user.address ?? DEFAULT_ADDRESS;
    const values: Record<string, string> = {
      id: user._id,
      email: user.email ?? "",
      role: (await isCurrentUserAdmin(ctx)) ? "ADMIN" : "CUSTOMER",
      displayName: user.displayName ?? "",
      bio: user.bio ?? "",
      address: `${address.street}, ${address.city}, ${address.state} ${address.zipCode}, ${address.country}`,
    };
    const data: Record<string, string> = {};
    for (const f of fields) data[f] = values[f];
    if (format === "csv") {
      const esc = (s: string) => (/[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s);
      const csv = `${fields.map(esc).join(",")}\n${fields.map((f) => esc(data[f])).join(",")}`;
      return { csv };
    }
    return { data, format };
  },
});
