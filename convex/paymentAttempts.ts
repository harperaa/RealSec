import { internalMutation, QueryCtx } from "./_generated/server";
import { v } from "convex/values";
import { paymentAttemptDataValidator } from "./paymentAttemptTypes";

async function userByExternalId(ctx: QueryCtx, externalId: string) {
  return await ctx.db
    .query("users")
    .withIndex("byExternalId", (q) => q.eq("externalId", externalId))
    .unique();
}

export const savePaymentAttempt = internalMutation({
  args: { 
    paymentAttemptData: paymentAttemptDataValidator
  },
  returns: v.null(),
  handler: async (ctx, { paymentAttemptData }) => {
    // Find the user by the payer.user_id (which maps to externalId in our users table)
    const user = await userByExternalId(ctx, paymentAttemptData.payer.user_id);
    
    // Check if payment attempt already exists to avoid duplicates
    const existingPaymentAttempt = await ctx.db
      .query("paymentAttempts")
      .withIndex("byPaymentId", (q) => q.eq("payment_id", paymentAttemptData.payment_id))
      .unique();
    
    // Webhooks can arrive out of order: ignore an update older than the stored one,
    // and one with the same timestamp that would undo a paid status or put a
    // failed one back to pending.
    if (
      existingPaymentAttempt &&
      (paymentAttemptData.updated_at < existingPaymentAttempt.updated_at ||
        (paymentAttemptData.updated_at === existingPaymentAttempt.updated_at &&
          ((existingPaymentAttempt.status === "paid" && paymentAttemptData.status !== "paid") ||
            (existingPaymentAttempt.status === "failed" && paymentAttemptData.status === "pending"))))
    ) {
      // The user may have been created since the stored update: still link them,
      // if this update names the same payer as the stored one.
      if (
        user &&
        !existingPaymentAttempt.userId &&
        paymentAttemptData.payer.user_id === existingPaymentAttempt.payer.user_id
      ) {
        await ctx.db.patch(existingPaymentAttempt._id, { userId: user._id });
      }
      return null;
    }

    const paymentAttemptRecord = {
      ...paymentAttemptData,
      userId: user?._id, // Link to our users table if user exists
      // Only a paid attempt has a paid date, only a failed one failure details. An
      // explicit undefined removes the field on patch; a missing key (an update
      // that omits its own details) keeps the earlier value.
      ...(paymentAttemptData.status !== "paid" && { paid_at: undefined }),
      ...(paymentAttemptData.status !== "failed" && { failed_at: undefined, failed_reason: undefined }),
    };
    
    if (existingPaymentAttempt) {
      // Update existing payment attempt
      await ctx.db.patch(existingPaymentAttempt._id, paymentAttemptRecord);
    } else {
      // Create new payment attempt
      await ctx.db.insert("paymentAttempts", paymentAttemptRecord);
    }
    
    return null;
  },
}); 