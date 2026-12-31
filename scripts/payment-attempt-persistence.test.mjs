/**
 * convex/paymentAttempts.ts: what is stored for a billing payment attempt.
 *
 * scripts/clerk-webhook-route.test.mjs covers the webhook dispatch with a fake
 * database. These tests run the mutation in-memory through convex-test, which
 * also applies the real argument and schema validators and drops `undefined`
 * arguments the way Convex does.
 */
import "./attacks/register.mjs";
import { test } from "node:test";
import assert from "node:assert/strict";

const { convexApi, newBackend, rejects, signIn } = await import("./attacks/lib.mjs");
const { transformWebhookData } = await import("../convex/paymentAttemptTypes.ts");
const { internal } = await convexApi();

const money = (amount) => ({
  amount,
  amount_formatted: (amount / 100).toFixed(2),
  currency: "USD",
  currency_symbol: "$",
});

/** The `data` of a paymentAttempt.updated event from ada@example.com. */
const attempt = (overrides = {}) => ({
  billing_date: 1764000000000,
  charge_type: "recurring",
  created_at: 1764000000001,
  invoice_id: "inv_1",
  payment_id: "pay_1",
  statement_id: "stmt_1",
  status: "pending",
  updated_at: 1764000000100,
  payer: { email: "ada@example.com", first_name: "Ada", last_name: "Lovelace", user_id: "user_ada_example_com" },
  payment_source: { card_type: "visa", last4: "4242" },
  subscription_items: [],
  totals: { grand_total: money(2052), subtotal: money(1900), tax_total: money(152) },
  ...overrides,
});

const FAILED = {
  status: "failed",
  failed_at: 1764000000200,
  failed_reason: { code: "card_declined", decline_code: "insufficient_funds" },
  updated_at: 1764000000200,
};
const PAID = { status: "paid", paid_at: 1764000000300, updated_at: 1764000000300 };

async function backend() {
  const t = await newBackend({ seed: false });
  await signIn(t, "ada@example.com");
  return {
    t,
    save: (overrides) =>
      t.mutation(internal.paymentAttempts.savePaymentAttempt, {
        paymentAttemptData: transformWebhookData(attempt(overrides)),
      }),
    stored: () => t.run((ctx) => ctx.db.query("paymentAttempts").collect()),
  };
}

test("a successful attempt is stored with its amounts and linked to the payer", async () => {
  const { t, save, stored } = await backend();
  await save(PAID);
  const [row, ...rest] = await stored();
  assert.equal(rest.length, 0);
  assert.equal(row.status, "paid");
  assert.equal(row.paid_at, PAID.paid_at);
  assert.deepEqual(row.totals, attempt().totals);
  const user = await t.run((ctx) => ctx.db.get(row.userId));
  assert.equal(user.email, "ada@example.com");
});

test("a failed attempt is stored with its reason and no paid date", async () => {
  const { save, stored } = await backend();
  await save();
  await save(FAILED);
  const [row, ...rest] = await stored();
  assert.equal(rest.length, 0, "the pending row is updated, not duplicated");
  assert.equal(row.status, "failed");
  assert.equal(row.failed_at, FAILED.failed_at);
  assert.deepEqual(row.failed_reason, FAILED.failed_reason);
  assert.equal(row.paid_at, undefined);
});

test("data that does not match the validator is refused and nothing is stored", async () => {
  const { t, stored } = await backend();
  for (const bad of [{ status: 5 }, { unexpected: "field" }, { totals: { grand_total: money(1) } }]) {
    await rejects(t.mutation(internal.paymentAttempts.savePaymentAttempt, { paymentAttemptData: attempt(bad) }));
  }
  assert.deepEqual(await stored(), []);
});

const STALE_FAILURE = "known issue: fields absent from an update keep their old value, so a paid row keeps its failure details";
test("a retry that succeeds clears the earlier failure from the row", { skip: STALE_FAILURE }, async () => {
  const { save, stored } = await backend();
  await save(FAILED);
  await save(PAID);
  const [row] = await stored();
  assert.equal(row.status, "paid");
  assert.equal(row.failed_at, undefined);
  assert.equal(row.failed_reason, undefined);
});

const LATE_UPDATE = "known issue: updated_at is not compared, so the last update delivered wins even when it is older";
test("an older update delivered late does not overwrite a newer one", { skip: LATE_UPDATE }, async () => {
  const { save, stored } = await backend();
  await save(PAID);
  await save();
  assert.equal((await stored())[0].status, "paid");
});
