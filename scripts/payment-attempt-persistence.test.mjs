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

async function backend({ withUser = true } = {}) {
  const t = await newBackend({ seed: false });
  if (withUser) await signIn(t, "ada@example.com");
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

test("an attempt is stored with whichever card fields the provider sends", async () => {
  for (const [sent, expected] of [
    [{}, {}],
    [{ card_type: null, last4: null }, {}],
    [{ card_type: "visa" }, { card_type: "visa" }],
    [{ card_type: "visa", last4: "4242" }, { card_type: "visa", last4: "4242" }],
  ]) {
    const { save, stored } = await backend();
    await save({ ...PAID, payment_source: sent });
    const [row] = await stored();
    assert.equal(row.status, "paid");
    assert.deepEqual(row.payment_source, expected);
  }
});

test("a retry that succeeds clears the earlier failure from the row", async () => {
  const { save, stored } = await backend();
  await save(FAILED);
  await save(PAID);
  const [row] = await stored();
  assert.equal(row.status, "paid");
  assert.equal(row.failed_at, undefined);
  assert.equal(row.failed_reason, undefined);
});

test("a paid attempt that later fails keeps no paid date", async () => {
  const { save, stored } = await backend();
  await save(PAID);
  await save({ ...FAILED, updated_at: PAID.updated_at + 1 });
  const [row] = await stored();
  assert.equal(row.status, "failed");
  assert.equal(row.paid_at, undefined);
  assert.equal(row.failed_at, FAILED.failed_at);
  assert.deepEqual(row.failed_reason, FAILED.failed_reason);
});

test("a failed attempt that is pending again keeps no failure details", async () => {
  const { save, stored } = await backend();
  await save(FAILED);
  await save({ status: "pending", updated_at: FAILED.updated_at + 1 });
  const [row] = await stored();
  assert.equal(row.status, "pending");
  assert.equal(row.failed_at, undefined);
  assert.equal(row.failed_reason, undefined);
});

test("a newer update with the same status that omits its details does not erase them", async () => {
  const paid = await backend();
  await paid.save(PAID);
  await paid.save({ status: "paid", updated_at: PAID.updated_at + 1 });
  const [paidRow] = await paid.stored();
  assert.equal(paidRow.updated_at, PAID.updated_at + 1);
  assert.equal(paidRow.paid_at, PAID.paid_at);

  const failed = await backend();
  await failed.save(FAILED);
  await failed.save({ status: "failed", updated_at: FAILED.updated_at + 1 });
  const [failedRow] = await failed.stored();
  assert.equal(failedRow.updated_at, FAILED.updated_at + 1);
  assert.equal(failedRow.failed_at, FAILED.failed_at);
  assert.deepEqual(failedRow.failed_reason, FAILED.failed_reason);
});

test("an older update delivered late does not overwrite a newer one", async () => {
  const { save, stored } = await backend();
  await save(PAID);
  const before = await stored();
  await save();
  await save(FAILED);
  assert.deepEqual(await stored(), before);
});

test("with equal timestamps a paid attempt stays paid, whichever update arrives last", async () => {
  const updated_at = PAID.updated_at;
  for (const late of [{ ...FAILED, updated_at }, { status: "pending", updated_at }]) {
    const { save, stored } = await backend();
    await save(PAID);
    const before = await stored();
    await save(late);
    assert.deepEqual(await stored(), before, `paid then ${late.status}`);
    assert.equal(before[0].status, "paid");
    assert.equal(before[0].failed_at, undefined);
    assert.equal(before[0].failed_reason, undefined);
  }

  const { save, stored } = await backend();
  await save({ ...FAILED, updated_at });
  await save(PAID);
  const [row] = await stored();
  assert.equal(row.status, "paid");
  assert.equal(row.failed_at, undefined);
  assert.equal(row.failed_reason, undefined);
});

test("with equal timestamps a failed attempt is not put back to pending, whichever update arrives last", async () => {
  const pending = { status: "pending", updated_at: FAILED.updated_at };

  const late = await backend();
  await late.save(FAILED);
  const before = await late.stored();
  await late.save(pending);
  assert.deepEqual(await late.stored(), before, "failed then pending");
  assert.equal(before[0].status, "failed");
  assert.deepEqual(before[0].failed_reason, FAILED.failed_reason);

  const inOrder = await backend();
  await inOrder.save(pending);
  await inOrder.save(FAILED);
  const [row] = await inOrder.stored();
  assert.equal(row.status, "failed");
  assert.deepEqual(row.failed_reason, FAILED.failed_reason);
});

test("an ignored older update still links a user created after the newer one, and changes nothing else", async () => {
  const { t, save, stored } = await backend({ withUser: false });
  await save(PAID);
  const [before] = await stored();
  assert.equal(before.userId, undefined);

  await signIn(t, "ada@example.com");
  const user = await t.run((ctx) => ctx.db.query("users").first());
  await save(FAILED);
  assert.deepEqual(await stored(), [{ ...before, userId: user._id }]);
});

test("an ignored update naming a different payer links nobody and changes nothing", async () => {
  const { save, stored } = await backend(); // ada has a users row, bob does not
  await save({ ...PAID, payer: { ...attempt().payer, email: "bob@example.com", user_id: "user_bob_example_com" } });
  const before = await stored();
  assert.equal(before[0].userId, undefined);

  await save(FAILED);
  assert.deepEqual(await stored(), before);
});

test("the same paid update delivered twice stores the same row as delivering it once", async () => {
  const { save, stored } = await backend();
  await save(PAID);
  const once = await stored();
  assert.equal(once.length, 1);
  await save(PAID);
  assert.deepEqual(await stored(), once);
});
