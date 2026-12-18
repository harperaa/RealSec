/**
 * Challenge 24: XXE in the supplier order import.
 * Writeup: https://koadt.github.io/oss-oopssec-store/posts/xxe-supplier-order-import
 *
 * OopsSec: the XML importer resolves external entities, so a DOCTYPE with
 * `SYSTEM "file:///..."` reads server files into the response.
 * RealSec control: convex/suppliers.ts `importOrder` is admin-only and uses a
 * tiny allow-list parser: any `<!` (DOCTYPE, ENTITY, CDATA) or processing
 * instruction after the prolog is rejected, only four known child elements
 * are accepted, and values are validated.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { ADMIN_EMAIL, assertNoLeak, convexApi, newBackend, rejects, signIn } from "./lib.mjs";

const XXE = `<?xml version="1.0"?><!DOCTYPE order [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><order><supplierId>S1</supplierId><orderId>O1</orderId><notes>&xxe;</notes></order>`;
const LAUGHS = `<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;&lol;&lol;">]><order><supplierId>S1</supplierId><orderId>O1</orderId><notes>&lol2;</notes></order>`;
const CDATA = `<order><supplierId>S1</supplierId><orderId>O1</orderId><notes><![CDATA[<script>]]></notes></order>`;
const PARAM = `<?xml version="1.0"?><!DOCTYPE order [<!ENTITY % ext SYSTEM "http://169.254.169.254/latest/meta-data/"> %ext;]><order/>`;

test("DTDs, entities and CDATA are refused before any parsing", async () => {
  const { api } = await convexApi();
  const t = await newBackend();
  const admin = await signIn(t, ADMIN_EMAIL);
  for (const xml of [XXE, LAUGHS, CDATA, PARAM]) {
    await rejects(admin.mutation(api.suppliers.importOrder, { xml }), "Failed to parse XML: DTDs, entities and CDATA are not allowed.");
  }
  await rejects(
    admin.mutation(api.suppliers.importOrder, { xml: `<order><?php system('id') ?><supplierId>S1</supplierId></order>` }),
    "processing instructions are not allowed",
  );
  assert.equal((await t.run((ctx) => ctx.db.query("supplierOrders").collect())).length, 0);
});

test("unknown elements are refused and valid imports echo only their own fields", async () => {
  const { api } = await convexApi();
  const t = await newBackend();
  const admin = await signIn(t, ADMIN_EMAIL);
  await rejects(admin.mutation(api.suppliers.importOrder, { xml: `<order><supplierId>S1</supplierId><orderId>O1</orderId><secret>x</secret></order>` }), "Unexpected element");
  await rejects(admin.mutation(api.suppliers.importOrder, { xml: `<order><supplierId>S1</supplierId><orderId>O1</orderId><secret/></order>` }), "Failed to parse XML");
  const ok = await admin.mutation(api.suppliers.importOrder, {
    xml: `<?xml version="1.0"?><order><supplierId>S1</supplierId><orderId>O1</orderId><total>12.5</total><notes>hi</notes></order>`,
  });
  assert.deepEqual([ok.order.supplierId, ok.order.orderId, ok.order.total, ok.order.notes], ["S1", "O1", 12.5, "hi"]);
  assertNoLeak(JSON.stringify(ok));
});

test("only admins may import", async () => {
  const { api } = await convexApi();
  const t = await newBackend();
  const customer = await signIn(t, "mallory@example.com");
  await rejects(customer.mutation(api.suppliers.importOrder, { xml: "<order/>" }), "Forbidden");
});
