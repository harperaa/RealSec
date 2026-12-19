import { v } from "convex/values";
import { mutation, query } from "./_generated/server";
import { fail, requireAdmin, requireAdminQuery } from "./lib/store";

const MAX_XML_BYTES = 10_000;
const ID_RE = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/;

/** Decode only XML's five predefined entities. Nothing else is expanded. */
function decodeText(s: string): string {
  return s
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&amp;/g, "&");
}

// scorecard:start suppliers-import
/**
 * Minimal, non-resolving parser for the flat supplier order document:
 *   <?xml ...?><order><supplierId/><orderId/><total/><notes/></order>
 * Any DTD, entity declaration, processing instruction other than the XML
 * declaration, CDATA or unknown structure is rejected, so external entities
 * (XXE) and entity expansion cannot happen.
 */
function parseSupplierOrder(xml: string) {
  if (xml.length > MAX_XML_BYTES) fail("XML document is too large.");
  if (/<!/.test(xml)) fail("Failed to parse XML: DTDs, entities and CDATA are not allowed.");
  const body = xml.replace(/^﻿?\s*<\?xml[^?]*\?>/, "").trim();
  if (/<\?/.test(body)) fail("Failed to parse XML: processing instructions are not allowed.");
  const root = /^<order>([\s\S]*)<\/order>$/.exec(body);
  if (!root) fail("Invalid XML structure. Expected root element <order>.");
  const fields: Record<string, string> = {};
  const re = /\s*<([A-Za-z]+)>([^<]*)<\/\1>\s*/y;
  let m: RegExpExecArray | null;
  let consumed = 0;
  while ((m = re.exec(root[1])) !== null) {
    if (!["supplierId", "orderId", "total", "notes"].includes(m[1]) || m[1] in fields)
      fail("Invalid XML structure. Unexpected element.");
    fields[m[1]] = decodeText(m[2]).trim();
    consumed = re.lastIndex;
  }
  if (root[1].slice(consumed).trim() !== "") fail("Failed to parse XML: unexpected content.");
  return fields;
}
// scorecard:end suppliers-import

export const adminList = query({
  args: {},
  handler: async (ctx) => {
    await requireAdminQuery(ctx);
    const rows = await ctx.db
      .query("supplierOrders")
      .withIndex("byChannel", (q) => q.eq("channel", "XML_IMPORT"))
      .order("desc")
      .take(200);
    return rows.map((o) => ({
      id: o._id as string,
      supplierId: o.supplierId,
      orderId: o.orderId,
      total: o.total,
      notes: o.notes ?? null,
      createdAt: new Date(o.createdAt).toISOString(),
    }));
  },
});

export const importOrder = mutation({
  args: { xml: v.string() },
  handler: async (ctx, { xml }) => {
    await requireAdmin(ctx);
    if (!xml.trim()) fail("Empty request body. Please provide XML data.");
    const f = parseSupplierOrder(xml);
    if (!f.supplierId || !f.orderId) fail("Missing required fields: supplierId and orderId.");
    if (!ID_RE.test(f.supplierId) || !ID_RE.test(f.orderId))
      fail("supplierId and orderId may only contain letters, digits, '.', '_' and '-'.");
    const total = f.total ? Number(f.total) : 0;
    if (!Number.isFinite(total) || total < 0 || total > 1e9) fail("total must be a non-negative number.");
    const notes = f.notes ? f.notes.slice(0, 1000) : undefined;
    const createdAt = Date.now();
    const id = await ctx.db.insert("supplierOrders", {
      supplierId: f.supplierId,
      orderId: f.orderId,
      total,
      notes,
      channel: "XML_IMPORT",
      createdAt,
    });
    return {
      message: "Supplier order imported successfully.",
      order: {
        id: id as string,
        supplierId: f.supplierId,
        orderId: f.orderId,
        total,
        notes: notes ?? null,
        createdAt: new Date(createdAt).toISOString(),
      },
    };
  },
});
