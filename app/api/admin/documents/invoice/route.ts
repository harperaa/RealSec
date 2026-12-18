import { NextRequest, NextResponse } from "next/server";
import { auth } from "@clerk/nextjs/server";
import { ConvexHttpClient } from "convex/browser";
import { api } from "@/convex/_generated/api";
import { withRateLimit } from "@/lib/withRateLimit";
import { renderInvoicePdf } from "@/lib/invoicePdf";

const NOT_FOUND = { error: "File not found" };

// scorecard:start documents-invoice
/**
 * GET /api/admin/documents/invoice?order=ORD-001 — invoice PDF for the admin
 * document repository.
 *
 * Replaces the OopsSec `/api/files?file=…` reader (path traversal): there is no
 * filesystem path at all. The order number must match `ORD-<digits>`, the
 * caller's Clerk session is forwarded to Convex, Convex re-checks that the
 * caller is the admin, and the PDF is rendered in memory.
 */
async function handler(request: NextRequest) {
  const order = request.nextUrl.searchParams.get("order") ?? "";
  if (!/^ORD-\d{1,9}$/.test(order)) {
    return NextResponse.json(NOT_FOUND, { status: 404 });
  }

  const { userId, getToken } = await auth();
  if (!userId) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }
  const token = await getToken({ template: "convex" });
  const url = process.env.NEXT_PUBLIC_CONVEX_URL;
  if (!token || !url) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  try {
    const convex = new ConvexHttpClient(url);
    convex.setAuth(token);
    if (!(await convex.query(api.users.checkIsAdmin, {}))) {
      return NextResponse.json({ error: "Forbidden" }, { status: 403 });
    }
    const data = await convex.query(api.orders.invoiceData, { id: order });
    if (!data) return NextResponse.json(NOT_FOUND, { status: 404 });
    // scorecard:end documents-invoice
    const pdf = await renderInvoicePdf(data);
    return new NextResponse(Buffer.from(pdf), {
      headers: {
        "Content-Type": "application/pdf",
        "Content-Disposition": `inline; filename="invoice-${order}.pdf"`,
        "Cache-Control": "private, no-store",
      },
    });
  } catch {
    return NextResponse.json(
      { error: "Failed to load file" },
      { status: 500 }
    );
  }
}

export const GET = withRateLimit(handler, { points: 30, duration: 60 });
export const runtime = "nodejs";
