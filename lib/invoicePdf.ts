import "server-only";
import { PDFDocument, rgb, StandardFonts } from "pdf-lib";

export interface InvoiceData {
  orderId: string;
  createdAt: number;
  customerName: string;
  customerEmail: string;
  address: {
    street: string;
    city: string;
    state: string;
    zipCode: string;
    country: string;
  };
  items: { name: string; quantity: number; price: number }[];
  total: number;
}

/** The standard PDF fonts only encode WinAnsi; keep printable ASCII. */
function safe(text: string, max = 80): string {
  const ascii = text.replace(/[^\x20-\x7e]/g, "?");
  return ascii.length > max ? ascii.slice(0, max) + "..." : ascii;
}

/**
 * Render an order invoice in memory (same layout as the OopsSec invoice).
 * Nothing is written to disk, so there is no invoice directory to traverse.
 */
export async function renderInvoicePdf(data: InvoiceData): Promise<Uint8Array> {
  const pdfDoc = await PDFDocument.create();
  const page = pdfDoc.addPage([612, 792]);
  const { height } = page.getSize();
  const helvetica = await pdfDoc.embedFont(StandardFonts.Helvetica);
  const helveticaBold = await pdfDoc.embedFont(StandardFonts.HelveticaBold);
  const text = (value: string, x: number, y: number, size = 10, bold = false) =>
    page.drawText(value, { x, y, size, font: bold ? helveticaBold : helvetica });

  let y = height - 50;
  page.drawText("OSS - OopsSec Store", { x: 180, y, size: 24, font: helveticaBold, color: rgb(0, 0, 0) });
  y -= 30;
  page.drawText("INVOICE", { x: 270, y, size: 14, font: helvetica, color: rgb(0.3, 0.3, 0.3) });

  y -= 40;
  text(`Invoice Number: ${safe(data.orderId)}`, 50, y);
  y -= 15;
  const date = new Date(data.createdAt).toLocaleDateString("en-US", {
    year: "numeric",
    month: "long",
    day: "numeric",
  });
  text(`Date: ${date}`, 50, y);

  y -= 30;
  text("Bill To:", 50, y, 12, true);
  y -= 18;
  text(safe(data.customerName), 50, y);
  y -= 15;
  text(safe(data.customerEmail), 50, y);
  y -= 15;
  text(safe(data.address.street), 50, y);
  y -= 15;
  text(safe(`${data.address.city}, ${data.address.state} ${data.address.zipCode}`), 50, y);
  y -= 15;
  text(safe(data.address.country), 50, y);

  y -= 30;
  text("Order Items:", 50, y, 12, true);
  y -= 20;
  text("Item", 50, y, 10, true);
  text("Qty", 350, y, 10, true);
  text("Price", 400, y, 10, true);
  text("Total", 480, y, 10, true);
  y -= 5;
  page.drawLine({ start: { x: 50, y }, end: { x: 550, y }, thickness: 1, color: rgb(0.7, 0.7, 0.7) });

  y -= 15;
  for (const item of data.items.slice(0, 30)) {
    text(safe(item.name, 40), 50, y);
    text(String(item.quantity), 350, y);
    text(`$${item.price.toFixed(2)}`, 400, y);
    text(`$${(item.quantity * item.price).toFixed(2)}`, 480, y);
    y -= 18;
  }

  page.drawLine({ start: { x: 50, y }, end: { x: 550, y }, thickness: 1, color: rgb(0.7, 0.7, 0.7) });
  y -= 20;
  text("Total:", 400, y, 12, true);
  text(`$${data.total.toFixed(2)}`, 480, y, 12, true);

  y -= 50;
  page.drawText("Thank you for shopping with OopsSec Store!", {
    x: 180,
    y,
    size: 8,
    font: helvetica,
    color: rgb(0.5, 0.5, 0.5),
  });

  return await pdfDoc.save();
}
