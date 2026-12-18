import Header from "../../components/Header";
import Footer from "../../components/Footer";
import ProductDetailClient from "./ProductDetailClient";
import { notFound } from "next/navigation";
import { fetchQuery } from "convex/nextjs";
import { api } from "@/convex/_generated/api";

export const dynamic = "force-dynamic";

export default async function ProductPage({
  params,
}: {
  params: Promise<{ id: string }>;
}) {
  const { id } = await params;
  // api.products.get normalizes the id server-side and returns null for
  // malformed or unknown ids (no raw lookup by client-supplied string).
  const product = await fetchQuery(api.products.get, { id: id.slice(0, 64) });

  if (!product) {
    notFound();
  }

  return (
    <div className="flex min-h-screen flex-col bg-white dark:bg-slate-900">
      <Header />
      <main className="flex-1">
        <ProductDetailClient product={product} />
      </main>
      <Footer />
    </div>
  );
}
