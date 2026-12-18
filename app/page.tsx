import { fetchQuery } from "convex/nextjs";
import { api } from "@/convex/_generated/api";
import Header from "./components/Header";
import Hero from "./components/Hero";
import PromoBanner from "./components/PromoBanner";
import ProductGrid from "./components/ProductGrid";
import Features from "./components/Features";
import Newsletter from "./components/Newsletter";
import Footer from "./components/Footer";

export const dynamic = "force-dynamic";

export default async function Home() {
  const products = await fetchQuery(api.products.list, {});
  const featuredProducts = products.slice(0, 10);
  const newProducts = products.slice(10, 17);

  return (
    <div className="flex min-h-screen flex-col bg-white dark:bg-slate-900">
      <Header />
      <PromoBanner />
      <main className="flex-1">
        <Hero />
        <ProductGrid
          products={featuredProducts}
          title="Featured Products"
          subtitle="Handpicked selection of our most popular items"
        />
        <Features />
        {newProducts.length > 0 && (
          <ProductGrid
            products={newProducts}
            title="New Arrivals"
            subtitle="Discover our latest additions to the collection"
          />
        )}
        <Newsletter />
      </main>
      <Footer />
    </div>
  );
}
