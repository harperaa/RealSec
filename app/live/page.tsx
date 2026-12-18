import { fetchQuery } from "convex/nextjs";
import Header from "../components/Header";
import Footer from "../components/Footer";
import { api } from "@/convex/_generated/api";

export const dynamic = "force-dynamic";

export default async function LivePage() {
  // Public read of the broadcast. Changing it is admin-only (api.stream.update),
  // and the video id is validated as an 11-char YouTube id before it is stored.
  const config = await fetchQuery(api.stream.getPublic, {});

  return (
    <div className="flex min-h-screen flex-col bg-white dark:bg-slate-900">
      <Header />
      <main className="flex-1">
        <section className="border-b border-slate-200 bg-gradient-to-br from-primary-500 via-primary-600 to-secondary-600 dark:border-slate-800">
          <div className="container mx-auto px-4 py-12 md:py-16">
            <div className="mx-auto max-w-4xl text-center">
              <div className="mb-4 inline-flex items-center gap-2 rounded-full bg-red-600 px-3 py-1 text-sm font-semibold text-white">
                <span className="h-2 w-2 animate-pulse rounded-full bg-white"></span>
                LIVE
              </div>
              <h1 className="mb-4 text-3xl font-bold tracking-tight text-white md:text-4xl">
                {config.title}
              </h1>
              <p className="text-lg text-primary-50">
                Tune in to our live shopping stream for real-time product demos
                and exclusive drops.
              </p>
            </div>
          </div>
        </section>

        <section className="container mx-auto px-4 py-12">
          <div className="mx-auto max-w-4xl">
            <div className="aspect-video w-full overflow-hidden rounded-xl border border-slate-200 bg-black shadow-lg dark:border-slate-800">
              <iframe
                className="h-full w-full"
                src={`https://www.youtube.com/embed/${encodeURIComponent(config.liveVideoId)}`}
                title={config.title}
                allow="accelerometer; autoplay; clipboard-write; encrypted-media; gyroscope; picture-in-picture"
                allowFullScreen
              ></iframe>
            </div>
            <p className="mt-4 text-center text-sm text-slate-500 dark:text-slate-400">
              Now streaming · RealSec Live productions
            </p>
          </div>
        </section>
      </main>
      <Footer />
    </div>
  );
}
