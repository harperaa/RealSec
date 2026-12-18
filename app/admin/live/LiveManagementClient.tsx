"use client";

import { useState } from "react";
import Link from "next/link";
import { useMutation, useQuery } from "convex/react";
import { api } from "@/convex/_generated/api";
import { errorMessage } from "@/lib/errors";
import AdminAccessDenied from "../AdminAccessDenied";
import { FORBIDDEN_MESSAGE, useAdminGate } from "../useAdminGate";

export default function LiveManagementClient() {
  const gate = useAdminGate("/admin/live");
  // Both calls are admin-only on the server (requireAdmin*): unlike the
  // original, a customer can neither read the config nor rewrite the stream.
  const config = useQuery(api.stream.adminGet, gate === "admin" ? {} : "skip");
  const updateStream = useMutation(api.stream.update);
  const [videoId, setVideoId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [message, setMessage] = useState<string | null>(null);

  const handleUpdate = async () => {
    setError(null);
    setMessage(null);
    try {
      const data = await updateStream({
        liveVideoId: (videoId ?? config?.liveVideoId ?? "").trim(),
      });
      setMessage(data.message || "Broadcast updated.");
    } catch (err) {
      setError(errorMessage(err, "An error occurred while updating the stream."));
    }
  };

  if (gate === "loading" || (gate === "admin" && config === undefined)) {
    return (
      <section className="container mx-auto px-4 py-16">
        <div className="mx-auto max-w-3xl text-center text-slate-600 dark:text-slate-400">
          Loading stream...
        </div>
      </section>
    );
  }

  if (gate === "denied") {
    return <AdminAccessDenied message={FORBIDDEN_MESSAGE} />;
  }

  return (
    <section className="container mx-auto px-4 py-12">
      <div className="mx-auto max-w-3xl">
        {error && (
          <div className="mb-6 rounded-lg border border-red-200 bg-red-50 p-4 text-red-700 dark:border-red-800 dark:bg-red-900/20 dark:text-red-300">
            {error}
          </div>
        )}
        {message && (
          <div className="mb-6 rounded-lg border border-emerald-200 bg-emerald-50 p-4 text-emerald-700 dark:border-emerald-800 dark:bg-emerald-900/20 dark:text-emerald-300">
            {message}
          </div>
        )}

        {config && (
          <div className="space-y-6 rounded-xl border border-slate-200 bg-white p-6 dark:border-slate-700 dark:bg-slate-800/50">
            <div>
              <h2 className="text-xl font-semibold text-slate-900 dark:text-slate-100">
                {config.title}
              </h2>
              <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
                Currently broadcasting video{" "}
                <code className="font-mono">{config.liveVideoId}</code>
              </p>
            </div>

            <dl className="grid grid-cols-1 gap-3 rounded-lg bg-slate-50 p-4 text-sm dark:bg-slate-900/40">
              <div className="flex flex-col">
                <dt className="font-medium text-slate-500 dark:text-slate-400">
                  RTMP ingest URL
                </dt>
                <dd className="font-mono text-slate-900 dark:text-slate-100">
                  {config.rtmpUrl}
                </dd>
              </div>
              <div className="flex flex-col">
                <dt className="font-medium text-slate-500 dark:text-slate-400">
                  Stream key
                </dt>
                {/* Masked server-side; the full key never reaches the browser. */}
                <dd className="font-mono text-slate-900 dark:text-slate-100">
                  {config.streamKeyMasked}
                </dd>
              </div>
            </dl>

            <div>
              <label
                htmlFor="videoId"
                className="mb-2 block text-sm font-medium text-slate-700 dark:text-slate-300"
              >
                Featured YouTube video ID
              </label>
              <input
                id="videoId"
                type="text"
                value={videoId ?? config.liveVideoId}
                onChange={(e) => setVideoId(e.target.value)}
                maxLength={11}
                pattern="[A-Za-z0-9_\-]{11}"
                className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-slate-900 focus:border-primary-500 focus:outline-none dark:border-slate-600 dark:bg-slate-900 dark:text-slate-100"
              />
            </div>

            <button
              onClick={handleUpdate}
              className="rounded-lg bg-primary-600 px-5 py-2.5 font-medium text-white transition-colors hover:bg-primary-700"
            >
              Update stream
            </button>
          </div>
        )}

        <div className="mt-6">
          <Link
            href="/live"
            className="text-sm font-medium text-primary-600 hover:underline dark:text-primary-400"
          >
            View public stream →
          </Link>
        </div>
      </div>
    </section>
  );
}
