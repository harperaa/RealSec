"use client";

import Link from "next/link";
import { useQuery, usePaginatedQuery } from "convex/react";
import { api } from "@/convex/_generated/api";
import { IconShieldCheck, IconShieldLock } from "@tabler/icons-react";

/**
 * SIEM Console — RealSec's secured port of the OopsSec `/monitoring/siem` page.
 *
 * OopsSec served this path with NO real authentication: a fake login form
 * accepting hardcoded `root`/`admin`, a forgeable `siem_session` cookie, and a
 * logs API that streamed the raw `logs/app.log` file (which leaked plaintext
 * passwords). See scripts/attacks/03-plaintext-password-in-logs.test.mjs.
 *
 * RealSec keeps the same path and SIEM look but strips every vulnerable part:
 *   - no login form and no hardcoded credentials;
 *   - access is admin-only, decided server-side (checkIsAdmin → verified
 *     ADMIN_EMAIL in Convex) and enforced again by every query it reads;
 *   - anonymous callers are redirected to sign-in by proxy.ts before this
 *     renders, and signed-in non-admins get the Access Denied view below;
 *   - it shows structured securityEvents (blocked attack attempts the app's
 *     controls recorded), never a raw log file, and renders no secrets.
 *
 * This is the same data as the full dashboard at /dashboard/security.
 */

const LEVEL = {
  critical: { label: "ERROR", cls: "bg-red-900/40 text-red-400" },
  high: { label: "ERROR", cls: "bg-red-900/40 text-red-400" },
  medium: { label: "WARN", cls: "bg-yellow-900/40 text-yellow-400" },
  low: { label: "INFO", cls: "bg-blue-900/40 text-blue-400" },
} as const;

export default function SiemConsolePage() {
  const isAdmin = useQuery(api.users.checkIsAdmin);
  const { results: events, status } = usePaginatedQuery(
    api.security.listSecurityEvents,
    isAdmin ? {} : "skip",
    { initialNumItems: 100 }
  );

  if (isAdmin === undefined) {
    return (
      <Shell>
        <p className="px-6 py-10 text-center font-mono text-sm text-slate-600">
          Authenticating…
        </p>
      </Shell>
    );
  }

  if (!isAdmin) {
    return (
      <Shell>
        <div className="flex flex-col items-center gap-4 px-6 py-20 text-center">
          <IconShieldLock className="h-10 w-10 text-red-400" />
          <h2 className="font-mono text-lg font-bold text-red-400">Access Denied</h2>
          <p className="max-w-md font-mono text-sm text-slate-400">
            The SIEM Console is restricted to administrators. Your account does not
            have the required role.
          </p>
          <Link
            href="/dashboard"
            className="font-mono text-xs text-cyan-400 hover:text-cyan-300"
          >
            Return to dashboard
          </Link>
        </div>
      </Shell>
    );
  }

  const loading = status === "LoadingFirstPage";

  return (
    <Shell entries={events.length} live>
      <div className="px-6 py-4">
        <p className="mb-4 font-mono text-xs text-slate-500">
          Blocked attack attempts recorded by RealSec&apos;s controls (CSRF, rate
          limiting, prompt-injection, and other guards). Same data as the{" "}
          <Link href="/dashboard/security" className="text-cyan-400 hover:text-cyan-300">
            full security dashboard
          </Link>
          .
        </p>
        <div className="overflow-x-auto">
          <table className="w-full font-mono text-sm">
            <thead>
              <tr className="border-b border-slate-800 text-left text-xs font-medium text-slate-500">
                <th className="py-2 pr-4">Timestamp</th>
                <th className="py-2 pr-4">Level</th>
                <th className="py-2">Message</th>
              </tr>
            </thead>
            <tbody>
              {loading && (
                <tr>
                  <td colSpan={3} className="py-10 text-center text-xs text-slate-600">
                    Loading logs…
                  </td>
                </tr>
              )}
              {!loading && events.length === 0 && (
                <tr>
                  <td colSpan={3} className="py-10 text-center text-xs text-slate-600">
                    No security events recorded.
                  </td>
                </tr>
              )}
              {events.map((e) => {
                const level = LEVEL[e.severity as keyof typeof LEVEL] ?? LEVEL.low;
                const message = [
                  e.eventType.replace(/_/g, " "),
                  e.metadata.endpoint,
                  e.metadata.errorMessage,
                ]
                  .filter(Boolean)
                  .join(" — ");
                return (
                  <tr
                    key={e._id}
                    className="border-b border-slate-800/50 hover:bg-slate-800/30"
                  >
                    <td className="py-2 pr-4 align-top text-xs whitespace-nowrap text-slate-500">
                      {new Date(e.timestamp).toLocaleString()}
                    </td>
                    <td className="py-2 pr-4 align-top">
                      <span
                        className={`rounded px-1.5 py-0.5 text-[10px] font-semibold ${level.cls}`}
                      >
                        {level.label}
                      </span>
                    </td>
                    <td className="max-w-2xl py-2 align-top text-xs break-all text-slate-300">
                      {message}
                      {e.metadata.ipAddress ? (
                        <span className="text-slate-600"> (ip {e.metadata.ipAddress})</span>
                      ) : null}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>
    </Shell>
  );
}

function Shell({
  children,
  entries,
  live = false,
}: {
  children: React.ReactNode;
  entries?: number;
  live?: boolean;
}) {
  return (
    <div className="min-h-screen bg-[#0a0e17] text-slate-200">
      <header className="flex items-center justify-between border-b border-slate-700/50 bg-[#111827] px-6 py-3">
        <div className="flex items-center gap-2">
          <IconShieldCheck className="h-6 w-6 text-cyan-400" />
          <h1 className="font-mono text-lg font-bold text-cyan-400">SIEM Console</h1>
          <span className="rounded border border-slate-700 bg-slate-800 px-2 py-0.5 text-xs text-slate-500">
            v1.0.0
          </span>
        </div>
        <div className="flex items-center gap-4">
          <Link
            href="/dashboard/security"
            className="font-mono text-xs text-slate-400 hover:text-cyan-400"
          >
            Full dashboard
          </Link>
          <span className="flex items-center gap-1.5 font-mono text-xs text-slate-400">
            <span
              className={`h-2 w-2 rounded-full ${live ? "bg-green-400" : "bg-slate-600"}`}
            />
            {live ? "LIVE" : "—"}
          </span>
          {entries !== undefined && (
            <span className="font-mono text-xs text-slate-500">{entries} entries</span>
          )}
        </div>
      </header>
      {children}
    </div>
  );
}
