"use client";

import { useEffect } from "react";
import { useRouter } from "next/navigation";
import { useConvexAuth, useQuery } from "convex/react";
import { api } from "@/convex/_generated/api";

export const FORBIDDEN_MESSAGE =
  "Forbidden: You do not have administrator privileges.";

export type AdminGate = "loading" | "denied" | "admin";

/**
 * UI gate for admin pages. This only decides what to render: every admin
 * query/mutation is authorized again inside Convex (requireAdmin*), so a user
 * who bypasses this gate still gets "Forbidden" from the server. Admin data
 * queries must pass "skip" until the gate is "admin".
 */
export function useAdminGate(redirectPath: string): AdminGate {
  const router = useRouter();
  const { isLoading, isAuthenticated } = useConvexAuth();
  const isAdmin = useQuery(api.users.checkIsAdmin, isAuthenticated ? {} : "skip");

  useEffect(() => {
    if (!isLoading && !isAuthenticated) {
      router.push(`/login?redirect=${encodeURIComponent(redirectPath)}`);
    }
  }, [isLoading, isAuthenticated, router, redirectPath]);

  if (isLoading || !isAuthenticated || isAdmin === undefined) return "loading";
  return isAdmin ? "admin" : "denied";
}
