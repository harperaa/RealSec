"use client";

import { useClerk, useUser } from "@clerk/nextjs";
import { useConvexAuth, useQuery } from "convex/react";
import { api } from "@/convex/_generated/api";

export interface StoreUser {
  id: string;
  email: string;
  role: "ADMIN" | "CUSTOMER";
}

/**
 * Same shape as the OopsSec `useAuth()` hook, backed by Clerk instead of a
 * localStorage copy of a hand-rolled JWT. `role` is for display only: every
 * admin action is authorized again on the server (Convex `requireAdmin`).
 */
export function useAuth() {
  const { user: clerkUser, isLoaded } = useUser();
  const { isAuthenticated } = useConvexAuth();
  const { signOut } = useClerk();
  const isAdmin = useQuery(api.users.checkIsAdmin, isAuthenticated ? {} : "skip");

  const user: StoreUser | null =
    isLoaded && clerkUser
      ? {
          id: clerkUser.id,
          email: clerkUser.primaryEmailAddress?.emailAddress ?? "",
          role: isAdmin ? "ADMIN" : "CUSTOMER",
        }
      : null;

  const logout = async () => {
    await signOut();
  };

  return { user, isLoaded, logout };
}
