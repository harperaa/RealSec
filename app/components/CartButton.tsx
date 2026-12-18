"use client";

import Link from "next/link";
import { useConvexAuth, useQuery } from "convex/react";
import { api } from "@/convex/_generated/api";
import { useAuth } from "@/hooks/useAuth";
import { useMounted } from "@/hooks/useMounted";

export default function CartButton() {
  const mounted = useMounted();
  const { user } = useAuth();
  const { isAuthenticated } = useConvexAuth();
  // Live Convex subscription replaces the 5-second polling loop.
  const cart = useQuery(api.cart.get, isAuthenticated ? {} : "skip");
  const isLoading = cart === undefined;
  const cartCount = (cart?.cartItems ?? []).reduce((sum, item) => sum + item.quantity, 0);

  if (!mounted) {
    return null;
  }

  if (!user) {
    return null;
  }

  return (
    <Link
      href="/cart"
      className="relative cursor-pointer rounded-full p-2 text-slate-700 transition-colors hover:bg-slate-100 hover:text-primary-600 dark:text-slate-300 dark:hover:bg-slate-800 dark:hover:text-primary-400"
      aria-label="Shopping cart"
    >
      <svg
        className="h-6 w-6"
        fill="none"
        stroke="currentColor"
        viewBox="0 0 24 24"
      >
        <path
          strokeLinecap="round"
          strokeLinejoin="round"
          strokeWidth={2}
          d="M3 3h2l.4 2M7 13h10l4-8H5.4M7 13L5.4 5M7 13l-2.293 2.293c-.63.63-.184 1.707.707 1.707H17m0 0a2 2 0 100 4 2 2 0 000-4zm-8 2a2 2 0 11-4 0 2 2 0 014 0z"
        />
      </svg>
      {!isLoading && cartCount > 0 && (
        <span className="absolute right-0 top-0 flex h-5 w-5 items-center justify-center rounded-full bg-primary-600 text-xs font-semibold text-white">
          {cartCount > 99 ? "99+" : cartCount}
        </span>
      )}
    </Link>
  );
}
