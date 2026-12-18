"use client";

import { useState, useEffect } from "react";
import { useRouter } from "next/navigation";
import Link from "next/link";
import Image from "next/image";
import { useConvexAuth, useMutation, useQuery } from "convex/react";
import { api } from "@/convex/_generated/api";
import { errorMessage } from "@/lib/errors";

const COUPON_STORAGE_KEY = "checkout_coupon";

export default function CheckoutClient() {
  const { isAuthenticated, isLoading: authLoading } = useConvexAuth();
  const cartData = useQuery(api.cart.get, isAuthenticated ? {} : "skip");
  const userData = useQuery(api.profile.get, isAuthenticated ? {} : "skip");
  const createOrder = useMutation(api.orders.create);
  const previewCoupon = useMutation(api.orders.previewCoupon);
  const [isProcessing, setIsProcessing] = useState(false);
  const [couponCode, setCouponCode] = useState("");
  const [couponOpen, setCouponOpen] = useState(false);
  const [couponApplying, setCouponApplying] = useState(false);
  const [couponError, setCouponError] = useState<string | null>(null);
  const [discountedTotal, setDiscountedTotal] = useState<number | null>(null);
  const [discountPercent, setDiscountPercent] = useState<number | null>(null);
  const router = useRouter();

  useEffect(() => {
    if (!authLoading && !isAuthenticated) {
      router.push("/login");
    }
  }, [authLoading, isAuthenticated, router]);

  // Restore a previously applied coupon. Only the code is trusted from
  // localStorage; the discount is always re-fetched from the server preview.
  useEffect(() => {
    if (!isAuthenticated) return;
    const saved = localStorage.getItem(COUPON_STORAGE_KEY);
    if (!saved) return;

    let code: string | null = null;
    try {
      const parsed = JSON.parse(saved) as { code?: unknown };
      code = typeof parsed.code === "string" ? parsed.code : null;
    } catch {
      code = null;
    }
    if (!code) {
      localStorage.removeItem(COUPON_STORAGE_KEY);
      return;
    }

    let cancelled = false;
    previewCoupon({ code })
      .then((result) => {
        if (cancelled) return;
        if (!result.ok) {
          localStorage.removeItem(COUPON_STORAGE_KEY);
          return;
        }
        setCouponCode(result.code);
        setDiscountPercent(result.discountPercent);
        setDiscountedTotal(result.discountedTotal);
        setCouponOpen(true);
      })
      .catch(() => {
        if (cancelled) return;
        localStorage.removeItem(COUPON_STORAGE_KEY);
      });
    return () => {
      cancelled = true;
    };
  }, [previewCoupon, isAuthenticated]);

  const isLoading =
    authLoading ||
    !isAuthenticated ||
    cartData === undefined ||
    userData === undefined;

  const handleApplyCoupon = async () => {
    if (!cartData || !couponCode.trim()) return;

    setCouponApplying(true);
    setCouponError(null);

    try {
      const result = await previewCoupon({ code: couponCode.trim() });
      if (!result.ok) {
        setCouponError(result.error);
        setDiscountedTotal(null);
        setDiscountPercent(null);
        return;
      }

      setDiscountedTotal(result.discountedTotal);
      setDiscountPercent(result.discountPercent);
      localStorage.setItem(
        COUPON_STORAGE_KEY,
        JSON.stringify({
          code: couponCode.trim(),
          discountPercent: result.discountPercent,
        })
      );
    } catch (error) {
      setCouponError(errorMessage(error, "Failed to apply coupon."));
      setDiscountedTotal(null);
      setDiscountPercent(null);
    } finally {
      setCouponApplying(false);
    }
  };

  const handleRemoveCoupon = () => {
    setDiscountedTotal(null);
    setDiscountPercent(null);
    setCouponCode("");
    setCouponError(null);
    localStorage.removeItem(COUPON_STORAGE_KEY);
  };

  const handlePayment = async () => {
    if (!cartData || cartData.cartItems.length === 0) {
      return;
    }

    setIsProcessing(true);
    try {
      const appliedCouponCode =
        discountedTotal !== null && couponCode.trim()
          ? couponCode.trim()
          : undefined;

      // No total is sent: the server prices the cart and consumes the coupon
      // atomically in one transaction.
      const order = await createOrder(
        appliedCouponCode ? { couponCode: appliedCouponCode } : {}
      );
      if (!order.ok) {
        // The coupon stopped being valid since the preview; no order was placed.
        localStorage.removeItem(COUPON_STORAGE_KEY);
        setCouponError(order.error);
        setDiscountedTotal(null);
        setDiscountPercent(null);
        setIsProcessing(false);
        return;
      }
      localStorage.removeItem(COUPON_STORAGE_KEY);
      router.push(`/order?id=${encodeURIComponent(order.id)}`);
    } catch (error) {
      console.error("Error processing payment:", error);
      alert("Failed to process payment. Please try again.");
      setIsProcessing(false);
    }
  };

  if (isLoading) {
    return (
      <section className="container mx-auto px-4 py-16">
        <div className="mx-auto max-w-4xl">
          <div className="flex items-center justify-center py-20">
            <div className="text-center">
              <div className="mb-4 inline-block h-8 w-8 animate-spin rounded-full border-4 border-solid border-primary-600 border-r-transparent"></div>
              <p className="text-slate-600 dark:text-slate-400">
                Loading checkout...
              </p>
            </div>
          </div>
        </div>
      </section>
    );
  }

  if (!cartData || cartData.cartItems.length === 0) {
    return (
      <section className="container mx-auto px-4 py-16">
        <div className="mx-auto max-w-4xl">
          <div className="rounded-2xl bg-white p-12 text-center shadow-sm dark:bg-slate-800">
            <h2 className="mb-3 text-2xl font-bold text-slate-900 dark:text-slate-100">
              Your cart is empty
            </h2>
            <p className="mb-8 text-slate-600 dark:text-slate-400">
              Add items to your cart before checkout.
            </p>
            <Link
              href="/cart"
              className="inline-block cursor-pointer rounded-xl bg-primary-600 px-6 py-3 font-semibold text-white shadow-md transition-all hover:bg-primary-700 hover:shadow-lg dark:bg-primary-500 dark:hover:bg-primary-600"
            >
              Back to Cart
            </Link>
          </div>
        </div>
      </section>
    );
  }

  return (
    <section className="container mx-auto px-4 py-8 lg:px-6 lg:py-12">
      <div className="mx-auto max-w-6xl">
        <div className="grid grid-cols-1 gap-8 lg:grid-cols-3">
          <div className="lg:col-span-2">
            <div className="mb-6">
              <Link
                href="/cart"
                className="inline-flex cursor-pointer items-center gap-2 text-sm font-medium text-primary-600 transition-colors hover:text-primary-700 dark:text-primary-400 dark:hover:text-primary-300"
              >
                <svg
                  className="h-4 w-4"
                  fill="none"
                  stroke="currentColor"
                  viewBox="0 0 24 24"
                >
                  <path
                    strokeLinecap="round"
                    strokeLinejoin="round"
                    strokeWidth={2}
                    d="M15 19l-7-7 7-7"
                  />
                </svg>
                Back to Cart
              </Link>
            </div>

            <div className="space-y-6">
              <div className="rounded-2xl border border-slate-200 bg-white p-6 shadow-sm dark:border-slate-700 dark:bg-slate-800">
                <h2 className="mb-4 text-xl font-bold text-slate-900 dark:text-slate-100">
                  Delivery Address
                </h2>
                {userData?.address ? (
                  <div className="space-y-2 text-slate-700 dark:text-slate-300">
                    <p className="font-semibold">
                      {userData.email.split("@")[0].charAt(0).toUpperCase() +
                        userData.email.split("@")[0].slice(1)}
                    </p>
                    <p>{userData.address.street}</p>
                    <p>
                      {userData.address.city}, {userData.address.state}{" "}
                      {userData.address.zipCode}
                    </p>
                    <p>{userData.address.country}</p>
                  </div>
                ) : (
                  <p className="text-slate-600 dark:text-slate-400">
                    No delivery address configured
                  </p>
                )}
              </div>

              <div className="rounded-2xl border border-slate-200 bg-white p-6 shadow-sm dark:border-slate-700 dark:bg-slate-800">
                <h2 className="mb-4 text-xl font-bold text-slate-900 dark:text-slate-100">
                  Order Items
                </h2>
                <div className="space-y-4">
                  {cartData.cartItems.map((item) => (
                    <div
                      key={item.id}
                      className="flex items-center gap-4 border-b border-slate-200 pb-4 last:border-b-0 last:pb-0 dark:border-slate-700"
                    >
                      <div className="relative aspect-square h-20 w-20 flex-shrink-0 overflow-hidden rounded-lg bg-slate-100 dark:bg-slate-700">
                        <Image
                          src={item.product.imageUrl}
                          alt={item.product.name}
                          fill
                          className="object-cover object-center"
                          sizes="80px"
                        />
                      </div>
                      <div className="flex-1">
                        <h3 className="font-semibold text-slate-900 dark:text-slate-100">
                          {item.product.name}
                        </h3>
                        <p className="text-sm text-slate-600 dark:text-slate-400">
                          Quantity: {item.quantity}
                        </p>
                      </div>
                      <div className="text-right">
                        <p className="font-bold text-slate-900 dark:text-slate-100">
                          ${(item.product.price * item.quantity).toFixed(2)}
                        </p>
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          </div>

          <div className="lg:col-span-1">
            <div className="sticky top-6 rounded-2xl border border-slate-200 bg-white p-6 shadow-sm dark:border-slate-700 dark:bg-slate-800">
              <h2 className="mb-6 text-xl font-bold text-slate-900 dark:text-slate-100">
                Order Summary
              </h2>

              <div className="mb-6 space-y-3">
                <div className="flex justify-between text-sm text-slate-600 dark:text-slate-400">
                  <span>Subtotal</span>
                  <span className="font-semibold text-slate-900 dark:text-slate-100">
                    ${cartData.total.toFixed(2)}
                  </span>
                </div>
                {discountedTotal !== null && discountPercent !== null && (
                  <div className="flex justify-between text-sm text-green-600 dark:text-green-400">
                    <span>Discount ({discountPercent}% off)</span>
                    <span className="font-semibold">
                      -${(cartData.total - discountedTotal).toFixed(2)}
                    </span>
                  </div>
                )}
                <div className="flex justify-between text-sm text-slate-600 dark:text-slate-400">
                  <span>Shipping</span>
                  <span className="font-semibold text-slate-900 dark:text-slate-100">
                    Free
                  </span>
                </div>
                <div className="flex justify-between text-sm text-slate-600 dark:text-slate-400">
                  <span>Tax</span>
                  <span className="font-semibold text-slate-900 dark:text-slate-100">
                    Included
                  </span>
                </div>
                <hr className="border-slate-200 dark:border-slate-700" />
                <div className="flex justify-between text-lg font-bold text-slate-900 dark:text-slate-100">
                  <span>Total</span>
                  <span className="text-primary-600 dark:text-primary-400">
                    ${(discountedTotal ?? cartData.total).toFixed(2)}
                  </span>
                </div>
              </div>

              <div className="mb-4">
                <button
                  type="button"
                  onClick={() => setCouponOpen((o) => !o)}
                  className="flex w-full cursor-pointer items-center justify-between text-sm font-medium text-primary-600 hover:text-primary-700 dark:text-primary-400 dark:hover:text-primary-300"
                >
                  <span>Have a promo code?</span>
                  <svg
                    className={`h-4 w-4 transition-transform ${couponOpen ? "rotate-180" : ""}`}
                    fill="none"
                    stroke="currentColor"
                    viewBox="0 0 24 24"
                  >
                    <path
                      strokeLinecap="round"
                      strokeLinejoin="round"
                      strokeWidth={2}
                      d="M19 9l-7 7-7-7"
                    />
                  </svg>
                </button>

                {couponOpen && (
                  <div className="mt-3 space-y-2">
                    {discountedTotal !== null && discountPercent !== null ? (
                      <div className="flex items-center justify-between rounded-lg border border-green-200 bg-green-50 px-3 py-2 dark:border-green-800 dark:bg-green-900/20">
                        <span className="text-sm font-medium text-green-700 dark:text-green-400">
                          <span className="font-mono">{couponCode}</span> —{" "}
                          {discountPercent}% off
                        </span>
                        <button
                          type="button"
                          onClick={handleRemoveCoupon}
                          className="ml-2 cursor-pointer text-xs text-green-600 underline hover:text-green-800 dark:text-green-400 dark:hover:text-green-200"
                        >
                          Remove
                        </button>
                      </div>
                    ) : (
                      <div className="flex flex-col gap-2">
                        <input
                          type="text"
                          value={couponCode}
                          maxLength={50}
                          onChange={(e) => setCouponCode(e.target.value)}
                          placeholder="Enter code"
                          className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 placeholder-slate-400 focus:border-primary-500 focus:outline-none focus:ring-1 focus:ring-primary-500 dark:border-slate-600 dark:bg-slate-700 dark:text-slate-100 dark:placeholder-slate-400"
                        />
                        <button
                          type="button"
                          onClick={handleApplyCoupon}
                          disabled={couponApplying || !couponCode.trim()}
                          className="w-full cursor-pointer rounded-lg bg-primary-600 px-4 py-2 text-sm font-semibold text-white transition-colors hover:bg-primary-700 disabled:cursor-not-allowed disabled:opacity-50 dark:bg-primary-500 dark:hover:bg-primary-600"
                        >
                          {couponApplying ? "Applying..." : "Apply"}
                        </button>
                      </div>
                    )}
                    {couponError && (
                      <p className="text-sm text-red-600 dark:text-red-400">
                        {couponError}
                      </p>
                    )}
                  </div>
                )}
              </div>

              <button
                onClick={handlePayment}
                disabled={isProcessing}
                className="w-full cursor-pointer rounded-xl bg-primary-600 px-6 py-3.5 font-semibold text-white shadow-md transition-all hover:bg-primary-700 hover:shadow-lg disabled:cursor-not-allowed disabled:opacity-50 dark:bg-primary-500 dark:hover:bg-primary-600"
              >
                {isProcessing ? "Processing..." : "Complete Payment"}
              </button>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
