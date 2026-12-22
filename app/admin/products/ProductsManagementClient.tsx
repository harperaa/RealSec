"use client";

import { useState, useRef } from "react";
import Link from "next/link";
import { useAction, useMutation, useQuery } from "convex/react";
import type { Id } from "@/convex/_generated/dataModel";
import { api } from "@/convex/_generated/api";
import { errorMessage } from "@/lib/errors";
import AdminAccessDenied, { AdminLoading } from "../AdminAccessDenied";
import { FORBIDDEN_MESSAGE, useAdminGate } from "../useAdminGate";

const MAX_IMAGE_BYTES = 5 * 1024 * 1024;

export default function ProductsManagementClient() {
  const gate = useAdminGate("/admin/products");
  // Server-authorized (requireAdminQuery); skipped until the UI gate passes.
  const products = useQuery(api.products.adminList, gate === "admin" ? {} : "skip");
  const generateUploadUrl = useMutation(api.products.generateImageUploadUrl);
  const setImage = useAction(api.products.setImage);
  const [error, setError] = useState<string | null>(null);
  const [uploadingProductId, setUploadingProductId] = useState<string | null>(
    null
  );
  const [uploadSuccess, setUploadSuccess] = useState<string | null>(null);
  const [previewUrl, setPreviewUrl] = useState<string | null>(null);
  const fileInputRefs = useRef<{ [key: string]: HTMLInputElement | null }>({});

  const handleFileSelect = (productId: string) => {
    const input = fileInputRefs.current[productId];
    if (input) {
      input.click();
    }
  };

  const handleFileChange = async (
    productId: string,
    event: React.ChangeEvent<HTMLInputElement>
  ) => {
    const file = event.target.files?.[0];
    if (!file) return;

    setUploadingProductId(productId);
    setUploadSuccess(null);
    setError(null);

    try {
      // Early UX check only; the server re-checks size and sniffs the bytes.
      if (file.size > MAX_IMAGE_BYTES) {
        throw new Error("File size exceeds 5MB limit");
      }

      // 1. Short-lived, admin-only upload URL into Convex file storage.
      const uploadUrl = await generateUploadUrl();
      const uploadResponse = await fetch(uploadUrl, {
        method: "POST",
        headers: { "Content-Type": file.type || "application/octet-stream" },
        body: file,
      });
      if (!uploadResponse.ok) {
        throw new Error("Failed to upload image");
      }
      const { storageId } = (await uploadResponse.json()) as {
        storageId: Id<"_storage">;
      };

      // 2. Server verifies magic bytes (JPEG/PNG/GIF/WebP) or sanitises an
      //    SVG into an inert image; anything else is deleted and rejected.
      const result = await setImage({ productId, storageId });

      setUploadSuccess(`Image uploaded successfully for ${result.productName}`);

      if (event.target) {
        event.target.value = "";
      }
    } catch (error) {
      setError(
        error instanceof Error && !("data" in error)
          ? error.message
          : errorMessage(error, "Failed to upload image")
      );
      if (event.target) {
        event.target.value = "";
      }
    } finally {
      setUploadingProductId(null);
    }
  };

  const openPreview = (imageUrl: string) => {
    setPreviewUrl(imageUrl);
  };

  const closePreview = () => {
    setPreviewUrl(null);
  };

  if (gate === "loading" || (gate === "admin" && products === undefined)) {
    return <AdminLoading text="Loading products..." />;
  }

  if (gate === "denied") {
    return <AdminAccessDenied message={FORBIDDEN_MESSAGE} />;
  }

  const productList = products ?? [];

  return (
    <section className="container mx-auto px-4 py-16">
      <div className="mx-auto max-w-6xl">
        <div className="mb-6">
          <Link
            href="/admin"
            className="inline-flex items-center text-sm font-medium text-primary-600 hover:text-primary-700 dark:text-primary-400 dark:hover:text-primary-300"
          >
            <svg
              className="mr-1.5 h-4 w-4"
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
            Back to Admin
          </Link>
        </div>
        <div className="mb-8 rounded-2xl bg-white p-8 shadow-sm dark:bg-slate-800 md:p-12">
          <div className="mb-6">
            <h2 className="text-2xl font-bold text-slate-900 dark:text-slate-100">
              Product Images
            </h2>
          </div>

          {uploadSuccess && (
            <div className="mb-6 rounded-xl border-2 border-green-200 bg-green-50 p-4 dark:border-green-800 dark:bg-green-900/20">
              <p className="text-center text-sm font-medium text-green-700 dark:text-green-300">
                {uploadSuccess}
              </p>
            </div>
          )}

          {error && (
            <div className="mb-6 rounded-xl border-2 border-red-200 bg-red-50 p-4 dark:border-red-800 dark:bg-red-900/20">
              <p className="text-center text-sm text-red-700 dark:text-red-300">
                {error}
              </p>
            </div>
          )}

          <div className="mb-6 rounded-xl border border-slate-200 bg-slate-50 p-4 dark:border-slate-700 dark:bg-slate-900/50">
            <p className="text-sm text-slate-600 dark:text-slate-400">
              <span className="font-semibold">Supported formats:</span> JPEG,
              PNG, GIF, WebP
            </p>
            <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
              <span className="font-semibold">Max file size:</span> 5MB
            </p>
          </div>

          <div className="grid gap-6 sm:grid-cols-2 lg:grid-cols-3">
            {productList.map((product) => (
              <div
                key={product.id}
                className="overflow-hidden rounded-xl border border-slate-200 bg-white shadow-sm dark:border-slate-700 dark:bg-slate-800"
              >
                <div
                  className="relative aspect-square cursor-pointer overflow-hidden bg-slate-100 dark:bg-slate-700"
                  onClick={() => openPreview(product.imageUrl)}
                >
                  {/* Always a passive <img> (never <object>): no script can run from an image. */}
                  {/* eslint-disable-next-line @next/next/no-img-element */}
                  <img
                    src={product.imageUrl}
                    alt={product.name}
                    className="h-full w-full object-cover"
                  />
                  <div className="absolute inset-0 flex items-center justify-center bg-black/0 transition-all hover:bg-black/20">
                    <span className="rounded-lg bg-black/60 px-3 py-1.5 text-xs font-medium text-white opacity-0 transition-opacity hover:opacity-100">
                      Click to preview
                    </span>
                  </div>
                </div>
                <div className="p-4">
                  <h3 className="mb-1 truncate font-semibold text-slate-900 dark:text-slate-100">
                    {product.name}
                  </h3>
                  <p className="mb-3 text-sm text-slate-500 dark:text-slate-400">
                    ${product.price.toFixed(2)}
                  </p>
                  <input
                    ref={(el) => {
                      fileInputRefs.current[product.id] = el;
                    }}
                    type="file"
                    accept="image/jpeg,image/png,image/gif,image/webp,image/svg+xml"
                    onChange={(e) => handleFileChange(product.id, e)}
                    className="hidden"
                  />
                  <button
                    onClick={() => handleFileSelect(product.id)}
                    disabled={uploadingProductId === product.id}
                    className="w-full cursor-pointer rounded-lg bg-primary-600 px-4 py-2 text-sm font-semibold text-white transition-all hover:bg-primary-700 disabled:cursor-not-allowed disabled:opacity-50 dark:bg-primary-500 dark:hover:bg-primary-600"
                  >
                    {uploadingProductId === product.id
                      ? "Uploading..."
                      : "Upload New Image"}
                  </button>
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>

      {previewUrl && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 p-4"
          onClick={closePreview}
        >
          <div className="relative max-h-[90vh] max-w-[90vw]">
            <button
              onClick={closePreview}
              className="absolute -right-4 -top-4 cursor-pointer rounded-full bg-white p-2 shadow-lg transition-transform hover:scale-110 dark:bg-slate-800"
            >
              <svg
                className="h-6 w-6 text-slate-600 dark:text-slate-400"
                fill="none"
                stroke="currentColor"
                viewBox="0 0 24 24"
              >
                <path
                  strokeLinecap="round"
                  strokeLinejoin="round"
                  strokeWidth={2}
                  d="M6 18L18 6M6 6l12 12"
                />
              </svg>
            </button>
            {/* eslint-disable-next-line @next/next/no-img-element */}
            <img
              src={previewUrl}
              alt="Preview"
              className="max-h-[85vh] max-w-[85vw] rounded-lg"
              onClick={(e) => e.stopPropagation()}
            />
          </div>
        </div>
      )}
    </section>
  );
}
