import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  images: {
    // Pinned explicitly during the Next.js 16 upgrade. Both values match the
    // v16 defaults today, but both CHANGED in v16 (`qualities` was previously
    // unrestricted; `minimumCacheTTL` was 60s). Stating them here means a
    // future default change can't silently alter how images are served.
    qualities: [75],
    minimumCacheTTL: 14400,
    // Exactly two remote image hosts: the Unsplash catalogue photos the
    // OopsSec seed uses, and Convex file storage for admin-uploaded product
    // images (served from the Convex origin, never from the app origin).
    remotePatterns: [
      { protocol: "https", hostname: "images.unsplash.com" },
      { protocol: "https", hostname: "*.convex.cloud", pathname: "/api/storage/**" },
    ],
  },
};

export default nextConfig;
