"use client";

import { useEffect } from "react";
import { usePathname } from "next/navigation";
import { csrfPost } from "@/lib/csrfFetch";

export default function VisitorTracker() {
  const pathname = usePathname();

  useEffect(() => {
    // Only the path is sent; the server derives IP and user agent itself.
    csrfPost("/api/tracking", { path: pathname }).catch(() => {
      // Silent failure
    });
  }, [pathname]);

  return null;
}
