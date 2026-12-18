"use client";

/**
 * POST JSON to a CSRF-protected route handler (lib/withCsrf.ts). CSRF tokens
 * are single use, so a fresh token is fetched for every request.
 */
export async function csrfPost(url: string, body: unknown): Promise<Response> {
  const tokenRes = await fetch("/api/csrf", { credentials: "same-origin" });
  const { csrfToken } = (await tokenRes.json()) as { csrfToken: string };
  return fetch(url, {
    method: "POST",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json", "X-CSRF-Token": csrfToken },
    body: JSON.stringify(body),
  });
}
