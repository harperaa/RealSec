/**
 * Runs a Next.js route handler against an in-memory convex-test backend.
 *
 * Routes query Convex with ConvexHttpClient, which POSTs to `<url>/api/query`
 * through the global fetch. `stubConvexHttp` replaces that fetch: queries to
 * CONVEX_URL run against the backend, and any other request fails the test, so
 * nothing reaches the network.
 */
import { convexToJson, jsonToConvex } from "convex/values";
import { makeFunctionReference } from "convex/server";

export const CONVEX_URL = "https://in-memory.convex.cloud";

/** Points the app at `backend` for the length of test `t`; returns the list of queried function paths. */
export function stubConvexHttp(t, backend) {
  const calls = [];
  process.env.NEXT_PUBLIC_CONVEX_URL = CONVEX_URL;
  // Assigned, not t.mock.method: convex-test turns globalThis.fetch into an accessor.
  const realFetch = globalThis.fetch;
  t.after(() => {
    delete process.env.NEXT_PUBLIC_CONVEX_URL;
    globalThis.fetch = realFetch;
  });
  globalThis.fetch = async (url, init) => {
    if (String(url) !== `${CONVEX_URL}/api/query`) throw new Error(`Unexpected network request: ${url}`);
    const { path, args } = JSON.parse(init.body);
    calls.push(path);
    const value = await backend.query(makeFunctionReference(path), jsonToConvex(args[0]));
    return Response.json({ status: "success", value: convexToJson(value), logLines: [] });
  };
  return calls;
}
