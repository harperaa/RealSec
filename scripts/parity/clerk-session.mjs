/**
 * Clerk helpers for the parity/regression tooling (DEV instance only).
 *
 * Users are passwordless; a browser is signed in with a short-lived Clerk
 * sign-in token (ticket strategy), so no credential is created, stored or
 * typed anywhere.
 */
const CLERK_API = "https://api.clerk.com/v1";

function secretKey() {
  const secret = process.env.CLERK_SECRET_KEY;
  if (!secret) throw new Error("CLERK_SECRET_KEY missing: run under `doppler run --`.");
  if (!secret.startsWith("sk_test_")) throw new Error("Refusing to use a non-development Clerk key.");
  return secret;
}

async function clerk(path, init = {}) {
  const res = await fetch(`${CLERK_API}${path}`, {
    ...init,
    headers: { Authorization: `Bearer ${secretKey()}`, "Content-Type": "application/json" },
  });
  const body = await res.json().catch(() => null);
  if (!res.ok) throw new Error(`Clerk ${path} -> ${res.status}`);
  return body;
}

export async function ensureClerkUser(email, firstName) {
  const found = await clerk(`/users?email_address=${encodeURIComponent(email)}`);
  if (Array.isArray(found) && found.length > 0) return found[0].id;
  const created = await clerk("/users", {
    method: "POST",
    body: JSON.stringify({ email_address: [email], first_name: firstName, skip_password_requirement: true }),
  });
  return created.id;
}

/** Sign the page's Clerk client in as `userId` (page must already be on the app origin). */
export async function signInPage(page, userId) {
  const { token } = await clerk("/sign_in_tokens", {
    method: "POST",
    body: JSON.stringify({ user_id: userId, expires_in_seconds: 120 }),
  });
  await page.waitForFunction(() => window.Clerk && window.Clerk.loaded, null, { timeout: 30_000 });
  await page.evaluate(async (ticket) => {
    if (window.Clerk.user) await window.Clerk.signOut();
    const si = await window.Clerk.client.signIn.create({ strategy: "ticket", ticket });
    await window.Clerk.setActive({ session: si.createdSessionId });
  }, token);
}

export async function signOutPage(page) {
  await page.waitForFunction(() => window.Clerk && window.Clerk.loaded, null, { timeout: 30_000 });
  await page.evaluate(async () => {
    if (window.Clerk.user) await window.Clerk.signOut();
  });
}
