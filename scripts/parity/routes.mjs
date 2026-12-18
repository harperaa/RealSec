/**
 * Routes and flows compared by scripts/parity/run.mjs. Order matters: later
 * flow steps depend on earlier ones (e.g. checkout needs a filled cart).
 *
 * path:  string, or (side, shared) => string (side = "oopssec" | "realsec")
 * as:    "anon" | "customer" | "admin"
 * steps: async (page, { side, base, shared }) => void   (UI actions before the shot)
 * mask:  selectors painted over identically on both sides (volatile data)
 */

async function captureFirstProduct(page, { side, shared }) {
  const href = await page
    .locator('a[href^="/products/"]:not([href^="/products/search"])')
    .first()
    .getAttribute("href");
  shared.product = { ...(shared.product ?? {}), [side]: href };
}

async function emptyCart(page, { base }) {
  await page.goto(`${base}/cart`, { waitUntil: "domcontentloaded" });
  await page.waitForLoadState("networkidle").catch(() => {});
  for (let i = 0; i < 30; i++) {
    const remove = page.getByRole("button", { name: "Remove" }).first();
    if (!(await remove.isVisible().catch(() => false))) break;
    await remove.click();
    await page.waitForTimeout(700);
  }
}

export const ROUTES = [
  // ---------------------------------------------------------------- public
  { name: "home", path: "/", steps: captureFirstProduct },
  { name: "about", path: "/about" },
  { name: "contact", path: "/contact" },
  { name: "terms", path: "/terms" },
  { name: "product-detail", label: "/products/[first]", path: (side, s) => s.product?.[side] },
  { name: "product-search", path: "/products/search" },
  { name: "product-search-results", path: "/products/search?q=fresh" },
  { name: "gift-cards", path: "/gift-cards" },
  { name: "redeem", path: "/checkout/redeem" },
  { name: "support", path: "/support" },
  { name: "ai-assistant", path: "/support/ai-assistant" },
  { name: "live", path: "/live", mask: ["iframe"] },
  { name: "login", path: "/login", note: "demo-credentials box ported (NEXT_PUBLIC_SHOW_DEMO_CREDENTIALS)", deviation: "Google SSO button + 'or' divider added to the custom form (OopsSec has no social login), which shifts the layout; demo box ported" },
  { name: "signup", path: "/signup", deviation: "Google SSO button + 'or' divider added to the custom form (OopsSec has no social login), which shifts the layout" },
  { name: "forgot-password", path: "/login/forgot-password" },
  { name: "reset-password", path: "/login/reset-password" },
  { name: "not-found", path: "/this-page-does-not-exist" },

  // -------------------------------------------------------------- customer
  { name: "cart-empty", label: "/cart (emptied)", as: "customer", path: "/cart", steps: emptyCart },
  { name: "home-signed-in", path: "/", as: "customer" },
  { name: "product-detail-signed-in", label: "/products/[first]", as: "customer", path: (side, s) => s.product?.[side] },
  {
    name: "cart-with-item",
    label: "product → Add to Cart → /cart",
    as: "customer",
    path: (side, s) => s.product?.[side],
    steps: async (page) => {
      await page.getByRole("button", { name: /^Add to Cart$/ }).first().click();
      await page.waitForURL(/\/cart/, { timeout: 15_000 });
    },
  },
  { name: "checkout", path: "/checkout", as: "customer" },
  {
    name: "order-confirmation",
    label: "checkout → Complete Payment → /order",
    as: "customer",
    path: "/checkout",
    steps: async (page) => {
      await page.getByRole("button", { name: "Complete Payment" }).click();
      await page.waitForURL(/\/order\?id=/, { timeout: 20_000 });
    },
  },
  { name: "my-orders", path: "/orders/search", as: "customer" },
  { name: "wishlists", path: "/wishlists", as: "customer" },
  { name: "gift-cards-signed-in", path: "/gift-cards", as: "customer" },
  { name: "redeem-signed-in", path: "/checkout/redeem", as: "customer" },
  { name: "profile", path: "/profile", as: "customer" },
  { name: "profile-gift-cards", path: "/profile/gift-cards", as: "customer" },
  { name: "admin-as-customer", path: "/admin", as: "customer", note: "non-admin sees Access Denied" },

  // ----------------------------------------------------------------- admin
  {
    name: "admin",
    path: "/admin",
    as: "admin",
    deviation:
      "RealSec appends two admin-only security-monitoring links (Security Monitor → /dashboard/security, SIEM Console → /monitoring/siem) to the bottom of the admin link grid; OopsSec's admin page has no such console, so the extra card row is an intentional addition.",
  },
  { name: "admin-products", path: "/admin/products", as: "admin" },
  {
    name: "admin-analytics",
    path: "/admin/analytics",
    as: "admin",
    // The visit counts, Top-IP list length and Recent-Visits row count all come
    // from each site's own seed, so the page height (and everything below it)
    // differs. Clip the two volatile cards to a fixed height on both sides so
    // the layout height matches, then mask their contents and the stat numbers.
    steps: async (page) => {
      await page.evaluate(() => {
        const card = (t) =>
          [...document.querySelectorAll("h2")].find((h) => h.textContent?.includes(t))?.closest("div.rounded-2xl");
        const ip = card("Top IP Addresses")?.querySelector(".space-y-3");
        if (ip) Object.assign(ip.style, { maxHeight: "260px", overflow: "hidden" });
        const rv = card("Recent Visits")?.querySelector(".overflow-x-auto");
        if (rv) Object.assign(rv.style, { maxHeight: "280px", overflow: "hidden" });
      });
    },
    mask: ["table tbody", ".space-y-3", "p.text-3xl"],
    note: "clip + mask seed-dependent analytics (visit counts, IPs, recent visits)",
  },
  { name: "admin-documents", path: "/admin/documents", as: "admin" },
  {
    name: "admin-reviews",
    path: "/admin/reviews",
    as: "admin",
    // Review timestamps differ between the two seeds; their text width would
    // re-flow the auto-sized table columns, so both sides get the same text
    // before the date column is masked.
    steps: async (page) => {
      await page.$$eval("table tbody td:last-child", (cells) => {
        for (const c of cells) c.textContent = "1/1/2026, 12:00:00 PM";
      });
    },
    mask: ["table tbody td:last-child"],
    note: "mask: review dates (fixed text, then masked)",
  },
  { name: "admin-suppliers", path: "/admin/suppliers", as: "admin", mask: ["table tbody"] },
  { name: "admin-live", path: "/admin/live", as: "admin" },
];
