/* eslint-disable */
/**
 * Generated `api` utility.
 *
 * THIS CODE IS AUTOMATICALLY GENERATED.
 *
 * To regenerate, run `npx convex dev`.
 * @module
 */

import type * as analytics from "../analytics.js";
import type * as cart from "../cart.js";
import type * as crons from "../crons.js";
import type * as giftCards from "../giftCards.js";
import type * as http from "../http.js";
import type * as lib_clerkWebhook from "../lib/clerkWebhook.js";
import type * as lib_redact from "../lib/redact.js";
import type * as lib_securityCounts from "../lib/securityCounts.js";
import type * as lib_securityLogger from "../lib/securityLogger.js";
import type * as lib_store from "../lib/store.js";
import type * as orders from "../orders.js";
import type * as partners from "../partners.js";
import type * as paymentAttemptTypes from "../paymentAttemptTypes.js";
import type * as paymentAttempts from "../paymentAttempts.js";
import type * as products from "../products.js";
import type * as productsNode from "../productsNode.js";
import type * as profile from "../profile.js";
import type * as reviews from "../reviews.js";
import type * as security from "../security.js";
import type * as seed from "../seed.js";
import type * as seedSecurityEvents from "../seedSecurityEvents.js";
import type * as stream from "../stream.js";
import type * as suppliers from "../suppliers.js";
import type * as support from "../support.js";
import type * as users from "../users.js";
import type * as wishlists from "../wishlists.js";

import type {
  ApiFromModules,
  FilterApi,
  FunctionReference,
} from "convex/server";

declare const fullApi: ApiFromModules<{
  analytics: typeof analytics;
  cart: typeof cart;
  crons: typeof crons;
  giftCards: typeof giftCards;
  http: typeof http;
  "lib/clerkWebhook": typeof lib_clerkWebhook;
  "lib/redact": typeof lib_redact;
  "lib/securityCounts": typeof lib_securityCounts;
  "lib/securityLogger": typeof lib_securityLogger;
  "lib/store": typeof lib_store;
  orders: typeof orders;
  partners: typeof partners;
  paymentAttemptTypes: typeof paymentAttemptTypes;
  paymentAttempts: typeof paymentAttempts;
  products: typeof products;
  productsNode: typeof productsNode;
  profile: typeof profile;
  reviews: typeof reviews;
  security: typeof security;
  seed: typeof seed;
  seedSecurityEvents: typeof seedSecurityEvents;
  stream: typeof stream;
  suppliers: typeof suppliers;
  support: typeof support;
  users: typeof users;
  wishlists: typeof wishlists;
}>;

/**
 * A utility for referencing Convex functions in your app's public API.
 *
 * Usage:
 * ```js
 * const myFunctionReference = api.myModule.myFunction;
 * ```
 */
export declare const api: FilterApi<
  typeof fullApi,
  FunctionReference<any, "public">
>;

/**
 * A utility for referencing Convex functions in your app's internal API.
 *
 * Usage:
 * ```js
 * const myFunctionReference = internal.myModule.myFunction;
 * ```
 */
export declare const internal: FilterApi<
  typeof fullApi,
  FunctionReference<any, "internal">
>;

export declare const components: {};
