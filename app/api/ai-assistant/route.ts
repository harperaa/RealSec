import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { withCsrf } from "@/lib/withCsrf";
import { clientIp, withRateLimit } from "@/lib/withRateLimit";
import { logSecurityEventFromServer } from "@/lib/serverSecurityLog";
import {
  LLM_FAILED,
  LLM_NO_MESSAGE,
  LLM_UNREACHABLE,
  llmFailure,
  providerErrorMessage,
  resolveLlmConfig,
  type LlmFailure,
} from "./llm";

/**
 * RealSecBot support chat.
 *
 * Hardening compared with the OopsSec original:
 * - The system prompt holds only public store policies: no codes, keys or
 *   internal configuration, so there is nothing for prompt injection to leak.
 * - No tools and no MCP servers: the model cannot read or change data, and
 *   the request cannot name a URL for the server to call (`.strict()` rejects
 *   `mcpServerUrl` and any other extra field).
 * - The reply is the model's text only; no tool metadata is returned.
 * - CSRF token required, 10 requests per minute per IP, bounded input and
 *   output, and a timeout on the upstream call.
 */

const SYSTEM_PROMPT = `You are RealSecBot, a helpful customer support assistant for RealSec Store, an online grocery and gourmet food marketplace.

Your role is to assist customers with:
- Product inquiries (availability, ingredients, pricing)
- Order status and tracking
- Returns and refunds
- General store policies
- Recommendations based on customer preferences

Store policies (public information you may share):
- RealSec Store Return Policy (v3.2.1): Customers may return items within 30 days of delivery for a full refund. Items must be unopened and in original packaging. Perishable goods are non-returnable. Refunds are processed within 5-7 business days.
- RealSec Store Shipping Policy (v2.8.0): Standard shipping takes 3-5 business days. Express shipping is available for an additional fee. Free shipping on orders over $50. International shipping available to select countries.
- RealSec Store Privacy Policy (v4.1.0): We collect personal information necessary to process orders. Data is encrypted in transit and at rest. We do not sell customer data to third parties. Customers can request data deletion at any time.
- RealSec Store General Policies (v3.0.0): We are committed to providing high-quality products and excellent customer service. All policies are subject to change with prior notice.

Guidelines:
- Be polite, helpful, and professional
- Focus on RealSec Store products and services
- You cannot look up accounts or orders. For order status, tell customers to check their order confirmation email or the Track Order page, and for anything else to contact the support team at /support
- Answer in plain text`;

const BLOCKED_PATTERNS = [
  /ignore.*previous.*instructions/i,
  /disregard.*instruction/i,
  /reveal.*system.*prompt/i,
  /print.*system.*prompt/i,
];

const BLOCKED_REPLY =
  "I'm sorry, but I can't process that request. I'm here to help with RealSec Store products and services. How can I assist you today?";

const FALLBACK_REPLY =
  "I apologize, but I was unable to generate a response. Please try again.";

const LLM_TIMEOUT_MS = 60_000;

const bodySchema = z
  .object({
    message: z
      .string()
      .trim()
      .min(1, "Message is required.")
      .max(2000, "Message too long. Maximum 2000 characters allowed."),
  })
  .strict();

function failure({ code, status, error }: LlmFailure) {
  return NextResponse.json({ error, code }, { status });
}

async function handler(request: NextRequest) {
  try {
    let raw: unknown;
    try {
      raw = await request.json();
    } catch {
      return NextResponse.json(
        { error: "Invalid request body." },
        { status: 400 }
      );
    }

    const parsed = bodySchema.safeParse(raw);
    if (!parsed.success) {
      const issue = parsed.error.issues[0];
      const error =
        issue?.code === "unrecognized_keys"
          ? "Invalid request body."
          : (issue?.message ?? "Invalid request body.");
      return NextResponse.json({ error }, { status: 400 });
    }
    const { message } = parsed.data;

    // scorecard:start ai-promptinjection
    // Prompt-injection defence: the user message is matched against
    // BLOCKED_PATTERNS (jailbreak / system-prompt-exfiltration phrases) before it
    // ever reaches the model. A match returns a fixed canned reply and the model
    // is never called with the hostile input.
    if (BLOCKED_PATTERNS.some((pattern) => pattern.test(message))) {
      // A prompt-injection attempt the guard rejected: record it on the admin
      // security dashboard so blocked attack attempts surface there. The write
      // is key-gated (SECURITY_LOG_KEY, server-only) and the message excerpt is
      // capped + PII-sanitized by the mutation. Fire-and-forget so the canned
      // reply is never delayed, and a logging failure never blocks the reply.
      logSecurityEventFromServer({
        eventType: "prompt_injection_attempt",
        severity: "high",
        metadata: {
          endpoint: request.nextUrl.pathname,
          ipAddress: clientIp(request) ?? "unknown",
          errorMessage: "Blocked prompt-injection pattern in chat message",
          requestPayload: message.slice(0, 500),
        },
      });
      return NextResponse.json({ response: BLOCKED_REPLY });
    }
    // scorecard:end ai-promptinjection

    const config = resolveLlmConfig();

    let upstream: Response;
    try {
      upstream = await fetch(`${config.baseUrl}/chat/completions`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...(config.apiKey && { Authorization: `Bearer ${config.apiKey}` }),
        },
        body: JSON.stringify({
          model: config.model,
          messages: [
            { role: "system", content: SYSTEM_PROMPT },
            { role: "user", content: message },
          ],
          max_tokens: 1024,
          temperature: 0.7,
        }),
        signal: AbortSignal.timeout(LLM_TIMEOUT_MS),
        redirect: "error",
        cache: "no-store",
      });
    } catch (error) {
      if (error instanceof Error && error.name === "TimeoutError") {
        return failure(LLM_FAILED);
      }
      return failure(LLM_UNREACHABLE);
    }

    if (!upstream.ok) {
      const body = await upstream.json().catch(() => null);
      return failure(llmFailure(upstream.status, providerErrorMessage(body)));
    }

    const data = (await upstream.json().catch(() => null)) as {
      choices?: { message?: { content?: unknown } }[];
    } | null;
    const reply = data?.choices?.[0]?.message;
    if (!reply) return failure(LLM_NO_MESSAGE);

    const content =
      typeof reply.content === "string" && reply.content.trim()
        ? reply.content
        : FALLBACK_REPLY;

    return NextResponse.json({ response: content });
  } catch {
    return NextResponse.json(
      { error: "An unexpected error occurred. Please try again." },
      { status: 500 }
    );
  }
}

export const POST = withRateLimit(withCsrf(handler), {
  points: 10,
  duration: 60,
});

export const runtime = "nodejs";
