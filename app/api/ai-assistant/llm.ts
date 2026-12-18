import "server-only";

/**
 * Server-only configuration and error mapping for the OSSBot language model.
 * The endpoint, model and key come from server env vars only (never from the
 * request), so a caller cannot point the server at an arbitrary URL.
 */

export const DEFAULT_LLM_BASE_URL = "http://localhost:11434/v1";
export const DEFAULT_LLM_MODEL = "gemma4:e4b";

export interface LlmConfig {
  baseUrl: string;
  model: string;
  apiKey?: string;
}

export type LlmErrorCode =
  | "llm_unreachable"
  | "llm_model_not_found"
  | "llm_unauthorized"
  | "llm_rate_limited"
  | "llm_failed";

export interface LlmFailure {
  code: LlmErrorCode;
  status: number;
  error: string;
}

// An empty value, such as LLM_API_KEY="" left in .env.local, means unset.
function readVar(name: string): string | undefined {
  return process.env[name]?.trim() || undefined;
}

function parseBaseUrl(value: string): string {
  let protocol: string;
  try {
    protocol = new URL(value).protocol;
  } catch {
    throw new Error("LLM_BASE_URL must be an http(s) URL.");
  }
  if (protocol !== "http:" && protocol !== "https:") {
    throw new Error("LLM_BASE_URL must be an http(s) URL.");
  }
  return value.replace(/\/+$/, "");
}

export function resolveLlmConfig(): LlmConfig {
  return {
    baseUrl: parseBaseUrl(readVar("LLM_BASE_URL") ?? DEFAULT_LLM_BASE_URL),
    model: readVar("LLM_MODEL") ?? DEFAULT_LLM_MODEL,
    apiKey: readVar("LLM_API_KEY"),
  };
}

export const LLM_UNREACHABLE: LlmFailure = {
  code: "llm_unreachable",
  status: 502,
  error: "The AI assistant could not reach its language model.",
};

export const LLM_NO_MESSAGE: LlmFailure = {
  code: "llm_failed",
  status: 502,
  error: "The language model answered without a message.",
};

export const LLM_FAILED: LlmFailure = {
  code: "llm_failed",
  status: 502,
  error: "Failed to get response from AI assistant",
};

/**
 * Maps a non-2xx answer from the chat completions endpoint to the route's
 * reply. The provider's own error text is only inspected (to tell a missing
 * model from a wrong path), never returned to the client.
 */
export function llmFailure(
  status: number,
  providerMessage?: string
): LlmFailure {
  if (status === 401 || status === 403) {
    return {
      code: "llm_unauthorized",
      status: 502,
      error: "The language model endpoint rejected the server's credentials.",
    };
  }
  // A missing model and a wrong path both answer 404; only the former names the model.
  if (status === 404 && providerMessage && /\bmodel\b/i.test(providerMessage)) {
    return {
      code: "llm_model_not_found",
      status: 502,
      error: "The configured language model is not available.",
    };
  }
  if (status === 404) {
    return {
      code: "llm_failed",
      status: 502,
      error:
        "The language model endpoint answered 404 Not Found. Check LLM_BASE_URL: OpenAI-compatible APIs usually end in /v1.",
    };
  }
  if (status === 429) {
    return {
      code: "llm_rate_limited",
      status: 429,
      error: "Rate limit exceeded. Please try again later.",
    };
  }
  return LLM_FAILED;
}

/** Error text from an OpenAI-style, Ollama or Mistral error body. */
export function providerErrorMessage(body: unknown): string | undefined {
  if (typeof body !== "object" || body === null) return undefined;
  const { error, message, detail } = body as Record<string, unknown>;
  const nested =
    typeof error === "object" && error !== null
      ? (error as Record<string, unknown>).message
      : error;
  const candidate = [nested, message, detail].find(
    (value) => typeof value === "string" && value.length > 0
  );
  return candidate as string | undefined;
}
