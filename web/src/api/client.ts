import type {
  Analysis,
  Comparison,
  ImportedPolicy,
  Issue,
  RuleFormat,
  Validation,
  Version,
} from "./types";

/** Longer than the server needs for a full queue of worst-case analyses. */
const TIMEOUT_MS = 60_000;

/** A failed request, with a message that can be shown to the user. */
export class ApiError extends Error {
  readonly code: string;
  readonly issues: Issue[];
  readonly requestId: string | null;

  constructor(
    code: string,
    message: string,
    issues: Issue[] = [],
    requestId: string | null = null,
  ) {
    super(message);
    this.name = "ApiError";
    this.code = code;
    this.issues = issues;
    this.requestId = requestId;
  }
}

/** Any failure, as something that can be shown. */
export function asApiError(error: unknown): ApiError {
  if (error instanceof ApiError) return error;
  return new ApiError("unknown", "The answer could not be shown. Reload the page and try again.");
}

interface ErrorBody {
  error: { code: string; message: string; requestId: string; issues?: Issue[] };
}

function isErrorBody(body: unknown): body is ErrorBody {
  if (typeof body !== "object" || body === null || !("error" in body)) return false;
  const { error } = body;
  return typeof error === "object" && error !== null && "code" in error && "message" in error;
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const timeout = AbortSignal.timeout(TIMEOUT_MS);
  const signal = init.signal ? AbortSignal.any([init.signal, timeout]) : timeout;
  let response: Response;
  let text: string;
  try {
    response = await fetch(`/api/v1${path}`, {
      ...init,
      signal,
      cache: "no-store",
      redirect: "error",
    });
    text = await response.text();
  } catch (error) {
    if (init.signal?.aborted) throw error;
    if (timeout.aborted) {
      throw new ApiError("timeout", "The server did not answer within a minute. Try again later.");
    }
    throw new ApiError("network", "The server cannot be reached. Check your connection.");
  }
  if (response.status === 204) return undefined as T;
  let body: unknown;
  try {
    body = JSON.parse(text);
  } catch {
    body = undefined;
  }
  if (response.ok && body !== undefined) return body as T;
  if (isErrorBody(body)) {
    const { code, message, issues, requestId } = body.error;
    throw new ApiError(code, message, issues, requestId);
  }
  // Answers of the reverse proxy.
  throw new ApiError("unavailable", `The server cannot process the request (${response.status}).`);
}

/** `text` is sent exactly as written, so positions in errors refer to it. */
export function analyze(text: string, store: boolean, signal: AbortSignal): Promise<Analysis> {
  return request(store ? "/analyses?store=true" : "/analyses", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: text,
    signal,
  });
}

/** Checks a document. `text` is sent exactly as written. */
export function validate(text: string, signal: AbortSignal): Promise<Validation> {
  return request("/policies/validate", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: text,
    signal,
  });
}

/** Compares two valid policy documents. */
export function compare(before: string, after: string, signal: AbortSignal): Promise<Comparison> {
  return request("/comparisons", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: `{"before":${before},"after":${after}}`,
    signal,
  });
}

/** Turns firewall rules into a policy. The body has the text and the choices. */
export function importRules(
  format: RuleFormat,
  body: string,
  signal: AbortSignal,
): Promise<ImportedPolicy> {
  return request(`/imports/${format}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body,
    signal,
  });
}

export function getAnalysis(id: string, signal: AbortSignal): Promise<Analysis> {
  return request("/reports", { headers: { "X-Report-Id": id }, signal });
}

export function deleteAnalysis(id: string): Promise<void> {
  return request("/reports", { method: "DELETE", headers: { "X-Report-Id": id } });
}

export function getVersion(signal: AbortSignal): Promise<Version> {
  return request("/version", { signal });
}

/** Executes the same portable regression suite as the native command line. */
export function checkSuite(
  text: string,
  signal: AbortSignal,
): Promise<import("./types").SuiteResult> {
  return request("/suites", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: text,
    signal,
  });
}
