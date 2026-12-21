import { ApiError } from "../api/client";

/** Used until the server has told its own limit. */
export const DEFAULT_MAX_BYTES = 262_144;

/** Why a text is not worth sending. `body` is what would be sent. */
export function unusable(text: string, body: string, maxBytes: number): ApiError | null {
  if (text.trim() === "") {
    const message = "There is nothing to analyze. Paste rules or a policy into the editor.";
    return new ApiError("empty", message);
  }
  if (new TextEncoder().encode(body).length > maxBytes) {
    const message = `The document is larger than ${maxBytes / 1024} KiB, the most the server accepts.`;
    return new ApiError("document_too_large", message);
  }
  return null;
}
