import { MAX_DOCUMENT_BYTES } from "./policy";

export interface LocalVersion {
  id: string;
  label: string;
  createdAt: string;
  document: string;
}
const KEY = "configguard.policy-versions.v1";
const MAX_VERSIONS = 20;
const MAX_HISTORY_BYTES = 2 * 1024 * 1024;
const bytes = (text: string) => new TextEncoder().encode(text).length;
export function readHistory(): LocalVersion[] {
  const value = localStorage.getItem(KEY);
  if (!value) return [];
  if (bytes(value) > MAX_HISTORY_BYTES) throw Error("Local history exceeds its size limit.");
  const parsed: unknown = JSON.parse(value);
  if (
    !Array.isArray(parsed) ||
    parsed.length > MAX_VERSIONS ||
    parsed.some(
      (v) =>
        !v ||
        typeof v.id !== "string" ||
        typeof v.label !== "string" ||
        typeof v.createdAt !== "string" ||
        typeof v.document !== "string" ||
        bytes(v.document) > MAX_DOCUMENT_BYTES,
    )
  )
    throw Error("Local history could not be read.");
  for (const version of parsed) {
    const policy = JSON.parse(version.document);
    if (policy?.schemaVersion !== 1 || !Array.isArray(policy.rules))
      throw Error("Local history contains an invalid policy document.");
  }
  return parsed;
}
export function writeHistory(versions: LocalVersion[]) {
  const value = JSON.stringify(versions);
  if (versions.length > MAX_VERSIONS || bytes(value) > MAX_HISTORY_BYTES)
    throw Error("Local history is full. Delete or export an older version first.");
  if (versions.length === 0) localStorage.removeItem(KEY);
  else localStorage.setItem(KEY, value);
}
