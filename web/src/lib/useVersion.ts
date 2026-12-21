import { useEffect, useState } from "react";
import { getVersion } from "../api/client";
import type { Version } from "../api/types";

/** What the server supports, or `null` until it answers. */
export function useVersion(): Version | null {
  const [version, setVersion] = useState<Version | null>(null);
  useEffect(() => {
    const controller = new AbortController();
    getVersion(controller.signal).then(setVersion, () => {});
    return () => controller.abort();
  }, []);
  return version;
}
