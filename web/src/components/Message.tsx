import type { ReactNode } from "react";

export function Message({ children }: { children: ReactNode }) {
  return <p className="max-w-prose leading-relaxed text-soft">{children}</p>;
}
