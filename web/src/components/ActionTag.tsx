import type { Action } from "../api/types";

export function ActionTag({ action }: { action: Action }) {
  const color = action === "allow" ? "bg-allow-tint text-allow" : "bg-deny-tint text-deny";
  return (
    <span className={`inline-block rounded px-1.5 py-0.5 font-mono text-xs font-semibold ${color}`}>
      {action}
    </span>
  );
}
