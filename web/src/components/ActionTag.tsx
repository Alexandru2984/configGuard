import type { Action } from "../api/types";

export function ActionTag({ action }: { action: Action }) {
  return (
    <span
      className={`font-mono text-[13px] font-semibold ${action === "allow" ? "text-allow" : "text-deny"}`}
    >
      {action}
    </span>
  );
}
