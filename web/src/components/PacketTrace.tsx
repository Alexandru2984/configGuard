import type { Action, Evidence, RuleResult } from "../api/types";
import { describePacket, endpoint, plural } from "../lib/labels";
import { traceOf } from "../lib/trace";
import { ActionTag } from "./ActionTag";

interface Props {
  evidence: Evidence;
  rules: RuleResult[];
  defaultAction: Action;
}

/** Follows one packet down the rule list to the entry that decides it. */
export function PacketTrace({ evidence, rules, defaultAction }: Props) {
  const { packet, action } = evidence;
  const { skipped, hidden, decision, unreached } = traceOf(evidence, rules);
  const row = "grid grid-cols-[1.5rem_1fr_auto] items-baseline gap-2.5 border-l-4 px-3 py-1.5";
  const quiet = `${row} border-transparent text-soft`;
  return (
    <figure className="overflow-hidden rounded-md border border-line bg-sunken text-sm">
      <figcaption className="border-b border-line bg-panel px-3 py-2 font-mono text-[13px]">
        <span className="sr-only">Example packet: {describePacket(packet)}</span>
        <span aria-hidden="true" className="flex flex-wrap items-baseline gap-x-2">
          <span className="font-semibold">{packet.protocol}</span>
          <span>{endpoint(packet.source, packet.sourcePort)}</span>
          <span className="text-soft">→</span>
          <span>{endpoint(packet.destination, packet.destinationPort)}</span>
        </span>
      </figcaption>
      <ol className="py-1">
        {hidden > 0 && (
          <li className={quiet}>
            <span />
            <span>{plural(hidden, "earlier rule does", "earlier rules do")} not match</span>
          </li>
        )}
        {skipped.map((s) => (
          <li key={s.id} className={quiet}>
            <span className="text-right font-mono text-xs">{s.position}</span>
            <code>{s.id}</code>
            <span className="text-xs">no match</span>
          </li>
        ))}
        <li
          className={`${row} bg-panel font-semibold ${action === "allow" ? "border-allow" : "border-deny"}`}
        >
          <span className="text-right font-mono text-xs">{decision?.position ?? ""}</span>
          {decision ? <code>{decision.id}</code> : <span>default action</span>}
          <ActionTag action={decision ? action : defaultAction} />
        </li>
        {unreached > 0 && (
          <li className={quiet}>
            <span />
            <span>{plural(unreached, "later rule is", "later rules are")} not looked at</span>
          </li>
        )}
      </ol>
    </figure>
  );
}
