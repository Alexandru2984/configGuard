import type { Packet } from "../api/types";
import { describePacket, endpoint } from "../lib/labels";

/** A packet on one line. */
export function PacketLine({ packet }: { packet: Packet }) {
  return (
    <span className="font-mono text-[13px]">
      <span className="sr-only">Example packet: {describePacket(packet)}</span>
      <span
        aria-hidden="true"
        className="flex flex-wrap items-baseline gap-x-2 font-semibold [overflow-wrap:anywhere]"
      >
        <span>{packet.protocol}</span>
        <span>{endpoint(packet.source, packet.sourcePort)}</span>
        <span className="font-normal text-soft">to</span>
        <span>{endpoint(packet.destination, packet.destinationPort)}</span>
      </span>
    </span>
  );
}
