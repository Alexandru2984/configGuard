import { useEffect, useRef, useState } from "react";
import { analyze, asApiError } from "../api/client";
import type { QueryResult } from "../api/types";
import { numbers, type PolicyDocument } from "../lib/policy";
import { Failure } from "./Failure";
import { PacketLine } from "./PacketLine";

type Edge = { source: string; destination: string; result: QueryResult };
const colors = {
  allowed: "var(--allow)",
  denied: "var(--deny)",
  mixed: "var(--warn)",
  inconclusive: "var(--soft)",
};
export function Topology({ policy }: { policy: PolicyDocument }) {
  const zones = policy.zones ?? [];
  const [selected, setSelected] = useState(zones.slice(0, 5).map((z) => z.name));
  const [protocol, setProtocol] = useState("any");
  const [port, setPort] = useState("");
  const [edges, setEdges] = useState<Edge[] | null>(null);
  const [focused, setFocused] = useState(0);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<ReturnType<typeof asApiError> | null>(null);
  const controller = useRef<AbortController | null>(null);
  useEffect(() => () => controller.current?.abort(), []);
  function reset() {
    controller.current?.abort();
    setPending(false);
    setEdges(null);
    setError(null);
  }
  async function run() {
    reset();
    const active = new AbortController();
    controller.current = active;
    setPending(true);
    const pairs = selected.flatMap((source) =>
      selected.map((destination) => ({ source, destination })),
    );
    const queries = pairs.map((pair, i) => ({
      id: `topology-${i + 1}`,
      protocol,
      source: `zone:${pair.source}`,
      destination: `zone:${pair.destination}`,
      ...((protocol === "tcp" || protocol === "udp") && port.trim()
        ? { destinationPorts: numbers(port) }
        : {}),
    }));
    try {
      const { report } = await analyze(
        JSON.stringify({ ...policy, invariants: [], queries }),
        false,
        active.signal,
      );
      if (active.signal.aborted) return;
      setEdges(
        pairs.map((pair, i) => {
          const result = report.queries.find((q) => q.id === queries[i]?.id);
          if (!result) throw Error("Missing topology result");
          return { ...pair, result };
        }),
      );
      setFocused(0);
    } catch (error) {
      if (!active.signal.aborted) setError(asApiError(error));
    } finally {
      if (!active.signal.aborted) setPending(false);
    }
  }
  const activeEdge = edges?.[focused];
  // Focus the graph on one source and show every result in the accessible matrix below.
  const positions = new Map(
    selected.map((name, i) => [
      name,
      {
        x: 220 + 165 * Math.cos((i / selected.length) * Math.PI * 2 - Math.PI / 2),
        y: 175 + 120 * Math.sin((i / selected.length) * Math.PI * 2 - Math.PI / 2),
      },
    ]),
  );
  return (
    <section className="workspace-panel space-y-4" aria-label="Network topology">
      <h2 className="text-xl font-bold">Zone reachability</h2>
      <p className="text-sm text-soft">
        Select up to five zones. Each directed edge runs a Lean reachability query, including
        traffic within a zone. Results describe the modeled policy and selected protocol, port and
        scope.
      </p>
      {zones.length === 0 ? (
        <p>Declare zones in the editor to explore their connectivity.</p>
      ) : (
        <>
          <fieldset className="flex flex-wrap gap-3">
            <legend className="mb-2 text-sm font-bold">Zones to explore</legend>
            {zones.map((z) => (
              <label key={z.name} className="flex items-center gap-2 text-sm">
                <input
                  type="checkbox"
                  checked={selected.includes(z.name)}
                  disabled={!selected.includes(z.name) && selected.length === 5}
                  onChange={(e) => {
                    reset();
                    setSelected(
                      e.target.checked
                        ? [...selected, z.name]
                        : selected.filter((s) => s !== z.name),
                    );
                  }}
                />
                {z.name}
              </label>
            ))}
          </fieldset>
          <div className="grid gap-3 sm:grid-cols-2">
            <label className="field-label">
              Protocol
              <select
                className="field"
                value={protocol}
                onChange={(e) => {
                  reset();
                  setProtocol(e.target.value);
                }}
              >
                {["any", "tcp", "udp", "icmp", "icmpv6"].map((p) => (
                  <option key={p}>{p}</option>
                ))}
              </select>
            </label>
            {(protocol === "tcp" || protocol === "udp") && (
              <label className="field-label">
                Destination port or range
                <input
                  className="field"
                  value={port}
                  placeholder="Any"
                  onChange={(e) => {
                    reset();
                    setPort(e.target.value);
                  }}
                />
              </label>
            )}
          </div>
          <button
            type="button"
            className="button button-primary"
            disabled={pending || selected.length === 0}
            onClick={run}
          >
            {pending ? "Exploring…" : "Explore traffic"}
          </button>
          {pending && (
            <button type="button" className="button ml-2" onClick={reset}>
              Cancel
            </button>
          )}
        </>
      )}
      {error && <Failure error={error} />}
      {edges && (
        <>
          <svg
            viewBox="0 0 440 350"
            className="mx-auto w-full max-w-lg rounded-lg border border-line bg-page"
            role="img"
            aria-label={`Directed traffic from ${activeEdge?.source ?? "selected zone"}`}
          >
            <defs>
              {Object.entries(colors).map(([name, color]) => (
                <marker
                  key={name}
                  id={`topology-arrow-${name}`}
                  viewBox="0 0 10 10"
                  refX={9}
                  refY={5}
                  markerWidth={6}
                  markerHeight={6}
                  orient="auto-start-reverse"
                >
                  <path d="M 0 0 L 10 5 L 0 10 z" fill={color} />
                </marker>
              ))}
            </defs>
            {edges
              .filter(
                (edge) => edge.source === activeEdge?.source && edge.source !== edge.destination,
              )
              .map((edge) => {
                const a = positions.get(edge.source);
                const b = positions.get(edge.destination);
                if (!a || !b) return null;
                const length = Math.hypot(b.x - a.x, b.y - a.y);
                return (
                  <line
                    key={`${edge.source}/${edge.destination}`}
                    x1={a.x + ((b.x - a.x) * 22) / length}
                    y1={a.y + ((b.y - a.y) * 22) / length}
                    x2={b.x - ((b.x - a.x) * 29) / length}
                    y2={b.y - ((b.y - a.y) * 29) / length}
                    stroke={colors[edge.result.result]}
                    strokeWidth={edge === activeEdge ? 4 : 2}
                    strokeDasharray={
                      edge.result.result === "mixed" || edge.result.result === "inconclusive"
                        ? "5 4"
                        : undefined
                    }
                    markerEnd={`url(#topology-arrow-${edge.result.result})`}
                  />
                );
              })}
            {selected.map((name) => {
              const at = positions.get(name);
              if (!at) return null;
              return (
                <g key={name}>
                  <circle
                    cx={at.x}
                    cy={at.y}
                    r={22}
                    fill="var(--sunken)"
                    stroke={name === activeEdge?.source ? "var(--accent)" : "var(--rail)"}
                    strokeWidth={name === activeEdge?.source ? 3 : 1}
                  />
                  <text x={at.x} y={at.y + 35} textAnchor="middle" fill="var(--ink)" fontSize={12}>
                    {name.length > 20 ? `${name.slice(0, 18)}…` : name}
                    <title>{name}</title>
                  </text>
                </g>
              );
            })}
          </svg>
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <caption className="mb-2 text-left text-soft">
                Select a result to inspect its packet evidence. Rows are sources; columns are
                destinations.
              </caption>
              <thead>
                <tr>
                  <th scope="col" className="p-2 text-left">
                    From / to
                  </th>
                  {selected.map((z) => (
                    <th key={z} scope="col" className="p-2 text-left">
                      {z}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {selected.map((source) => (
                  <tr key={source} className="border-t border-line">
                    <th scope="row" className="p-2 text-left">
                      {source}
                    </th>
                    {selected.map((destination) => {
                      const i = edges.findIndex(
                        (e) => e.source === source && e.destination === destination,
                      );
                      const edge = edges[i];
                      return (
                        <td key={destination} className="p-1">
                          <button
                            type="button"
                            aria-pressed={i === focused}
                            aria-label={`${source} to ${destination}: ${edge?.result.result}`}
                            className={`button w-full ${i === focused ? "button-primary" : ""}`}
                            onClick={() => setFocused(i)}
                          >
                            {edge?.result.result}
                          </button>
                        </td>
                      );
                    })}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {activeEdge && (
            <div className="rounded border border-line bg-sunken p-3 space-y-2">
              <p className="font-bold">
                {activeEdge.source} → {activeEdge.destination}: {activeEdge.result.result}
              </p>
              {activeEdge.result.allowedExample && (
                <>
                  <p className="text-xs font-semibold text-allow">Allowed example</p>
                  <PacketLine packet={activeEdge.result.allowedExample} />
                </>
              )}
              {activeEdge.result.deniedExample && (
                <>
                  <p className="text-xs font-semibold text-deny">Denied example</p>
                  <PacketLine packet={activeEdge.result.deniedExample} />
                </>
              )}
              {activeEdge.result.result === "inconclusive" && (
                <p className="text-sm text-warn">
                  Work limit exhausted. This edge has no confirmed answer.
                </p>
              )}
            </div>
          )}
        </>
      )}
    </section>
  );
}
