import type { ReactNode } from "react";
import { Link } from "wouter";
import sample from "../../../fixtures/expected/misconfigured.json";
import type { Report } from "../api/types";
import { PacketTrace } from "../components/PacketTrace";
import { SeverityTag } from "../components/SeverityTag";

/** Unedited output of the engine for the misconfigured example. */
const report = sample as unknown as Report;
const example = report.findings.find((f) => f.code === "shadowed_rule");

export function Home() {
  return (
    <div className="mx-auto w-full max-w-6xl px-4 sm:px-6">
      <section className="grid items-center gap-10 py-12 lg:grid-cols-[1.05fr_1fr] lg:py-20">
        <div>
          <h1 className="text-4xl font-bold leading-[1.1] tracking-tight sm:text-5xl">
            See what your firewall rules actually do
          </h1>
          <p className="mt-5 max-w-xl text-lg leading-relaxed text-soft">
            ConfigGuard reads an ordered list of allow and deny rules. It finds the rules that never
            take effect and the requirements that do not hold, and shows a packet that proves it.
          </p>
          <div className="mt-7 flex flex-wrap gap-3">
            <Link
              href="/analyze?sample=misconfigured"
              className="button button-primary px-5 py-2.5"
            >
              Try the example
            </Link>
            <Link href="/analyze?sample=blank" className="button px-5 py-2.5">
              Start with your own policy
            </Link>
          </div>
        </div>
        {example?.evidence && (
          <div className="min-w-0 rounded-xl border border-line bg-panel p-5">
            <p className="flex items-start gap-2.5 font-semibold leading-snug">
              <SeverityTag severity={example.severity} />
              {example.title}
            </p>
            <p className="mt-2 text-sm leading-relaxed text-soft">
              It was meant to keep SSH closed. This packet gets through anyway:
            </p>
            <div className="mt-4">
              <PacketTrace
                evidence={example.evidence}
                rules={report.rules}
                defaultAction={report.defaultAction}
              />
            </div>
          </div>
        )}
      </section>

      <section aria-labelledby="checks" className="border-t border-line py-12">
        <h2 id="checks" className="text-2xl font-bold">
          What it checks
        </h2>
        <dl className="mt-6 grid gap-x-10 gap-y-6 sm:grid-cols-2">
          <Check term="Your requirements">
            State that a network must stay unreachable or a service must stay available. Every
            packet that could break the rule is considered, not a sample.
          </Check>
          <Check term="Rules without effect">
            Duplicates, contradictions and rules shadowed by any combination of earlier rules.
            Overlap alone is not reported, because order often makes it intentional.
          </Check>
          <Check term="Reachability questions">
            Ask whether some traffic is allowed, denied or both, and get an example of each.
          </Check>
          <Check term="Common risks">
            Databases and remote administration open to untrusted networks, and rules that allow
            everything.
          </Check>
        </dl>
      </section>

      <section aria-labelledby="trust" className="border-t border-line py-12">
        <h2 id="trust" className="text-2xl font-bold">
          What you can rely on
        </h2>
        <div className="mt-6 grid gap-10 md:grid-cols-2">
          <div>
            <h3 className="font-semibold">Proved in Lean 4</h3>
            <ul className="mt-3 list-disc space-y-2 pl-5 leading-relaxed">
              <li>The evaluator implements first-match semantics.</li>
              <li>Every example packet really gets the action shown.</li>
              <li>An invariant reported as holding holds for every packet of the model.</li>
              <li>Removing all rules reported as unused or redundant changes no decision.</li>
            </ul>
          </div>
          <div>
            <h3 className="font-semibold">Not proved</h3>
            <ul className="mt-3 list-disc space-y-2 pl-5 leading-relaxed">
              <li>Reading the JSON document, the web service and this page. They are tested.</li>
              <li>That your firewall behaves like the policy you enter here.</li>
              <li>Anything about IPv6, connection state, NAT or application traffic.</li>
            </ul>
          </div>
        </div>
        <p className="mt-6">
          <Link href="/docs" className="link">
            Read how policies are evaluated
          </Link>
        </p>
      </section>
    </div>
  );
}

function Check({ term, children }: { term: string; children: ReactNode }) {
  return (
    <div>
      <dt className="font-semibold">{term}</dt>
      <dd className="mt-1 max-w-prose leading-relaxed text-soft">{children}</dd>
    </div>
  );
}
