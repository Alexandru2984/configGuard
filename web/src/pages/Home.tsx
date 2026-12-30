import { type ReactNode, useState } from "react";
import { Link } from "wouter";
import sample from "../../../fixtures/expected/misconfigured.json";
import type { Report } from "../api/types";
import { PacketTrace } from "../components/PacketTrace";
import { annotate } from "../lib/annotate";
import { ruleNumbers } from "../lib/labels";

/** Unedited output of the engine for the misconfigured example. */
const report = sample as unknown as Report;

const evidenceOf = (code: string, subject: string) =>
  report.findings.find((f) => f.code === code && (f.subject ?? f.rules[0]) === subject)?.evidence;

const packets = [
  {
    label: "VPN from the internet",
    evidence: evidenceOf("contradictory_rule", "deny-vpn"),
    outcome: "Rule 5 was written to block this. Rule 3 lets it in first.",
  },
  {
    label: "SSH from the internet to the DMZ",
    evidence: evidenceOf("invariant_violated", "no-public-ssh"),
    outcome: "Rule 2 should block this, but rule 1 comes first.",
  },
  {
    label: "VPN from the DMZ to the internal network",
    evidence: evidenceOf("invariant_violated", "internal-isolated"),
    outcome: "The internal network should be isolated from the DMZ. Rule 3 opens it.",
  },
];

export function Home() {
  return (
    <div className="mx-auto w-full max-w-7xl px-4 sm:px-6">
      <section className="grid items-center gap-x-16 gap-y-8 py-10 lg:grid-cols-[1fr_1.05fr] lg:py-16">
        <div>
          <h1 className="max-w-2xl text-4xl font-bold leading-[1.04] tracking-tight sm:text-5xl xl:text-6xl">
            Understand your firewall before deploying changes
          </h1>
          <p className="mt-5 max-w-lg text-lg leading-relaxed">
            Analyze the traffic your firewall allows or blocks. Find shadowed rules, broken
            isolation requirements and the concrete packets that explain them.
          </p>
          <p className="mt-4 max-w-lg leading-relaxed text-soft">
            Paste the output of <code>iptables-save</code> and <code>ip6tables-save</code>, of{" "}
            <code>nft list ruleset</code> or of <code>aws ec2 describe-security-groups</code>, or
            describe a policy yourself. UFW, firewalld and Azure NSG exports are supported too.
          </p>
          <div className="mt-7 flex flex-wrap gap-3">
            <Link
              href="/analyze?sample=none"
              className="button button-primary min-h-11 px-5 text-base"
            >
              Check your rules
            </Link>
            <Link href="/analyze?sample=misconfigured" className="button min-h-11 px-5 text-base">
              Open this example
            </Link>
          </div>
          <p className="mt-5 max-w-lg leading-relaxed text-soft">
            Changing rules?{" "}
            <Link href="/compare?sample=none" className="link">
              Compare two versions
            </Link>{" "}
            to see which traffic they treat differently before you apply the new one.
          </p>
        </div>
        <Example />
      </section>

      <section aria-label="Analysis workflows" className="grid gap-3 pb-10 md:grid-cols-3">
        <Workflow title="Analyze a policy" href="/analyze?sample=misconfigured">
          Inspect findings, explore reachability in the traffic lab and verify a rule cleanup.
        </Workflow>
        <Workflow title="Compare a change" href="/compare?sample=three-tier">
          See newly allowed or denied traffic, including changes that depend on conditional rules.
        </Workflow>
        <Workflow title="Build and test policies" href="/studio">
          Edit zones and rules, explore network topology, save versions and run regression tests.
        </Workflow>
      </section>

      <section aria-labelledby="answers" className="border-t border-line py-10">
        <h2 id="answers" className="text-2xl font-bold">
          What it says about this example
        </h2>
        <dl className="mt-5">
          <Answer question="Do my requirements hold?">
            No.{" "}
            {report.invariants.map((i, n) => (
              <span key={i.id}>
                {n > 0 && ", "}
                <code>{i.id}</code> is broken by {ruleNumbers([positionOf(i.evidence?.decidedBy)])}
              </span>
            ))}
            .
          </Answer>
          <Answer question="Which rules never run?">
            {capital(ruleNumbers(positions("unreachable"), 8))}. Together, earlier rules match all
            of their traffic.
          </Answer>
          <Answer question="What can be deleted without changing anything?">
            {capital(ruleNumbers(positions("unreachable").concat(positions("redundant")), 8))}, all
            at the same time.
          </Answer>
          <Answer question="What can the internet reach?">
            SSH and other administration and database ports in the DMZ, and one port in the internal
            network.
          </Answer>
        </dl>
      </section>

      <section aria-labelledby="trust" className="border-t border-line py-10">
        <h2 id="trust" className="text-2xl font-bold">
          How far you can trust it
        </h2>
        <div className="mt-5 grid gap-x-16 gap-y-8 md:grid-cols-2">
          <div>
            <h3 className="font-semibold">Proved in Lean 4</h3>
            <ul className="mt-2 space-y-2 leading-relaxed">
              <li>The first rule that matches decides, for every packet.</li>
              <li>Every packet shown really gets the action shown.</li>
              <li>If an invariant is said to hold, no packet of the model breaks it.</li>
              <li>Deleting all unused and redundant rules together changes no decision.</li>
              <li>If two versions are said to decide alike, no packet is treated differently.</li>
              <li>
                The rule list made from iptables or nftables chains, or from AWS security groups,
                allows whatever they allow.
              </li>
            </ul>
          </div>
          <div>
            <h3 className="font-semibold">Not proved</h3>
            <ul className="mt-2 space-y-2 leading-relaxed">
              <li>Reading your rules, the web service and this page. They are tested.</li>
              <li>That your firewall behaves like the rules you enter.</li>
              <li>Anything about connection state, NAT or application traffic.</li>
            </ul>
          </div>
        </div>
        <p className="mt-6">
          <Link href="/docs" className="link">
            How policies are evaluated
          </Link>
        </p>
      </section>
    </div>
  );
}

/** The example policy with a choice of packets, each followed to the rule that decides it. */
function Workflow({ title, href, children }: { title: string; href: string; children: ReactNode }) {
  return (
    <Link
      href={href}
      className="block rounded-xl border border-line bg-surface p-5 hover:border-accent"
    >
      <h2 className="font-bold text-accent">{title}</h2>
      <p className="mt-2 text-sm leading-relaxed text-soft">{children}</p>
    </Link>
  );
}

function Example() {
  const [chosen, setChosen] = useState(0);
  const packet = packets[chosen];
  if (!packet?.evidence) return null;
  return (
    <div className="min-w-0 rounded-2xl border border-line bg-surface p-4 shadow-sm sm:p-6">
      <fieldset>
        <legend className="text-lg font-bold">Send a packet through these eight rules</legend>
        <div className="mt-2 space-y-0.5">
          {packets.map((p, i) => (
            <label key={p.label} className="flex cursor-pointer items-center gap-2.5 py-1">
              <input
                type="radio"
                name="packet"
                checked={i === chosen}
                onChange={() => setChosen(i)}
                className="size-4 accent-ink"
              />
              {p.label}
            </label>
          ))}
        </div>
      </fieldset>
      <div className="mt-4 rounded-lg border border-line bg-sunken p-3 sm:p-5">
        <PacketTrace
          key={chosen}
          full
          evidence={packet.evidence}
          rules={report.rules}
          defaultAction={report.defaultAction}
        />
      </div>
      <p aria-live="polite" className="mt-3 font-semibold">
        {packet.outcome}
      </p>
    </div>
  );
}

function positions(status: string): number[] {
  return annotate(report)
    .rules.filter((r) => r.rule.status === status)
    .map((r) => r.position);
}

function positionOf(id: string | null | undefined): number {
  return report.rules.findIndex((r) => r.id === id) + 1;
}

function capital(text: string): string {
  return text.charAt(0).toUpperCase() + text.slice(1);
}

function Answer({ question, children }: { question: string; children: ReactNode }) {
  return (
    <div className="grid gap-x-16 gap-y-1 border-b border-line py-3.5 last:border-0 md:grid-cols-[1fr_1.6fr]">
      <dt className="font-semibold">{question}</dt>
      <dd className="leading-relaxed">{children}</dd>
    </div>
  );
}
