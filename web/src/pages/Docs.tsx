import type { ReactNode } from "react";
import { Prose } from "../components/Prose";
import { SeverityTag } from "../components/SeverityTag";
import { useVersion } from "../lib/useVersion";

const example = `{
  "schemaVersion": 1,
  "name": "Example",
  "defaultAction": "deny",
  "zones": [
    { "name": "internet", "trust": "untrusted", "addresses": "0.0.0.0/0" },
    { "name": "db", "trust": "trusted", "addresses": ["10.0.3.0/24"] }
  ],
  "rules": [
    {
      "id": "allow-app",
      "action": "allow",
      "protocol": "tcp",
      "source": "10.0.2.0/24",
      "destination": "zone:db",
      "destinationPorts": [5432]
    }
  ],
  "invariants": [
    {
      "id": "db-is-private",
      "protocol": "any",
      "source": "192.168.0.0/16",
      "destination": "zone:db",
      "expect": "deny",
      "severity": "critical"
    }
  ]
}`;

export function Docs() {
  const version = useVersion();
  return (
    <Prose title="Documentation">
      <h2>How a policy is evaluated</h2>
      <p>
        Rules are tried in order. The first rule that matches a packet decides whether it is allowed
        or denied, and later rules are not looked at. If no rule matches, the default action
        applies. Each packet is judged on its own: there is no connection state, so replies need
        their own rules.
      </p>
      <h2>Policy studio</h2>
      <p>
        Use{" "}
        <a className="link" href="/studio">
          Studio
        </a>{" "}
        to edit rules, zones and checks, explore directed zone reachability, and save local
        versions. Export a regression suite for the native CLI with{" "}
        <code>configguard check-suite suite.json</code>.
      </p>
      <h2>UFW, firewalld and Azure NSG</h2>
      <p>
        Analyze active English <code>ufw status verbose</code>, one zone from
        <code> firewall-cmd --list-all --zone=NAME</code>, or JSON from
        <code> az network nsg show -o json</code> including default security rules. Imports are
        partial: system rules, other zones, network composition and routing are outside the selected
        scope. Named firewalld services and Azure service tags remain conditional. Unsupported rule
        effects are rejected.
      </p>
      <p>
        <a className="link" href="/offline">
          Offline analysis
        </a>{" "}
        explains how to run the same native engine on your computer without sending policies to the
        public service.
      </p>
      <h2>iptables rules</h2>
      <p>
        Paste the output of <code>iptables-save</code> or <code>iptables -S</code> into the editor.
        One built-in chain is analyzed at a time, including the chains it calls. The result is about
        the <strong>first packet of new connections</strong> on the interfaces you choose. Rules for
        established connections and other interfaces are left out, and the editor says so behind
        each of them. A rule that is never used for one choice can be essential for another, so
        check the others before you remove it.
      </p>
      <p>
        Conditions that cannot be analyzed, such as rate limits, address sets and ICMP types, make a
        rule conditional. When the question is what can get in, a conditional <code>ACCEPT</code>{" "}
        counts as open and a conditional <code>DROP</code> does not count.
      </p>
      <p>
        IPv4 and IPv6 have separate rules in Linux. Paste the output of <code>iptables-save</code>{" "}
        and <code>ip6tables-save</code> one after the other, and choose which of them the result is
        about. Neighbor discovery is not checked: a firewall that drops by default must accept
        ICMPv6 types 133 to 136, or IPv6 stops working.
      </p>
      <p>
        Only the filter table is read. Addresses are those after destination NAT, so for Docker they
        are the addresses of containers.
      </p>
      <h2>nftables rules</h2>
      <p>
        Paste the output of <code>nft list ruleset</code>, not the file that you load: variables,
        includes and names of services are not read. If iptables made the rules, prefer{" "}
        <code>iptables-save</code>, because <code>nft</code> cannot print all of them.
      </p>
      <p>
        One hook is analyzed at a time: <code>input</code>, <code>forward</code> or{" "}
        <code>output</code>. A packet has to pass <strong>every chain</strong> at the hook, so{" "}
        <code>accept</code> in one table does not open a port that another table drops. The result
        combines these chains and names all of them. Sets and maps are read with their entries,
        unless rules or timeouts change them; such a set makes a rule conditional.
      </p>
      <p>
        Everything else is as for iptables: new connections, chosen interfaces, IPv4 or IPv6, and
        conditional rules for what cannot be analyzed. NAT and chains at other hooks are not read.
      </p>
      <h2>AWS security groups</h2>
      <p>
        Paste the output of <code>aws ec2 describe-security-groups</code> in its JSON form. If it is
        too long, add <code>--group-ids</code> with the groups of one resource.
      </p>
      <p>
        Choose <strong>all groups that the resource has</strong>, because their rules add up: a port
        that one group opens is open, whatever the others say. The rules have no order. If one
        covers another, the smaller one is reported, although the larger one may be the mistake.
        Security groups let replies through, so the result is about new connections in one
        direction.
      </p>
      <p>
        The text does not tell which addresses belong to another security group or to a prefix list,
        so rules about them are conditional, as are ICMP types. In IPv4, members of a group are
        taken to have private addresses. Network ACLs, route tables and public addresses are not
        read: an open port is only reachable if they let traffic through as well.
      </p>
      <h2>Traffic lab and verified cleanup</h2>
      <p>
        After analyzing a policy, open the traffic lab to test a source, destination, protocol and
        optional ports. Choose reachability, must allow or must deny. Each check runs against the
        analyzed document and can be added to its queries or invariants. Imported policies retain
        their selected traffic scope. A check may be inconclusive if its work budget is exhausted.
      </p>
      <p>
        For complete policies without conditional rules, verified rule cleanup can remove rules that
        the engine identifies as unreachable or redundant. It enables export only after a complete
        comparison finds no changed packet decisions. Review the cleaned policy before translating
        it to a device configuration.
      </p>
      <h2>Comparing two versions</h2>
      <p>
        A comparison lists the traffic that two versions treat differently: one entry for every pair
        of rules, one from each version, with a packet as an example. If it is complete and lists
        nothing, both versions decide every packet alike, however different they look. Invariants
        and queries are not compared; analyze the new version to check them.
      </p>
      <p>
        A conditional rule whose conditions did not change is taken to apply to the same packets in
        both versions. For iptables and nftables rules, one chain or hook and one choice of
        interfaces is compared at a time, so repeat the comparison for the others. For AWS, it is
        one direction and the same security groups on both sides. The two versions can have
        different formats, for example before and after a move to nftables.
      </p>
      <h2>The policy document</h2>
      <pre className="whitespace-pre-wrap break-words bg-sunken p-4 font-mono text-[13px] leading-relaxed">
        {example}
      </pre>
      <Table
        caption="Fields"
        head={["Field", "Meaning"]}
        rows={[
          [
            <code key="k">families</code>,
            <>
              What the policy is about: <code>"ipv4"</code>, <code>"ipv6"</code> or a list of both.
              IPv4 if omitted. The result says nothing about the other family.
            </>,
          ],
          [
            <code key="k">protocol</code>,
            <>
              <code>any</code>, <code>tcp</code>, <code>udp</code>, <code>icmp</code>,{" "}
              <code>icmpv6</code>, a protocol number, or a list.
            </>,
          ],
          [
            <code key="k">source, destination</code>,
            <>
              <code>any</code>, an address, a prefix such as <code>10.0.0.0/8</code> or{" "}
              <code>2001:db8::/32</code>, a range such as <code>10.0.0.1-10.0.0.9</code>, or{" "}
              <code>zone:NAME</code>. One value or a list. <code>any</code> covers all families of
              the policy, <code>0.0.0.0/0</code> only IPv4 and <code>::/0</code> only IPv6.
            </>,
          ],
          [
            <code key="k">sourcePorts, destinationPorts</code>,
            <>
              A port, a range such as <code>"8000-8010"</code>, or a list. Only with{" "}
              <code>tcp</code> and <code>udp</code>. All ports if omitted.
            </>,
          ],
          [
            <code key="k">priority</code>,
            "Optional number. If rules have priorities, all of them must, and the smallest number is tried first. Otherwise the order of the list counts.",
          ],
          [
            <code key="k">conditional</code>,
            <>
              Optional. With <code>true</code>, the rule has further conditions and may not apply.
              Every answer then covers both possibilities. A text in <code>condition</code> can say
              what they are; it is only used to recognize the same conditions in another version.
            </>,
          ],
          [
            <code key="k">zones</code>,
            "Named address sets. The trust level (untrusted, restricted or trusted) is only used to look for risks.",
          ],
          [
            <code key="k">invariants</code>,
            <>
              Traffic that must always get the action in <code>expect</code>. The severity is yours
              to choose; the default is high.
            </>,
          ],
          [
            <code key="k">queries</code>,
            "Traffic you want to know about. The answer is allowed, denied or partly allowed.",
          ],
        ]}
      />
      <p>
        Unknown fields, repeated keys, prefixes with host bits set and addresses of a family that
        the policy does not name are rejected rather than guessed at.
      </p>
      <h2>Findings</h2>
      <Table
        caption="Categories of findings"
        head={["Category", "Meaning"]}
        rows={[
          ["Violated invariants", "The policy breaks a requirement that you declared. Certain."],
          [
            "Rules that never take effect",
            "Earlier rules match everything the rule matches. Certain; whether it matters depends on what you intended.",
          ],
          ["Possible risks", "Allowed traffic that is often a mistake. A judgement, not a proof."],
          ["Observations", "Facts such as redundant rules that need no action."],
        ]}
      />
      <Table
        caption="Severities"
        head={["Severity", "Used for"]}
        rows={[
          [
            <SeverityTag key="s" severity="critical" />,
            "Only invariants that you declared critical yourself.",
          ],
          [
            <SeverityTag key="s" severity="high" />,
            "Invariants by default. Deny rules without effect whose traffic is allowed. Sensitive services open to untrusted zones. Rules that allow everything.",
          ],
          [
            <SeverityTag key="s" severity="medium" />,
            "Allow rules without effect whose traffic is denied. Untrusted zones that reach trusted ones. Allow as the default action.",
          ],
          [
            <SeverityTag key="s" severity="low" />,
            "Duplicate and unreachable rules that change nothing.",
          ],
          [<SeverityTag key="s" severity="info" />, "Observations."],
        ]}
      />
      <h2>Limits</h2>
      {version ? (
        <p>
          A document has at most {version.limits.documentBytes / 1024} KiB, {version.limits.rules}{" "}
          rules, {version.limits.zones} zones, {version.limits.invariants} invariants and{" "}
          {version.limits.queries} queries. Every analysis or comparison has the same work limit. If
          it is reached, the report is marked incomplete and lists the checks without an answer.
        </p>
      ) : (
        <p>The limits of this server are not available at the moment.</p>
      )}
      <h2>What the result does not cover</h2>
      <ul>
        <li>Address families that the policy does not name.</li>
        <li>Connection state, NAT, network interfaces, ICMP types and application protocols.</li>
        <li>Whether the firewall was configured the way the document says.</li>
        <li>Risks that no invariant describes and no check looks for.</li>
      </ul>
    </Prose>
  );
}

function Table({ caption, head, rows }: { caption: string; head: string[]; rows: ReactNode[][] }) {
  return (
    <div className="overflow-x-auto border-y border-line">
      <table className="w-full text-left text-[15px]">
        <caption className="sr-only">{caption}</caption>
        <thead className="border-b border-line text-sm text-soft">
          <tr>
            {head.map((h) => (
              <th key={h} scope="col" className="px-4 py-2 font-semibold">
                {h}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((cells, i) => (
            // biome-ignore lint/suspicious/noArrayIndexKey: The rows are constant.
            <tr key={i} className="border-b border-line align-baseline last:border-0">
              {cells.map((cell, j) => (
                // biome-ignore lint/suspicious/noArrayIndexKey: The cells are constant.
                <td key={j} className="px-4 py-2.5 first:w-1/3">
                  {cell}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
