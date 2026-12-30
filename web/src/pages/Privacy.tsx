import { Prose } from "../components/Prose";
import { useVersion } from "../lib/useVersion";

export function Privacy() {
  const version = useVersion();
  const hours = version?.storage.retentionHours;
  return (
    <Prose title="Privacy">
      <p>
        Firewall policies describe your network. ConfigGuard keeps as little of them as possible,
        but you still send them to a server that you do not control. Consider replacing addresses
        and names if they are confidential.
      </p>
      <h2>Your policy</h2>
      <p>
        On the public site, the policy or firewall rules are sent to the server over HTTPS, analyzed
        in memory and discarded when the request ends. They are not written to a database, a file or
        a log. The same holds for both versions in a comparison, regression suites and their
        results.
      </p>
      <h2>Saved reports</h2>
      {version && !version.storage.enabled ? (
        <p>This server does not save reports.</p>
      ) : (
        <>
          <p>
            A report is saved only if you select that option. It contains the name and description
            of the policy, the identifiers and descriptions of rules, invariants and queries, zone
            names, and the addresses and ports of example packets. For iptables and nftables rules,
            the description of a rule is its original text. For AWS security groups, it has the
            addresses, ports, group names and your description of the rule.
          </p>
          <ul>
            <li>
              It is deleted after {hours ? `${hours} hours` : "a fixed time"}, or earlier if you
              delete it. Database backups can contain it for longer; the operator decides for how
              long.
            </li>
            <li>
              Anyone who has the link can read and delete it. There are no accounts and there is no
              list of reports, so a lost link cannot be recovered.
            </li>
          </ul>
        </>
      )}
      <h2>Logs</h2>
      <p>
        The application logs the time, type, status and duration of requests. It does not log
        addresses of visitors, policy contents or links to reports. The network provider in front of
        the server, Cloudflare, processes connection data under its own terms.
      </p>
      <h2>In your browser</h2>
      <p>
        There are no cookies set by this application, no analytics and no third-party scripts. The
        choice between the light and the dark theme is kept in local storage.
      </p>
    </Prose>
  );
}
