import { Link } from "wouter";
import { Prose } from "../components/Prose";

export function Offline() {
  return (
    <Prose title="Offline analysis">
      <p>
        Run ConfigGuard on your own computer with the same Lean engine, all studio tools and no
        report database. Prepare the images while connected, then use the local browser workspace
        without internet.
      </p>
      <h2>Prepare the application</h2>
      <p>
        Clone the{" "}
        <a className="link" href="https://github.com/Alexandru2984/configGuard">
          source repository
        </a>{" "}
        at a reviewed release. With Docker Compose installed, run the following in the repository
        directory while online:
      </p>
      <pre className="overflow-auto">docker compose build api web</pre>
      <h2>Start the local workspace</h2>
      <pre className="overflow-auto">{`docker compose --env-file /dev/null -f compose.offline.yaml up -d --wait --no-build --pull never`}</pre>
      <p>
        Open <code>http://127.0.0.1:18891</code> on this computer. The local API performs analysis
        and comparison; policies are sent only to that instance. Storage is disabled. Local versions
        still require an explicit save.
      </p>
      <h2>Stop the workspace</h2>
      <pre className="overflow-auto">
        docker compose --env-file /dev/null -f compose.offline.yaml down
      </pre>
      <h2>Command line</h2>
      <p>
        The native executable also works offline. Run <code>configguard analyze policy.json</code>{" "}
        or <code>configguard check-suite suite.json</code>. Browser-native WebAssembly execution is
        under investigation.
      </p>
      <Link href="/studio" className="button button-primary">
        Open studio
      </Link>
    </Prose>
  );
}
