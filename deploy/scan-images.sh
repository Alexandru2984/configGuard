#!/bin/sh
# Scan explicitly named local images without giving the scanner access to the Docker socket.
# Report every high/critical OS finding and fail if a vendor fix is available.
set -eu
if [ "$#" -eq 0 ]; then
    echo "usage: $0 IMAGE [IMAGE ...]" >&2
    exit 2
fi
umask 077
scan_dir="$(mktemp -d "${TMPDIR:-/tmp}/configguard-image-scan.XXXXXX")"
trap 'rm -rf "$scan_dir"' EXIT
mkdir "$scan_dir/cache" "$scan_dir/input"
scanner=aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36
failed=0
for image do
    docker image save --output "$scan_dir/input/image.tar" "$image"
    docker run --rm --read-only --cap-drop=ALL --security-opt=no-new-privileges:true \
        --pids-limit=64 --memory=1536m --cpus=1.5 --user "$(id -u):$(id -g)" \
        --tmpfs /tmp:size=512m,mode=1777 -e HOME=/tmp \
        --mount "type=bind,src=$scan_dir/input,dst=/input,readonly" \
        --mount "type=bind,src=$scan_dir/cache,dst=/cache" \
        "$scanner" image --cache-dir /cache --timeout 3m --scanners vuln --pkg-types os \
        --severity HIGH,CRITICAL --format json --input /input/image.tar > "$scan_dir/result.json"
    if ! python3 - "$image" "$scan_dir/result.json" <<'PY'
import json
import sys

with open(sys.argv[2]) as source:
    report = json.load(source)
results = report.get("Results") or []
if not any(result.get("Class") == "os-pkgs" or result.get("Type") in ("alpine", "debian") for result in results):
    raise SystemExit("No OS package scan result; refusing to treat it as clean.")

findings = [v for result in results for v in (result.get("Vulnerabilities") or [])]
fixable = [v for v in findings if v.get("FixedVersion")]
print(f"{sys.argv[1]}: {len(findings)} high/critical package findings, {len(fixable)} with vendor fixes")
for vulnerability in findings:
    print(vulnerability["Severity"], vulnerability["VulnerabilityID"], vulnerability["PkgName"],
          vulnerability["InstalledVersion"], vulnerability.get("FixedVersion") or "no vendor fix reported")
sys.exit(bool(fixable))
PY
    then
        failed=1
    fi
done
exit "$failed"
