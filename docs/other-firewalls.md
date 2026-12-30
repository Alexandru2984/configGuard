# Additional firewall imports

Imports are offline and partial. They represent one direction/family (or one zone) of new
connections, with no routing, NAT, state, host discovery or live firewall verification.
Unsupported constructs can cause rejection; uncertainty is preserved by conditional rules.

- **UFW:** English `ufw status verbose` from an active firewall. Numeric TCP/UDP ports, explicit
  addresses/prefixes, Anywhere, ALLOW/DENY/REJECT/LIMIT, and declared incoming/outgoing defaults.
  Rate limits are conditional. Application profiles and interface-specific endpoints are rejected.
  Before/after rules and forwarding are outside scope. See [Ubuntu UFW](https://wiki.ubuntu.com/UFW).
- **firewalld:** `firewall-cmd --list-all --zone=NAME` for one zone. Numeric ports and protocols,
  source ports, and the zone target. Named services are conditional because local definitions
  may be overridden. Rich rules, ICMP blocks/inversion, masquerading and forward-port translation
  are rejected. Zone selection, inter-zone policies, forwarding and state are outside scope.
  See [firewall-cmd](https://firewalld.org/documentation/man-pages/firewall-cmd).
- **Azure NSG:** `az network nsg show -g RESOURCE_GROUP -n NAME -o json` (one NSG, including
  defaultSecurityRules). Explicit priority, direction, protocol, ranges and access are read.
  Service tags become conditional address membership; application security group membership is
  rejected. NIC/subnet composition and state are excluded. See
  [Azure CLI NSGs](https://learn.microsoft.com/en-us/cli/azure/network/nsg/rule).

Use the Analyze page to paste an export and select a direction or family. Studio accepts the
default import scope; use Analyze to choose a different scope before opening it in Studio.
CLI commands are `import-ufw`, `import-firewalld`, and `import-azure-nsg`.
API routes are `/api/v1/imports/ufw`, `/api/v1/imports/firewalld`, and
`/api/v1/imports/azure-nsg`. Samples are in `fixtures/ufw`, `fixtures/firewalld`, and
`fixtures/azure`.
