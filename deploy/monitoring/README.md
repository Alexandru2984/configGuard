# ConfigGuard monitoring

Scrape the private API container at port 8080, path `/metrics`, using the Prometheus job name
`configguard`. The collector must be attached to the deployment's private application network.
Never publish the API port or proxy metrics through the public host.

Load `configguard.rules.yml` through the operator's Prometheus rule_files configuration and
route warning/critical alerts using the site's existing Alertmanager setup. These rules send no
notifications by themselves. Check before activation:

```sh
promtool check rules deploy/monitoring/configguard.rules.yml
```

Storage metrics use the count of unexpired reports and the byte total of all stored report values,
including expired reports until purged. They refresh every ten minutes. Storage usage gauges are
omitted if the query fails; the availability gauge distinguishes failure from an empty store.
The byte budget is a report-value budget, not PostgreSQL disk size. No policy names, addresses
or report identifiers are metric labels. Queue and incomplete analysis alerts are operational
signals; they do not justify removing safety limits.
