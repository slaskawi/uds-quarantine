# Security Considerations

The controller fails closed around namespace and policy ownership. Quarantine state pins namespace,
Package, and guard identities; admission prevents non-controller changes to the namespace markers,
deny policy, and reserved selector terms. Kubernetes API conflicts and transient failures are
retried without recording containment as complete.

Automatic findings are accepted only from recent Falco failures at configured severities. Manual
recovery requires a current incident revision and an authenticated UDS Core administrator. Package
reconciliation, NetworkPolicy allows, and Istio access remain blocked until recovery completes.

Containment is not eradication. Persistent data, credentials, external dependencies, and root-cause
remediation require independent validation. NetworkPolicy and Istio changes also do not guarantee
termination of established connections or traffic outside their enforcement boundaries.

Run the repository lint, race tests, UI tests, Helm lint, server-side admission dry run, and live
containment workflow before release.
