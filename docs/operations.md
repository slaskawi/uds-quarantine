# Configuration and Operations

Set chart values directly or provide a Zarf values file.

| Value | Default | Purpose |
| --- | --- | --- |
| `kubeAPIPort` | `6443` | Kubernetes API port allowed from the controller. |
| `eligiblePackages` | `[]` | Exact `namespace/package` entries enrolled for containment. Empty enrolls nothing. |
| `admin.enabled` | `true` | Register the Admin Gateway route and authservice client. |
| `admin.host`, `admin.domain` | `quarantine`, `uds.dev` | Admin hostname and UDS domain. |
| `admin.realm`, `admin.tokenHeader` | `uds`, `Authorization` | Keycloak realm and bearer-token header. |
| `admin.caConfigMap` | `uds-quarantine-ca` | Optional issuer CA bundle ConfigMap containing `ca-bundle.pem`. |
| `admin.issuerDialAddress` | Tenant Gateway service on port 443 | Internal JWKS connection address; TLS verifies the public issuer name. |
| `falco.enabled` | `true` | Consume Falco PolicyReports. |
| `falco.severities` | `[critical, high]` | Blocking result severities. |
| `falco.rules` | `[]` | Optional exact Falco rule allowlist. Empty accepts every blocking rule. |

Keycloak enrollment requires Kubernetes-based recovery because containment also makes its login
service unavailable.

The Falco installation must create namespaced `wgpolicyk8s.io/v1alpha2` PolicyReports. Report names
are not significant; results are identified by `source: Falco`.

## Inspect

```sh
kubectl -n uds-quarantine get quarantines
kubectl -n uds-quarantine logs deploy/uds-quarantine
kubectl -n example get package,networkpolicy,authorizationpolicy
kubectl -n example get policyreport -o yaml
```

- **Pending** means admission or Package reconciliation is still converging.
- **Policies applied** means the controller observed suspended Package reconciliation and installed
  the containment resources.
- **Error** indicates an identity conflict or Kubernetes API failure. Containment remains durable
  when its namespace marker exists, and reconciliation retries.
- **Released** means Package reconciliation is Ready and quarantine-owned controls were removed.

Reserve these names for the controller:

- Namespace labels `quarantine.uds.dev/quarantine` and `quarantine.uds.dev/recovery`
- Package annotation `quarantine.uds.dev/suspend-owner`
- NetworkPolicy selector key `quarantine.uds.dev/suspended`
- NetworkPolicy and AuthorizationPolicy name `uds-quarantine-deny`

Release active states before uninstalling the chart. An orphaned namespace marker is a
cluster-administrator recovery condition; inspect the Quarantine UID and owned deny resources
before changing it.

## Validate

```sh
uds run
```

The default task prepares the pinned Core and Falco installation, builds the image, runs a
disconnected Zarf dev deploy, exercises fixture network containment and recovery, then validates a
real Falco-triggered Keycloak containment and manual release. Fixture namespaces persist between
runs while transient test resources are reset. Each stage is also available as a named task or
`scripts/test-live` command for focused troubleshooting.

Run the source and chart checks independently when a cluster is not available:

```sh
uds run lint
helm lint charts/quarantine --kube-version 1.37.2
uds zarf dev lint .
```
