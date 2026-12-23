# UDS Quarantine

UDS Quarantine provides automated containment and explicit recovery for UDS application packages.
It consumes Falco `PolicyReport` findings, suspends the affected `Package`, applies namespace-wide
Istio and NetworkPolicy denies, and exposes an authenticated admin UI for manual decisions.

Containment does not restart workloads. It preserves live Pods for investigation while preventing
UDS package reconciliation or a package redeploy from removing the quarantine.

## Requirements

- Kubernetes 1.36 or later with `admissionregistration.k8s.io/v1` admission policies
- UDS Core `feat/quarantine-support` at commit `deafc8d` or later
- Falco with PolicyReport output and the `policyreports.wgpolicyk8s.io` CRD
- Istio and a working Kubernetes NetworkPolicy provider

The controller discovers namespaces containing one enrolled UDS `Package`. Protected infrastructure
namespaces are excluded. Applications must be enrolled with `eligiblePackages` entries in
`namespace/package` form; the empty default enrolls nothing.

## Develop and Deploy

[`mise.toml`](mise.toml) pins the development toolchain. Docker is also required to build the
controller image and local Zarf package. The commands below assume Mise is activated in the shell.

The default task clones the pinned UDS Core revision into the ignored `uds-core/` directory, prepares
slim-dev and Falco, runs a disconnected Zarf dev deploy, exercises containment and recovery, and
checks each transition while retaining reusable labeled fixture namespaces:

```sh
mise install
uds run
```

The published slim-dev bundle does not yet include the required Package suspension behavior.
`uds run setup-core` is also available independently for focused Core setup.

For focused iteration against an already prepared cluster:

```sh
uds run lint
uds run validate
DEMO_ELIGIBLE_PACKAGES='["example/app"]' \
  uds run demo --set KUBE_CONTEXT=k3d-uds
```

The demo prints the Admin Gateway URL. Open it, sign in as a member of `/UDS Core/Admin`, and use
**Quarantine** or **Recover** with an incident reason.

The CLI wrapper accepts either a protected cookie jar or a signed bearer token for the
`uds-quarantine` client:

```sh
export QUARANTINE_URL=https://quarantine.admin.uds.dev
export QUARANTINE_REASON='Investigating a runtime alert'
./quarantine on example/example

QUARANTINE_REASON='Recovery approved' ./quarantine off example/example
```

Set `QUARANTINE_COOKIE_JAR` or `QUARANTINE_TOKEN` before using the wrapper. Requests pin the
displayed incident revision so a stale response cannot release a newer quarantine.

## Recovery

Recovery is manual. The controller marks the namespace as recovering, removes its Package
suspension, and waits for UDS Core to reconcile the current Package generation. NetworkPolicy
allows remain suspended and the Istio deny remains active during that reconciliation. The
controller then restores the preserved NetworkPolicies and removes its deny resources.

Recovery does not restart Pods or validate persistent data, credentials, dependencies, or root
cause remediation. Complete those checks out of band before authorizing recovery.

## Limits

NetworkPolicy and Istio enforcement converge asynchronously. Existing TCP connections and ambient
HBONE tunnels may remain usable until the provider or mesh closes them. Host-network traffic,
node-local traffic, loopback, and provider-specific protocols retain their Kubernetes limitations.
Verify containment from an approved fresh probe when packet-level evidence is required.

[Architecture and security](docs/architecture.md) · [Configuration and operations](docs/operations.md)
