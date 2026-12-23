# Architecture and Security

## Control Flow

The controller discovers eligible UDS Packages and stores each decision in a `Quarantine` resource
in its own namespace. The resource pins the namespace and Package UIDs, desired state, reason, and
request time. Manual decisions also pin the displayed resource revision.

A blocking Falco result from a namespaced `PolicyReport` requests quarantine for the sole eligible
Package in that namespace. Results must use `source: Falco`, `result: fail`, an allowed severity,
and a current timestamp. Result hashes are deduplicated in memory, and the persisted request time
prevents an older finding from overriding a later manual recovery decision.

## Containment

The controller labels the namespace with the Quarantine UID and sets these Package annotations:

- `uds.dev/reconcile: suspended`
- `quarantine.uds.dev/suspend-owner: <quarantine UID>`

Native admission reapplies those annotations to Package creates and updates while the namespace is
quarantined. UDS Core reports the Package as `Suspended` and performs no managed-resource
reconciliation.

The controller also creates a namespace-wide Istio `DENY` AuthorizationPolicy and a deny-all
NetworkPolicy. Admission adds contradictory selector expressions to every NetworkPolicy with allow
rules, including policies created while quarantine is active. Existing policy rules and ownership
are preserved.

## Recovery

Recovery requires an authenticated manual decision. A recovery marker disables Package suspension
admission while NetworkPolicy admission remains active. The controller removes its suspension
annotations and waits for the Package to reach `Ready` at its current generation. It then removes
the namespace markers, restores only its NetworkPolicy selector expressions, deletes its owned
deny NetworkPolicy, and removes its Istio deny.

If the namespace or Package identity changes, the controller reports a conflict and retains
containment. The guard and deny resources are UID-bound. Deleting state out of band leaves the
namespace marker and containment in place for cluster-administrator recovery.

## Trust Boundaries

The Kubernetes and Falco infrastructure administrators are trusted. PolicyReport write access can
request automatic containment. The controller service account can update eligible Packages,
namespace labels, NetworkPolicies, and its AuthorizationPolicy; access to that account and the
Quarantine resources must be restricted.

The admin API is available only through the UDS Admin Gateway. It verifies Keycloak issuer,
audience, expiry, authorized party, and exact `/UDS Core/Admin` membership. Mutations require the
configured origin, current object identities, a bounded reason, and the current incident revision.

Kubernetes NetworkPolicy is additive and provider-dependent. The admission guard is required so a
new independently managed allow cannot bypass containment. Established connections may survive a
policy change, so quarantine state proves desired API state rather than packet termination.
