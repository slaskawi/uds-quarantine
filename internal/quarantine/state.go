package quarantine

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/util/retry"
)

var (
	Packages              = schema.GroupVersionResource{Group: "uds.dev", Version: "v1alpha1", Resource: "packages"}
	Quarantines           = schema.GroupVersionResource{Group: "quarantine.uds.dev", Version: "v1alpha1", Resource: "quarantines"}
	AuthorizationPolicies = schema.GroupVersionResource{Group: "security.istio.io", Version: "v1", Resource: "authorizationpolicies"}
	ErrTarget             = errors.New("package is missing, ineligible, or its identity changed")
	ErrConflict           = errors.New("quarantine belongs to a previous package identity")
	ErrRevision           = errors.New("quarantine changed since it was loaded")
)

type Target struct {
	Namespace    string    `json:"namespace"`
	Package      string    `json:"package"`
	PackageUID   types.UID `json:"packageUID"`
	NamespaceUID types.UID `json:"namespaceUID"`
}

type Spec struct {
	Target      `json:",inline"`
	Quarantine  bool   `json:"quarantine"`
	Reason      string `json:"reason"`
	RequestedAt string `json:"requestedAt"`
}

type Status struct {
	ObservedGeneration int64  `json:"observedGeneration"`
	Phase              string `json:"phase"`
	Message            string `json:"message,omitempty"`
}

type Revision struct {
	UID        types.UID `json:"uid"`
	Generation int64     `json:"generation"`
}

func revisionOf(state *unstructured.Unstructured) Revision {
	return Revision{UID: state.GetUID(), Generation: state.GetGeneration()}
}

type ManualDecision struct {
	Revision Revision
	Issuer   string
	Subject  string
}

type Row struct {
	Spec
	Status
	Revision Revision `json:"revision"`
}

type Store struct {
	initWrite sync.Once
	writeGate chan struct{}
	Kube      kubernetes.Interface
	Dynamic   dynamic.Interface
	Namespace string
	Eligible  map[string]string
}

func (s *Store) lock(ctx context.Context) error {
	s.initWrite.Do(func() { s.writeGate = make(chan struct{}, 1) })
	select {
	case <-ctx.Done():
		return ctx.Err()
	case s.writeGate <- struct{}{}:
		if err := ctx.Err(); err != nil {
			s.unlock()
			return err
		}
		return nil
	}
}

func (s *Store) unlock() {
	<-s.writeGate
}

func (s *Store) States() dynamic.ResourceInterface {
	return s.Dynamic.Resource(Quarantines).Namespace(s.Namespace)
}

func Protected(namespace, self string) bool {
	switch namespace {
	case self, "default", "authservice", "envoy-default-gateway", "envoy-gateway-system", "falco", "grafana",
		"istio-admin-gateway", "istio-egress-ambient", "istio-egress-gateway", "istio-passthrough-gateway",
		"istio-system", "istio-tenant-gateway", "loki", "metrics-server", "monitoring", "pepr-system", "prometheus-stack",
		"uds-crds", "uds-dev-stack", "uds-policy-exemptions", "uds-portal", "vector", "velero", "zarf":
		return true
	}
	return strings.HasPrefix(namespace, "kube-")
}

func ParseEligible(entries []string, self string) (map[string]string, error) {
	out := make(map[string]string, len(entries))
	for _, entry := range entries {
		namespace, name, ok := strings.Cut(entry, "/")
		if !ok || len(validation.IsDNS1123Label(namespace)) != 0 ||
			len(validation.IsDNS1123Subdomain(name)) != 0 || Protected(namespace, self) || out[namespace] != "" {
			return nil, fmt.Errorf("invalid or duplicate eligible package %q", entry)
		}
		out[namespace] = name
	}
	return out, nil
}

// A Package is eligible only when it is the sole Package in its namespace.
func (s *Store) targetFor(ns *corev1.Namespace, pkg *unstructured.Unstructured) (Target, error) {
	if s.protectedNamespace(ns.Name) || protectedOwner(ns.Labels) ||
		ns.DeletionTimestamp != nil || pkg.GetDeletionTimestamp() != nil ||
		s.Eligible[ns.Name] != pkg.GetName() {
		return Target{}, ErrTarget
	}
	return Target{Namespace: ns.Name, Package: pkg.GetName(), PackageUID: pkg.GetUID(), NamespaceUID: ns.UID}, nil
}

func (s *Store) protectedNamespace(namespace string) bool {
	return Protected(namespace, s.Namespace)
}

func protectedOwner(labels map[string]string) bool {
	switch labels["zarf.dev/package"] {
	case "core", "core-base", "core-monitoring", "core-runtime-security", "core-identity-authorization",
		"core-backup-restore", "core-logging", "core-portal", "core-metrics-server", "core-crds":
		return true
	}
	return false
}

// An empty name resolves the only Package in a named namespace for a Falco alert.
func (s *Store) Resolve(ctx context.Context, namespace, name string) (Target, error) {
	if s.protectedNamespace(namespace) || s.Eligible[namespace] == "" {
		return Target{}, ErrTarget
	}
	ns, err := s.Kube.CoreV1().Namespaces().Get(ctx, namespace, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return Target{}, ErrTarget
	}
	if err != nil {
		return Target{}, err
	}
	packages, err := s.Dynamic.Resource(Packages).Namespace(namespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		return Target{}, err
	}
	if len(packages.Items) != 1 || (name != "" && packages.Items[0].GetName() != name) {
		return Target{}, ErrTarget
	}
	return s.targetFor(ns, &packages.Items[0])
}

type NamespaceSnapshot struct {
	UID    types.UID
	Marker string
	Target Target
}

func (s *Store) Discover(ctx context.Context) (map[string]NamespaceSnapshot, error) {
	packages, err := s.Dynamic.Resource(Packages).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, err
	}
	namespaces, err := s.Kube.CoreV1().Namespaces().List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, err
	}
	byNamespace := make(map[string]*unstructured.Unstructured)
	for i := range packages.Items {
		pkg := &packages.Items[i]
		name := pkg.GetNamespace()
		if _, exists := byNamespace[name]; exists {
			byNamespace[name] = nil
		} else {
			byNamespace[name] = pkg
		}
	}
	inventory := make(map[string]NamespaceSnapshot, len(namespaces.Items))
	for i := range namespaces.Items {
		ns := &namespaces.Items[i]
		if ns.DeletionTimestamp != nil {
			continue
		}
		entry := NamespaceSnapshot{UID: ns.UID, Marker: ns.Labels[Marker]}
		if pkg := byNamespace[ns.Name]; pkg != nil {
			entry.Target, _ = s.targetFor(ns, pkg)
		}
		inventory[ns.Name] = entry
	}
	return inventory, nil
}

func ValidReason(reason string) bool {
	return strings.TrimSpace(reason) != "" && utf8.ValidString(reason) &&
		utf8.RuneCountInString(reason) <= 256 && strings.IndexFunc(reason, unicode.IsControl) < 0
}

func Decode(state *unstructured.Unstructured) (Spec, Status, error) {
	var spec Spec
	var status Status
	fields, found, err := unstructured.NestedMap(state.Object, "spec")
	if err != nil || !found {
		return spec, status, errors.New("missing or invalid quarantine spec")
	}
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(fields, &spec); err != nil {
		return spec, status, err
	}
	if fields, found, _ := unstructured.NestedMap(state.Object, "status"); found {
		return spec, status, runtime.DefaultUnstructuredConverter.FromUnstructured(fields, &status)
	}
	return spec, status, nil
}

// Request persists intent with a resource-version precondition. A Falco event
// can only activate a state newer than its last committed manual decision.
func (s *Store) Request(ctx context.Context, target Target, on bool, reason string, publicationTime time.Time, manual *ManualDecision) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if err := s.lock(ctx); err != nil {
		return err
	}
	defer s.unlock()
	return retry.RetryOnConflict(retry.DefaultRetry, func() error {
		ns, err := s.Kube.CoreV1().Namespaces().Get(ctx, target.Namespace, metav1.GetOptions{})
		if apierrors.IsNotFound(err) || (err == nil && (ns.UID != target.NamespaceUID || ns.DeletionTimestamp != nil)) {
			return ErrTarget
		}
		if err != nil {
			return err
		}

		state, err := s.States().Get(ctx, string(target.NamespaceUID), metav1.GetOptions{})
		create := apierrors.IsNotFound(err)
		if err != nil && !create {
			return err
		}
		observed := Revision{}
		if !create {
			observed = revisionOf(state)
		}
		if manual != nil && manual.Revision != observed {
			return ErrRevision
		}
		if create && !on {
			return ErrTarget
		}
		if on {
			live, err := s.Resolve(ctx, target.Namespace, target.Package)
			if err != nil {
				return err
			}
			if live != target {
				return ErrTarget
			}
		}

		stamp := time.Now().UTC()
		if !publicationTime.IsZero() {
			stamp = publicationTime.UTC()
		}
		if !create {
			spec, status, err := Decode(state)
			if err != nil {
				return err
			}
			if spec.Target != target && (!on || spec.Quarantine || status.Phase != "Released" ||
				status.ObservedGeneration != state.GetGeneration() || ns.Labels[Marker] != "") {
				return ErrConflict
			}
			if !publicationTime.IsZero() {
				previous, err := time.Parse(time.RFC3339Nano, spec.RequestedAt)
				if err != nil {
					return err
				}
				if !stamp.After(previous) || spec.Quarantine {
					return nil
				}
			}
		}
		fields, err := runtime.DefaultUnstructuredConverter.ToUnstructured(&Spec{
			Target: target, Quarantine: on, Reason: reason, RequestedAt: stamp.Format(time.RFC3339Nano),
		})
		if err != nil {
			return err
		}
		if create {
			if ns.Labels[Marker] != "" {
				return ErrConflict
			}
			state = &unstructured.Unstructured{Object: map[string]any{
				"apiVersion": Quarantines.Group + "/" + Quarantines.Version, "kind": "Quarantine",
				"metadata": map[string]any{"name": string(target.NamespaceUID), "namespace": s.Namespace},
				"spec":     fields,
			}}
			name := state.GetName()
			state, err = s.States().Create(ctx, state, metav1.CreateOptions{})
			if apierrors.IsAlreadyExists(err) {
				return apierrors.NewConflict(Quarantines.GroupResource(), name, err)
			}
		} else {
			state.Object["spec"] = fields
			state, err = s.States().Update(ctx, state, metav1.UpdateOptions{})
		}
		if err == nil && manual != nil {
			slog.Info("admin quarantine decision", "issuer", manual.Issuer, "subject", manual.Subject,
				"namespace", target.Namespace, "namespaceUID", target.NamespaceUID, "package", target.Package,
				"packageUID", target.PackageUID, "stateUID", state.GetUID(), "generation", state.GetGeneration(),
				"quarantine", on)
		}
		return err
	})
}
