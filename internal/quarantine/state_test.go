package quarantine

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	netv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	kubefake "k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
)

func testStore(t *testing.T, objects ...runtime.Object) (*Store, Target) {
	t.Helper()
	pkg := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "uds.dev/v1alpha1", "kind": "Package",
		"metadata": map[string]any{"namespace": "fixture", "name": "app", "uid": "package-uid", "generation": int64(1)},
		"status":   map[string]any{"phase": "Ready", "observedGeneration": int64(1)},
	}}
	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "fixture", UID: "namespace-uid"}}
	objects = append(objects, ns)
	return &Store{
		Kube:    kubefake.NewSimpleClientset(objects...),
		Dynamic: dynamicfake.NewSimpleDynamicClient(runtime.NewScheme(), pkg), Namespace: "uds-quarantine",
		Eligible: map[string]string{"fixture": "app"},
	}, Target{Namespace: "fixture", Package: "app", PackageUID: "package-uid", NamespaceUID: "namespace-uid"}
}

func TestRequestIdentityAndReplay(t *testing.T) {
	ctx := context.Background()
	store, target := testStore(t)
	live, err := store.Resolve(ctx, "fixture", "app")
	if err != nil || live != target {
		t.Fatalf("resolve = %+v, %v", live, err)
	}
	stale := target
	stale.PackageUID = "previous"
	if err := store.Request(ctx, stale, true, "stale", time.Time{}, nil); !errors.Is(err, ErrTarget) {
		t.Fatalf("stale activation error = %v", err)
	}

	alertTime := time.Now().Add(-time.Second)
	if err := store.Request(ctx, target, true, "Falco: test", alertTime, nil); err != nil {
		t.Fatal(err)
	}
	if err := store.Request(ctx, target, false, "reviewed", time.Time{}, nil); err != nil {
		t.Fatal(err)
	}
	if err := store.Request(ctx, target, true, "Falco: replay", alertTime, nil); err != nil {
		t.Fatal(err)
	}
	record, err := store.States().Get(ctx, string(target.NamespaceUID), metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	spec, _, err := Decode(record)
	if err != nil || spec.Quarantine || spec.Reason != "reviewed" {
		t.Fatalf("replayed alert changed intent: %+v, %v", spec, err)
	}
	if err := store.Request(ctx, stale, false, "stale release", time.Time{}, nil); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale release error = %v", err)
	}
}

func TestRequestRetriesConflictAndRejectsMarkerCollision(t *testing.T) {
	ctx := context.Background()
	store, target := testStore(t)
	kube := store.Kube.(*kubefake.Clientset)
	ns, err := kube.CoreV1().Namespaces().Get(ctx, target.Namespace, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	ns.Labels = map[string]string{Marker: "another-quarantine"}
	if _, err := kube.CoreV1().Namespaces().Update(ctx, ns, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := store.Request(ctx, target, true, "test", time.Time{}, nil); !errors.Is(err, ErrConflict) {
		t.Fatalf("marker collision error = %v", err)
	}
	ns.Labels = nil
	if _, err := kube.CoreV1().Namespaces().Update(ctx, ns, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := store.Request(ctx, target, true, "test", time.Time{}, nil); err != nil {
		t.Fatal(err)
	}
	calls := 0
	store.Dynamic.(*dynamicfake.FakeDynamicClient).PrependReactor("update", "quarantines",
		func(action ktesting.Action) (bool, runtime.Object, error) {
			calls++
			if calls == 1 {
				return true, nil, apierrors.NewConflict(Quarantines.GroupResource(), string(target.NamespaceUID), errors.New("test edit conflict"))
			}
			return false, nil, nil
		})
	if err := store.Request(ctx, target, false, "test release", time.Time{}, nil); err != nil || calls != 2 {
		t.Fatalf("expected release retry, attempts=%d err=%v", calls, err)
	}
}

func TestReleaseRestoresOnlyOwnedSelector(t *testing.T) {
	ctx := context.Background()
	const owner = types.UID("state-uid")
	ours := guard(owner, "namespace-uid", "fixture")
	ours.Namespace, ours.UID = "fixture", "guard-uid"
	app := &netv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "app", Namespace: "fixture", UID: "policy-uid", Annotations: map[string]string{"other": "changed"}},
		Spec: netv1.NetworkPolicySpec{Ingress: []netv1.NetworkPolicyIngressRule{{}}, PodSelector: metav1.LabelSelector{
			MatchLabels: map[string]string{"app": "server"},
			MatchExpressions: []metav1.LabelSelectorRequirement{
				{Key: SelectorKey, Operator: metav1.LabelSelectorOpIn, Values: []string{string(owner)}},
				{Key: "tier", Operator: metav1.LabelSelectorOpExists},
				{Key: SelectorKey, Operator: metav1.LabelSelectorOpNotIn, Values: []string{string(owner)}},
			},
		}},
	}
	unrelated := app.DeepCopy()
	unrelated.Name, unrelated.UID = "unrelated", "unrelated-uid"
	unrelated.Spec.PodSelector.MatchExpressions[0].Values = []string{"foreign"}
	unrelated.Spec.PodSelector.MatchExpressions[2].Values = []string{"foreign"}

	store, target := testStore(t, ours, app, unrelated)
	c := Controller{Store: store}
	kube := store.Kube.(*kubefake.Clientset)
	kube.PrependReactor("create", "networkpolicies", func(action ktesting.Action) (bool, runtime.Object, error) {
		req := action.(ktesting.CreateActionImpl)
		if len(req.GetCreateOptions().DryRun) != 0 {
			return true, req.GetObject(), nil
		}
		return false, nil, nil
	})
	store.Kube.(*kubefake.Clientset).PrependReactor("update", "networkpolicies", func(action ktesting.Action) (bool, runtime.Object, error) {
		p := action.(ktesting.UpdateAction).GetObject().(*netv1.NetworkPolicy)
		if suspended(p, owner) {
			p.Spec.PodSelector.MatchExpressions = slices.DeleteFunc(p.Spec.PodSelector.MatchExpressions, func(expr metav1.LabelSelectorRequirement) bool {
				return expr.Key == SelectorKey
			})
		}
		return false, nil, nil
	})
	phase, err := c.reconcile(ctx, owner, Spec{Target: target})
	if err != nil || phase != "Released" {
		t.Fatalf("release = %q, %v", phase, err)
	}
	policies := store.Kube.NetworkingV1().NetworkPolicies(target.Namespace)
	got, err := policies.Get(ctx, app.Name, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !allows(got) || got.UID != app.UID || got.Annotations["other"] != "changed" ||
		len(got.Spec.PodSelector.MatchExpressions) != 1 || got.Spec.PodSelector.MatchExpressions[0].Key != "tier" {
		t.Fatalf("restored policy lost user fields: %+v", got)
	}
	if _, err := policies.Get(ctx, GuardName, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("owned guard remains: %v", err)
	}
	got, err = policies.Get(ctx, unrelated.Name, metav1.GetOptions{})
	if err != nil || !suspended(got, "foreign") {
		t.Fatalf("unrelated policy was restored: %v", err)
	}
}

func TestPackageSuspensionAndAuthorizationLifecycle(t *testing.T) {
	ctx := context.Background()
	const owner = types.UID("state-uid")
	store, target := testStore(t)
	controller := Controller{Store: store}

	if err := controller.suspendPackage(ctx, target, owner); !errors.Is(err, errPackagePending) {
		t.Fatalf("initial suspension = %v", err)
	}
	packages := store.Dynamic.Resource(Packages).Namespace(target.Namespace)
	pkg, err := packages.Get(ctx, target.Package, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if pkg.GetAnnotations()[ReconcileAnnotation] != ReconcileSuspended ||
		pkg.GetAnnotations()[SuspensionOwnerAnnotation] != string(owner) {
		t.Fatalf("Package annotations = %v", pkg.GetAnnotations())
	}
	if err := unstructured.SetNestedField(pkg.Object, "Suspended", "status", "phase"); err != nil {
		t.Fatal(err)
	}
	if _, err := packages.Update(ctx, pkg, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := controller.suspendPackage(ctx, target, owner); err != nil {
		t.Fatalf("completed suspension = %v", err)
	}

	if err := controller.ensureDenyAuthorization(ctx, target.Namespace, owner); err != nil {
		t.Fatal(err)
	}
	authorizations := store.Dynamic.Resource(AuthorizationPolicies).Namespace(target.Namespace)
	policy, err := authorizations.Get(ctx, DenyAuthorizationName, metav1.GetOptions{})
	if err != nil || policy.GetAnnotations()[Marker] != string(owner) {
		t.Fatalf("AuthorizationPolicy = %+v, %v", policy, err)
	}

	if err := controller.resumePackage(ctx, target, owner); !errors.Is(err, errPackagePending) {
		t.Fatalf("initial resume = %v", err)
	}
	pkg, err = packages.Get(ctx, target.Package, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(pkg.GetAnnotations()) != 0 {
		t.Fatalf("Package annotations remain: %v", pkg.GetAnnotations())
	}
	if err := unstructured.SetNestedField(pkg.Object, "Ready", "status", "phase"); err != nil {
		t.Fatal(err)
	}
	if _, err := packages.Update(ctx, pkg, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := controller.resumePackage(ctx, target, owner); err != nil {
		t.Fatalf("completed resume = %v", err)
	}
	if err := controller.removeDenyAuthorization(ctx, target.Namespace, owner); err != nil {
		t.Fatal(err)
	}
	if _, err := authorizations.Get(ctx, DenyAuthorizationName, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("deny AuthorizationPolicy remains: %v", err)
	}
}

func TestPackageSuspensionDoesNotClaimAnotherOwner(t *testing.T) {
	ctx := context.Background()
	store, target := testStore(t)
	packages := store.Dynamic.Resource(Packages).Namespace(target.Namespace)
	pkg, err := packages.Get(ctx, target.Package, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	pkg.SetAnnotations(map[string]string{ReconcileAnnotation: ReconcileSuspended})
	if _, err := packages.Update(ctx, pkg, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	controller := Controller{Store: store}
	if err := controller.suspendPackage(ctx, target, "state-uid"); err == nil || errors.Is(err, errPackagePending) {
		t.Fatalf("claimed an existing suspension: %v", err)
	}
	if err := controller.resumePackage(ctx, target, "state-uid"); err == nil || errors.Is(err, errPackagePending) {
		t.Fatalf("removed an existing suspension: %v", err)
	}
}

func TestControllerContainmentAndRecovery(t *testing.T) {
	ctx := context.Background()
	const owner = types.UID("state-uid")
	allow := &netv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "allow", Namespace: "fixture", UID: "allow-uid"},
		Spec: netv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}},
			Ingress:     []netv1.NetworkPolicyIngressRule{{}},
		},
	}
	store, target := testStore(t, allow)
	packages := store.Dynamic.Resource(Packages).Namespace(target.Namespace)
	pkg, err := packages.Get(ctx, target.Package, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	pkg.SetAnnotations(map[string]string{
		ReconcileAnnotation: ReconcileSuspended, SuspensionOwnerAnnotation: string(owner),
	})
	if err := unstructured.SetNestedField(pkg.Object, "Suspended", "status", "phase"); err != nil {
		t.Fatal(err)
	}
	if _, err := packages.Update(ctx, pkg, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}

	kube := store.Kube.(*kubefake.Clientset)
	locked := false
	kube.PrependReactor("update", "namespaces", func(action ktesting.Action) (bool, runtime.Object, error) {
		ns := action.(ktesting.UpdateAction).GetObject().(*corev1.Namespace)
		locked = ns.Labels[Marker] != ""
		return false, nil, nil
	})
	kube.PrependReactor("create", "networkpolicies", func(action ktesting.Action) (bool, runtime.Object, error) {
		req := action.(ktesting.CreateActionImpl)
		if len(req.GetCreateOptions().DryRun) == 0 {
			return false, nil, nil
		}
		policy := req.GetObject().(*netv1.NetworkPolicy).DeepCopy()
		if locked {
			if policy.Name == probeName {
				denied := apierrors.NewForbidden(netv1.Resource("networkpolicies"), policy.Name, errors.New("quarantine probe"))
				denied.ErrStatus.Details.Causes = []metav1.StatusCause{{Message: probeDenial}}
				return true, nil, denied
			}
			policy.Spec.PodSelector.MatchExpressions = append(policy.Spec.PodSelector.MatchExpressions,
				metav1.LabelSelectorRequirement{Key: SelectorKey, Operator: metav1.LabelSelectorOpIn, Values: []string{string(owner)}},
				metav1.LabelSelectorRequirement{Key: SelectorKey, Operator: metav1.LabelSelectorOpNotIn, Values: []string{string(owner)}},
			)
		}
		return true, policy, nil
	})
	kube.PrependReactor("update", "networkpolicies", func(action ktesting.Action) (bool, runtime.Object, error) {
		policy := action.(ktesting.UpdateAction).GetObject().(*netv1.NetworkPolicy)
		policy.Spec.PodSelector.MatchExpressions = slices.DeleteFunc(policy.Spec.PodSelector.MatchExpressions,
			func(term metav1.LabelSelectorRequirement) bool { return term.Key == SelectorKey })
		if locked {
			policy.Spec.PodSelector.MatchExpressions = append(policy.Spec.PodSelector.MatchExpressions,
				metav1.LabelSelectorRequirement{Key: SelectorKey, Operator: metav1.LabelSelectorOpIn, Values: []string{string(owner)}},
				metav1.LabelSelectorRequirement{Key: SelectorKey, Operator: metav1.LabelSelectorOpNotIn, Values: []string{string(owner)}},
			)
		}
		return false, nil, nil
	})

	controller := Controller{Store: store}
	phase, err := controller.reconcile(ctx, owner, Spec{Target: target, Quarantine: true})
	if err != nil || phase != "Policies applied" {
		t.Fatalf("containment = %q, %v", phase, err)
	}
	if _, err := store.Dynamic.Resource(AuthorizationPolicies).Namespace(target.Namespace).
		Get(ctx, DenyAuthorizationName, metav1.GetOptions{}); err != nil {
		t.Fatalf("missing deny AuthorizationPolicy: %v", err)
	}

	if _, err := controller.reconcile(ctx, owner, Spec{Target: target}); !errors.Is(err, errPackagePending) {
		t.Fatalf("start recovery = %v", err)
	}
	if _, err := controller.reconcile(ctx, owner, Spec{Target: target}); !errors.Is(err, errPackagePending) {
		t.Fatalf("resume Package = %v", err)
	}
	pkg, err = packages.Get(ctx, target.Package, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if err := unstructured.SetNestedField(pkg.Object, "Ready", "status", "phase"); err != nil {
		t.Fatal(err)
	}
	if _, err := packages.Update(ctx, pkg, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	phase, err = controller.reconcile(ctx, owner, Spec{Target: target})
	if err != nil || phase != "Released" {
		t.Fatalf("recovery = %q, %v", phase, err)
	}
	ns, err := kube.CoreV1().Namespaces().Get(ctx, target.Namespace, metav1.GetOptions{})
	if err != nil || ns.Labels[Marker] != "" || ns.Labels[RecoveryMarker] != "" {
		t.Fatalf("namespace state remains: %v, %v", ns.Labels, err)
	}
	if _, err := store.Dynamic.Resource(AuthorizationPolicies).Namespace(target.Namespace).
		Get(ctx, DenyAuthorizationName, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("deny AuthorizationPolicy remains: %v", err)
	}
	restored, err := kube.NetworkingV1().NetworkPolicies(target.Namespace).Get(ctx, allow.Name, metav1.GetOptions{})
	if err != nil || suspended(restored, owner) {
		t.Fatalf("allow policy was not restored: %v", err)
	}
}

func TestActivationContinuesAfterPolicyFailure(t *testing.T) {
	ctx := context.Background()
	const owner = types.UID("state-uid")
	allow := &netv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "allow-a", Namespace: "fixture"},
		Spec:       netv1.NetworkPolicySpec{Ingress: []netv1.NetworkPolicyIngressRule{{}}},
	}
	other := allow.DeepCopy()
	other.Name = "allow-b"
	deny := &netv1.NetworkPolicy{ObjectMeta: metav1.ObjectMeta{Name: "deny", Namespace: "fixture"}}
	deny.Spec.PodSelector.MatchExpressions = []metav1.LabelSelectorRequirement{
		{Key: SelectorKey, Operator: metav1.LabelSelectorOpExists},
	}
	store, target := testStore(t, allow, other, deny)
	kube := store.Kube.(*kubefake.Clientset)
	terms := []metav1.LabelSelectorRequirement{
		{Key: SelectorKey, Operator: metav1.LabelSelectorOpIn, Values: []string{string(owner)}},
		{Key: SelectorKey, Operator: metav1.LabelSelectorOpNotIn, Values: []string{string(owner)}},
	}
	kube.PrependReactor("create", "networkpolicies", func(action ktesting.Action) (bool, runtime.Object, error) {
		req := action.(ktesting.CreateActionImpl)
		if len(req.GetCreateOptions().DryRun) == 0 {
			return false, nil, nil
		}
		p := req.GetObject().(*netv1.NetworkPolicy).DeepCopy()
		if p.Name == probeName {
			err := apierrors.NewForbidden(netv1.Resource("networkpolicies"), p.Name, errors.New("quarantine probe"))
			err.ErrStatus.Details.Causes = []metav1.StatusCause{{Message: probeDenial}}
			return true, nil, err
		}
		p.Spec.PodSelector.MatchExpressions = terms
		return true, p, nil
	})
	conflict := errors.New("simulated policy update failure")
	kube.PrependReactor("update", "networkpolicies", func(action ktesting.Action) (bool, runtime.Object, error) {
		p := action.(ktesting.UpdateAction).GetObject().(*netv1.NetworkPolicy)
		if p.Name != other.Name {
			return true, nil, conflict
		}
		p.Spec.PodSelector.MatchExpressions = terms
		return false, nil, nil
	})
	controller := Controller{Store: store}
	phase, err := controller.reconcile(ctx, owner, Spec{Target: target, Quarantine: true})
	if !errors.Is(err, conflict) || phase == "Policies applied" {
		t.Fatalf("activation = %q, %v", phase, err)
	}
	policies := store.Kube.NetworkingV1().NetworkPolicies(target.Namespace)
	got, err := policies.Get(ctx, other.Name, metav1.GetOptions{})
	if err != nil || !suspended(got, owner) {
		t.Fatalf("the other allow was not suspended: %v", err)
	}
	got, err = policies.Get(ctx, deny.Name, metav1.GetOptions{})
	if err != nil || !slices.EqualFunc(got.Spec.PodSelector.MatchExpressions, deny.Spec.PodSelector.MatchExpressions,
		func(a, b metav1.LabelSelectorRequirement) bool { return a.Key == b.Key && a.Operator == b.Operator }) {
		t.Fatalf("deny selector changed: %v", err)
	}
}

func TestProtectedTargets(t *testing.T) {
	for _, target := range []string{"falco/falco", "monitoring/monitoring", "istio-admin-gateway/test", "uds-quarantine/test", "uds-crds/test", "fixture/*"} {
		if _, err := ParseEligible([]string{target}, "uds-quarantine"); err == nil {
			t.Errorf("allowed %s", target)
		}
	}
	if _, err := ParseEligible([]string{"uds-example/app", "istio-example/app", "keycloak/keycloak"}, "uds-quarantine"); err != nil {
		t.Fatalf("ordinary application namespace prefixes must remain eligible: %v", err)
	}
}

func TestDiscoveryAndProtection(t *testing.T) {
	ctx := context.Background()
	store, wanted := testStore(t)
	store.Eligible = nil
	if targets, err := store.Discover(ctx); err != nil || targets[wanted.Namespace].Target != (Target{}) {
		t.Fatalf("unenrolled discovery = %+v, %v", targets, err)
	}
	if _, err := store.Resolve(ctx, wanted.Namespace, ""); !errors.Is(err, ErrTarget) {
		t.Fatalf("resolved an unenrolled Package: %v", err)
	}
	store.Eligible = map[string]string{wanted.Namespace: wanted.Package}
	if target, err := store.Resolve(ctx, wanted.Namespace, ""); err != nil || target != wanted {
		t.Fatalf("resolve discovered namespace = %+v, %v", target, err)
	}
	packages := store.Dynamic.Resource(Packages).Namespace(wanted.Namespace)
	for _, owner := range []string{"core", "core-base", "core-monitoring", "core-runtime-security",
		"core-identity-authorization", "core-backup-restore", "core-logging", "core-portal", "core-metrics-server", "core-crds"} {
		pkg, err := packages.Get(ctx, wanted.Package, metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		pkg.SetLabels(map[string]string{"zarf.dev/package": owner})
		if _, err := packages.Update(ctx, pkg, metav1.UpdateOptions{}); err != nil {
			t.Fatal(err)
		}
		if got, err := store.Resolve(ctx, wanted.Namespace, ""); err != nil || got != wanted {
			t.Fatalf("tenant Package owner label affected eligibility (%s): %+v, %v", owner, got, err)
		}
	}
	pkg, err := packages.Get(ctx, wanted.Package, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	pkg.SetLabels(nil)
	if _, err := packages.Update(ctx, pkg, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	store.Eligible = map[string]string{"different": "app"}
	if targets, err := store.Discover(ctx); err != nil || targets[wanted.Namespace].Target != (Target{}) {
		t.Fatalf("ignored narrowing: %+v, %v", targets, err)
	}
	store.Eligible = map[string]string{wanted.Namespace: wanted.Package}
	ns, err := store.Kube.CoreV1().Namespaces().Get(ctx, wanted.Namespace, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	ns.Labels = map[string]string{"zarf.dev/package": "core-base"}
	if _, err := store.Kube.CoreV1().Namespaces().Update(ctx, ns, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Resolve(ctx, wanted.Namespace, ""); !errors.Is(err, ErrTarget) {
		t.Fatalf("resolve Core-owned namespace: %v", err)
	}
}

func TestWriteWaitRespectsCancellation(t *testing.T) {
	store, target := testStore(t)
	if err := store.lock(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer store.unlock()
	op, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := store.Request(op, target, true, "waiting request", time.Time{}, nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("waiting request returned %v", err)
	}
}

func TestManualRevisionRejectsNewerIncident(t *testing.T) {
	ctx := context.Background()
	store, target := testStore(t)
	if err := store.Request(ctx, target, true, "newer incident", time.Time{}, nil); err != nil {
		t.Fatal(err)
	}
	state, err := store.States().Get(ctx, string(target.NamespaceUID), metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	state.SetUID("current")
	state.SetGeneration(2)
	if _, err := store.States().Update(ctx, state, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	old := &ManualDecision{Revision: Revision{UID: "current", Generation: 1}}
	if err := store.Request(ctx, target, false, "stale release", time.Time{}, old); !errors.Is(err, ErrRevision) {
		t.Fatalf("stale release returned %v", err)
	}
	current := &ManualDecision{Revision: Revision{UID: "current", Generation: 2}}
	if err := store.Request(ctx, target, false, "current release", time.Time{}, current); err != nil {
		t.Fatal(err)
	}
}
