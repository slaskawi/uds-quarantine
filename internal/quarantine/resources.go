package quarantine

import (
	"context"
	"errors"
	"reflect"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
)

const (
	ReconcileAnnotation       = "uds.dev/reconcile"
	ReconcileSuspended        = "suspended"
	SuspensionOwnerAnnotation = "quarantine.uds.dev/suspend-owner"
	DenyAuthorizationName     = "uds-quarantine-deny"
)

var errPackagePending = errors.New("waiting for Package reconciliation")

func (c *Controller) packageFor(ctx context.Context, target Target) (*unstructured.Unstructured, error) {
	pkg, err := c.Dynamic.Resource(Packages).Namespace(target.Namespace).Get(ctx, target.Package, metav1.GetOptions{})
	if apierrors.IsNotFound(err) || (err == nil && (pkg.GetUID() != target.PackageUID || pkg.GetDeletionTimestamp() != nil)) {
		return nil, ErrTarget
	}
	return pkg, err
}

func (c *Controller) suspendPackage(ctx context.Context, target Target, owner types.UID) error {
	pkg, err := c.packageFor(ctx, target)
	if err != nil {
		return err
	}
	annotations := pkg.GetAnnotations()
	claimed := annotations[SuspensionOwnerAnnotation]
	if claimed != "" && claimed != string(owner) {
		return ErrConflict
	}
	if annotations[ReconcileAnnotation] == ReconcileSuspended && claimed == "" {
		return errors.New("package reconciliation was already suspended")
	}
	if annotations[ReconcileAnnotation] != ReconcileSuspended || claimed != string(owner) {
		copy := pkg.DeepCopy()
		annotations = copy.GetAnnotations()
		if annotations == nil {
			annotations = map[string]string{}
		}
		annotations[ReconcileAnnotation] = ReconcileSuspended
		annotations[SuspensionOwnerAnnotation] = string(owner)
		copy.SetAnnotations(annotations)
		if _, err := c.Dynamic.Resource(Packages).Namespace(target.Namespace).Update(ctx, copy, metav1.UpdateOptions{}); err != nil {
			return err
		}
		return errPackagePending
	}
	phase, _, _ := unstructured.NestedString(pkg.Object, "status", "phase")
	if phase != "Suspended" {
		return errPackagePending
	}
	return nil
}

func (c *Controller) resumePackage(ctx context.Context, target Target, owner types.UID) error {
	pkg, err := c.packageFor(ctx, target)
	if err != nil {
		return err
	}
	annotations := pkg.GetAnnotations()
	claimed := annotations[SuspensionOwnerAnnotation]
	if claimed != "" && claimed != string(owner) {
		return ErrConflict
	}
	if claimed == "" && annotations[ReconcileAnnotation] == ReconcileSuspended {
		return errors.New("package suspension ownership changed during recovery")
	}
	if claimed == string(owner) {
		copy := pkg.DeepCopy()
		annotations = copy.GetAnnotations()
		delete(annotations, ReconcileAnnotation)
		delete(annotations, SuspensionOwnerAnnotation)
		copy.SetAnnotations(annotations)
		if _, err := c.Dynamic.Resource(Packages).Namespace(target.Namespace).Update(ctx, copy, metav1.UpdateOptions{}); err != nil {
			return err
		}
		return errPackagePending
	}
	phase, _, _ := unstructured.NestedString(pkg.Object, "status", "phase")
	observed, _, _ := unstructured.NestedInt64(pkg.Object, "status", "observedGeneration")
	if phase != "Ready" || observed != pkg.GetGeneration() {
		return errPackagePending
	}
	return nil
}

func (c *Controller) ensureDenyAuthorization(ctx context.Context, namespace string, owner types.UID) error {
	resource := c.Dynamic.Resource(AuthorizationPolicies).Namespace(namespace)
	want := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "security.istio.io/v1", "kind": "AuthorizationPolicy",
		"metadata": map[string]any{
			"name": DenyAuthorizationName, "namespace": namespace,
			"annotations": map[string]any{Marker: string(owner)},
		},
		"spec": map[string]any{"action": "DENY", "rules": []any{map[string]any{}}},
	}}
	existing, err := resource.Get(ctx, DenyAuthorizationName, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		_, err = resource.Create(ctx, want, metav1.CreateOptions{})
		return err
	}
	if err != nil {
		return err
	}
	if existing.GetAnnotations()[Marker] != string(owner) {
		return errors.New("deny AuthorizationPolicy name is already in use")
	}
	if reflect.DeepEqual(existing.Object["spec"], want.Object["spec"]) {
		return nil
	}
	copy := existing.DeepCopy()
	copy.Object["spec"] = want.Object["spec"]
	_, err = resource.Update(ctx, copy, metav1.UpdateOptions{})
	return err
}

func (c *Controller) removeDenyAuthorization(ctx context.Context, namespace string, owner types.UID) error {
	resource := c.Dynamic.Resource(AuthorizationPolicies).Namespace(namespace)
	existing, err := resource.Get(ctx, DenyAuthorizationName, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if existing.GetAnnotations()[Marker] != string(owner) {
		return errors.New("quarantine does not own the deny AuthorizationPolicy")
	}
	uid, version := existing.GetUID(), existing.GetResourceVersion()
	err = resource.Delete(ctx, DenyAuthorizationName, metav1.DeleteOptions{
		Preconditions: &metav1.Preconditions{UID: &uid, ResourceVersion: &version},
	})
	if apierrors.IsNotFound(err) {
		return nil
	}
	return err
}
