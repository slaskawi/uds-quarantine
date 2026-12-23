package quarantine

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic/dynamicinformer"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/util/workqueue"
)

type Controller struct {
	*Store
}

func (c *Controller) Run(ctx context.Context) error {
	states := dynamicinformer.NewFilteredDynamicSharedInformerFactory(c.Dynamic, 0, c.Namespace, nil)
	objects := informers.NewSharedInformerFactory(c.Kube, 0)
	stateInformer := states.ForResource(Quarantines).Informer()
	policyInformer := objects.Networking().V1().NetworkPolicies().Informer()
	namespaceInformer := objects.Core().V1().Namespaces().Informer()
	queue := workqueue.NewTypedRateLimitingQueue(workqueue.DefaultTypedControllerRateLimiter[string]())
	defer queue.ShutDown()

	const byNamespace = "targetNamespace"
	if err := stateInformer.AddIndexers(cache.Indexers{byNamespace: func(obj any) ([]string, error) {
		name, _, err := unstructured.NestedString(obj.(*unstructured.Unstructured).Object, "spec", "namespace")
		return []string{name}, err
	}}); err != nil {
		return err
	}
	enqueueState := func(obj any) {
		queue.Add(obj.(*unstructured.Unstructured).GetName())
	}
	if _, err := stateInformer.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc: enqueueState,
		UpdateFunc: func(old, next any) {
			if old.(*unstructured.Unstructured).GetGeneration() != next.(*unstructured.Unstructured).GetGeneration() {
				enqueueState(next)
			}
		},
	}); err != nil {
		return err
	}
	enqueueNamespace := func(name string) {
		records, err := stateInformer.GetIndexer().ByIndex(byNamespace, name)
		if err != nil {
			slog.Error("lookup quarantine by namespace", "namespace", name, "error", err)
			return
		}
		for _, record := range records {
			enqueueState(record)
		}
	}
	for _, informer := range []cache.SharedIndexInformer{policyInformer, namespaceInformer} {
		handle := func(obj any) {
			key, err := cache.DeletionHandlingMetaNamespaceKeyFunc(obj)
			if err != nil {
				slog.Error("read informer key", "error", err)
				return
			}
			namespace, name, err := cache.SplitMetaNamespaceKey(key)
			if err != nil {
				slog.Error("split informer key", "error", err)
				return
			}
			if namespace == "" {
				namespace = name
			}
			enqueueNamespace(namespace)
		}
		if _, err := informer.AddEventHandler(cache.ResourceEventHandlerFuncs{
			AddFunc: handle, UpdateFunc: func(_, next any) { handle(next) }, DeleteFunc: handle,
		}); err != nil {
			return err
		}
	}

	states.Start(ctx.Done())
	objects.Start(ctx.Done())
	if !cache.WaitForCacheSync(ctx.Done(), stateInformer.HasSynced, policyInformer.HasSynced, namespaceInformer.HasSynced) {
		return ctx.Err()
	}
	stop := context.AfterFunc(ctx, queue.ShutDown)
	defer stop()
	for {
		key, shutdown := queue.Get()
		if shutdown {
			return nil
		}
		op, cancel := context.WithTimeout(ctx, 15*time.Second)
		err := c.sync(op, key)
		cancel()
		switch {
		case errors.Is(err, errAdmissionPending), errors.Is(err, errPackagePending):
			queue.Forget(key)
			queue.AddAfter(key, time.Second)
		case err != nil:
			slog.Warn("reconcile quarantine", "state", key, "error", err)
			queue.AddRateLimited(key)
		default:
			queue.Forget(key)
			queue.AddAfter(key, 30*time.Second)
		}
		queue.Done(key)
	}
}

func (c *Controller) sync(ctx context.Context, key string) error {
	if err := c.lock(ctx); err != nil {
		return err
	}
	defer c.unlock()

	state, err := c.States().Get(ctx, key, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return err
	}
	spec, status, err := Decode(state)
	if err != nil {
		return err
	}
	if state.GetName() != string(spec.NamespaceUID) {
		return ErrConflict
	}
	phase, err := c.reconcile(ctx, state.GetUID(), spec)
	next := Status{ObservedGeneration: state.GetGeneration(), Phase: phase}
	switch {
	case errors.Is(err, errAdmissionPending):
		next.Phase, next.Message = "Pending", "Waiting for native admission"
	case errors.Is(err, errPackagePending):
		next.Phase, next.Message = "Pending", "Waiting for Package reconciliation"
	case err != nil:
		next.Phase, next.Message = "Error", "Policy reconciliation failed. See operator logs."
		if errors.Is(err, ErrTarget) || errors.Is(err, ErrConflict) {
			next.Message = err.Error()
		}
	}
	if next != status {
		fields, encodeErr := runtime.DefaultUnstructuredConverter.ToUnstructured(&next)
		if encodeErr != nil {
			return errors.Join(err, encodeErr)
		}
		state.Object["status"] = fields
		_, updateErr := c.States().UpdateStatus(ctx, state, metav1.UpdateOptions{})
		return errors.Join(err, updateErr)
	}
	return err
}

func (c *Controller) reconcile(ctx context.Context, owner types.UID, spec Spec) (string, error) {
	if c.protectedNamespace(spec.Namespace) {
		return "", ErrTarget
	}
	ns, err := c.Kube.CoreV1().Namespaces().Get(ctx, spec.Namespace, metav1.GetOptions{})
	if apierrors.IsNotFound(err) || (err == nil && (ns.UID != spec.NamespaceUID || ns.DeletionTimestamp != nil)) {
		return "", ErrTarget
	}
	if err != nil {
		return "", err
	}
	marker := ns.Labels[Marker]
	if marker != "" && marker != string(owner) {
		return "", ErrConflict
	}
	policies := c.Kube.NetworkingV1().NetworkPolicies(spec.Namespace)

	if spec.Quarantine {
		target, identityErr := c.Resolve(ctx, spec.Namespace, spec.Package)
		if identityErr == nil && target != spec.Target {
			identityErr = ErrTarget
		}
		// Once locked, keep it locked across package deletion or replacement.
		if identityErr != nil && (marker == "" || protectedOwner(ns.Labels)) {
			return "", identityErr
		}
		var packageErr error
		if identityErr == nil {
			packageErr = c.suspendPackage(ctx, spec.Target, owner)
			if packageErr != nil && !errors.Is(packageErr, errPackagePending) {
				return "", packageErr
			}
		}
		if marker == "" {
			existing, err := policies.Get(ctx, GuardName, metav1.GetOptions{})
			if err == nil && !ownedGuard(existing, owner, spec.NamespaceUID) {
				return "", ErrConflict
			}
			if err != nil && !apierrors.IsNotFound(err) {
				return "", err
			}
			if err := c.changeNamespaceState(ctx, ns, string(owner), false); err != nil {
				return "", err
			}
		}
		if err := c.ensureDenyAuthorization(ctx, spec.Namespace, owner); err != nil {
			return "", err
		}
		if err := checkAdmission(ctx, policies, owner, true); err != nil {
			return "", err
		}
		failures := ensureGuard(ctx, policies, owner, spec.NamespaceUID, spec.Namespace)
		list, err := policies.List(ctx, metav1.ListOptions{})
		if err != nil {
			return "", errors.Join(failures, err)
		}
		var pending bool
		for _, p := range list.Items {
			if !allows(&p) || suspended(&p, owner) {
				continue
			}
			if hasReserved(&p) {
				failures = errors.Join(failures, fmt.Errorf("NetworkPolicy %s has a conflicting reserved selector", p.Name))
				continue
			}
			updated, err := policies.Update(ctx, &p, metav1.UpdateOptions{})
			switch {
			case apierrors.IsNotFound(err):
				// Deleted policies no longer allow traffic.
			case err != nil:
				failures = errors.Join(failures, fmt.Errorf("suspend NetworkPolicy %s: %w", p.Name, err))
			case !suspended(updated, owner):
				pending = true
			}
		}
		if failures != nil {
			return "", failures
		}
		if pending {
			return "", errAdmissionPending
		}
		if packageErr != nil {
			return "", packageErr
		}
		return "Policies applied", identityErr
	}

	if marker != "" && ns.Labels[RecoveryMarker] != "true" {
		if err := c.changeNamespaceState(ctx, ns, string(owner), true); err != nil {
			return "", err
		}
		return "", errPackagePending
	}
	if marker != "" {
		if err := c.ensureDenyAuthorization(ctx, spec.Namespace, owner); err != nil {
			return "", err
		}
	}
	if err := c.resumePackage(ctx, spec.Target, owner); err != nil {
		return "", err
	}
	if marker != "" {
		if err := c.changeNamespaceState(ctx, ns, "", false); err != nil {
			return "", err
		}
	}
	if err := checkAdmission(ctx, policies, owner, false); err != nil {
		return "", err
	}
	list, err := policies.List(ctx, metav1.ListOptions{})
	if err != nil {
		return "", err
	}
	var failures error
	var pending bool
	for _, p := range list.Items {
		if p.Name == GuardName {
			if !ownedGuard(&p, owner, spec.NamespaceUID) {
				return "", ErrConflict
			}
			continue
		}
		if suspended(&p, owner) {
			// Admission removes the terms after field ownership is calculated.
			updated, err := policies.Update(ctx, &p, metav1.UpdateOptions{})
			switch {
			case apierrors.IsNotFound(err):
			case err != nil:
				failures = errors.Join(failures, fmt.Errorf("restore NetworkPolicy %s: %w", p.Name, err))
			case suspended(updated, owner):
				pending = true
			}
		}
	}
	if failures != nil {
		return "", failures
	}
	if pending {
		return "", errAdmissionPending
	}
	for _, p := range list.Items {
		if p.Name == GuardName {
			err := policies.Delete(ctx, p.Name, metav1.DeleteOptions{
				Preconditions: &metav1.Preconditions{UID: &p.UID, ResourceVersion: &p.ResourceVersion},
			})
			if err != nil && !apierrors.IsNotFound(err) {
				return "", err
			}
		}
	}
	if err := c.removeDenyAuthorization(ctx, spec.Namespace, owner); err != nil {
		return "", err
	}
	return "Released", nil
}
