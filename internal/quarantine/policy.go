package quarantine

import (
	"context"
	"errors"
	"fmt"
	"slices"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apiequality "k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	networkingclient "k8s.io/client-go/kubernetes/typed/networking/v1"
)

const (
	NamespaceUIDAnnotation = "quarantine.uds.dev/namespace-uid"
	Marker                 = "quarantine.uds.dev/quarantine"
	RecoveryMarker         = "quarantine.uds.dev/recovery"
	SelectorKey            = "quarantine.uds.dev/suspended"
	GuardName              = "uds-quarantine-deny"
	probePrefix            = "uds-quarantine-probe-"
	probeName              = "uds-quarantine-validation-probe"
	probeDenial            = "ValidatingAdmissionPolicy 'uds-quarantine-deny-allows' with binding 'uds-quarantine-deny-allows' denied request: quarantine requires suspended NetworkPolicy allows"
)

var errAdmissionPending = errors.New("waiting for admission policy to observe the namespace")

func allows(p *networkingv1.NetworkPolicy) bool {
	return len(p.Spec.Ingress) != 0 || len(p.Spec.Egress) != 0
}

func suspended(p *networkingv1.NetworkPolicy, owner types.UID) bool {
	var in, notIn, total int
	for _, expr := range p.Spec.PodSelector.MatchExpressions {
		if expr.Key != SelectorKey {
			continue
		}
		total++
		if slices.Equal(expr.Values, []string{string(owner)}) {
			switch expr.Operator {
			case metav1.LabelSelectorOpIn:
				in++
			case metav1.LabelSelectorOpNotIn:
				notIn++
			}
		}
	}
	return total == 2 && in == 1 && notIn == 1
}

func hasReserved(p *networkingv1.NetworkPolicy) bool {
	return slices.ContainsFunc(p.Spec.PodSelector.MatchExpressions, func(expr metav1.LabelSelectorRequirement) bool {
		return expr.Key == SelectorKey
	})
}

func guard(owner, namespaceUID types.UID, namespace string) *networkingv1.NetworkPolicy {
	return &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name:            GuardName,
			Annotations:     map[string]string{Marker: string(owner), NamespaceUIDAnnotation: string(namespaceUID)},
			OwnerReferences: []metav1.OwnerReference{{APIVersion: "v1", Kind: "Namespace", Name: namespace, UID: namespaceUID}},
		},
		Spec: networkingv1.NetworkPolicySpec{PolicyTypes: []networkingv1.PolicyType{
			networkingv1.PolicyTypeIngress, networkingv1.PolicyTypeEgress,
		}},
	}
}

func ownedGuard(p *networkingv1.NetworkPolicy, owner, namespaceUID types.UID) bool {
	bound := p.Annotations[NamespaceUIDAnnotation]
	return p.Annotations[Marker] == string(owner) && (bound == "" || bound == string(namespaceUID))
}

func ensureGuard(ctx context.Context, policies networkingclient.NetworkPolicyInterface, owner, namespaceUID types.UID, namespace string) error {
	want := guard(owner, namespaceUID, namespace)
	existing, err := policies.Get(ctx, GuardName, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		_, err = policies.Create(ctx, want, metav1.CreateOptions{})
		return err
	}
	if err != nil {
		return err
	}
	if !ownedGuard(existing, owner, namespaceUID) {
		return errors.New("deny policy name is already in use")
	}
	if existing.Annotations[NamespaceUIDAnnotation] == string(namespaceUID) && apiequality.Semantic.DeepEqual(existing.Spec, want.Spec) &&
		apiequality.Semantic.DeepEqual(existing.OwnerReferences, want.OwnerReferences) {
		return nil
	}
	existing.Spec = want.Spec
	existing.OwnerReferences = want.OwnerReferences
	existing.Annotations[NamespaceUIDAnnotation] = string(namespaceUID)
	_, err = policies.Update(ctx, existing, metav1.UpdateOptions{})
	return err
}

func checkAdmission(ctx context.Context, policies networkingclient.NetworkPolicyInterface, owner types.UID, locked bool) error {
	probe := &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{GenerateName: probePrefix},
		Spec: networkingv1.NetworkPolicySpec{
			Ingress: []networkingv1.NetworkPolicyIngressRule{{}},
		},
	}
	opts := metav1.CreateOptions{DryRun: []string{metav1.DryRunAll}}
	result, err := policies.Create(ctx, probe, opts)
	if err != nil {
		return fmt.Errorf("probe mutation: %w", err)
	}
	if (locked && !suspended(result, owner)) || (!locked && hasReserved(result)) {
		return errAdmissionPending
	}
	if locked {
		probe.GenerateName, probe.Name = "", probeName
		_, err := policies.Create(ctx, probe, opts)
		if err == nil {
			return errAdmissionPending
		}
		if !apierrors.IsForbidden(err) && !apierrors.IsInvalid(err) {
			return fmt.Errorf("probe validation: %w", err)
		}
		var status apierrors.APIStatus
		if !errors.As(err, &status) || status.Status().Details == nil || !slices.ContainsFunc(status.Status().Details.Causes, func(c metav1.StatusCause) bool {
			return c.Message == probeDenial
		}) {
			return fmt.Errorf("probe validation: %w", err)
		}
	}
	return nil
}

func (c *Controller) changeNamespaceState(ctx context.Context, ns *corev1.Namespace, owner string, recovering bool) error {
	copy := ns.DeepCopy()
	if copy.Labels == nil {
		copy.Labels = make(map[string]string)
	}
	if owner == "" {
		delete(copy.Labels, Marker)
		delete(copy.Labels, RecoveryMarker)
	} else {
		copy.Labels[Marker] = owner
		if recovering {
			copy.Labels[RecoveryMarker] = "true"
		} else {
			delete(copy.Labels, RecoveryMarker)
		}
	}
	_, err := c.Kube.CoreV1().Namespaces().Update(ctx, copy, metav1.UpdateOptions{})
	return err
}
