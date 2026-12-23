package falco

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/slaskawi/uds-quarantine/internal/quarantine"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	kubefake "k8s.io/client-go/kubernetes/fake"
)

func TestReportEvents(t *testing.T) {
	now := time.Now().UTC()
	result := map[string]any{
		"source": "Falco", "result": "fail", "severity": "critical", "rule": "Drop and execute new binary in container",
		"timestamp": map[string]any{"seconds": now.Add(-time.Second).Unix(), "nanos": int64(42)},
	}
	report := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "wgpolicyk8s.io/v1alpha2", "kind": "PolicyReport",
		"metadata": map[string]any{"namespace": "fixture", "name": "falco-policy-report"},
		"results":  []any{result},
	}}

	events, err := reportEvents(report, now, 5*time.Minute, []string{"critical", "high"}, nil)
	if err != nil || len(events) != 1 {
		t.Fatalf("events = %+v, %v", events, err)
	}
	if events[0].Namespace != "fixture" || events[0].Severity != "critical" ||
		events[0].Rule != "Drop and execute new binary in container" || events[0].ID == "" {
		t.Fatalf("unexpected event: %+v", events[0])
	}

	for name, mutate := range map[string]func(map[string]any){
		"stale":    func(value map[string]any) { value["timestamp"] = now.Add(-6 * time.Minute).Format(time.RFC3339Nano) },
		"source":   func(value map[string]any) { value["source"] = "Kyverno" },
		"outcome":  func(value map[string]any) { value["result"] = "pass" },
		"severity": func(value map[string]any) { value["severity"] = "warning" },
		"rule":     func(value map[string]any) { value["rule"] = "Different rule" },
	} {
		t.Run(name, func(t *testing.T) {
			copy := make(map[string]any, len(result))
			for key, value := range result {
				copy[key] = value
			}
			mutate(copy)
			report.Object["results"] = []any{copy}
			got, err := reportEvents(report, now, 5*time.Minute, []string{"critical"}, []string{"Drop and execute new binary in container"})
			if err != nil || len(got) != 0 {
				t.Fatalf("filtered events = %+v, %v", got, err)
			}
		})
	}
}

func TestSourceValidation(t *testing.T) {
	tests := []struct {
		name       string
		severities []string
		rules      []string
		wantErr    bool
	}{
		{name: "defaults"},
		{name: "valid", severities: []string{"Critical", "high", "medium", "low", "info"}, rules: []string{"Drop and execute new binary"}},
		{name: "unknown severity", severities: []string{"critcal"}, wantErr: true},
		{name: "blank rule", rules: []string{" "}, wantErr: true},
		{name: "control character in rule", rules: []string{"Drop\nBinary"}, wantErr: true},
		{name: "padded rule", rules: []string{" Drop Binary"}, wantErr: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			source := Source{Severities: test.severities, Rules: test.rules}
			err := source.Validate()
			if (err != nil) != test.wantErr {
				t.Fatalf("Validate() error = %v, wantErr %v", err, test.wantErr)
			}
			if err == nil && !slices.Contains(source.Severities, "critical") {
				t.Fatalf("normalized severities = %v", source.Severities)
			}
		})
	}
}

func TestHandleCreatesQuarantineIntent(t *testing.T) {
	pkg := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "uds.dev/v1alpha1", "kind": "Package",
		"metadata": map[string]any{"namespace": "fixture", "name": "app", "uid": "package-uid"},
	}}
	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "fixture", UID: "namespace-uid"}}
	store := &quarantine.Store{
		Kube:      kubefake.NewSimpleClientset(ns),
		Dynamic:   dynamicfake.NewSimpleDynamicClient(runtime.NewScheme(), pkg),
		Namespace: "uds-quarantine", Eligible: map[string]string{"fixture": "app"},
	}
	finding := event{
		ID: "event", Namespace: "fixture", Rule: "Test rule", Severity: "critical", PublishedAt: time.Now().Add(-time.Second),
	}
	if err := handle(context.Background(), store, finding); err != nil {
		t.Fatal(err)
	}
	state, err := store.States().Get(context.Background(), "namespace-uid", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	spec, _, err := quarantine.Decode(state)
	if err != nil || !spec.Quarantine || spec.Reason != "Falco critical: Test rule" {
		t.Fatalf("state = %+v, %v", spec, err)
	}
}
