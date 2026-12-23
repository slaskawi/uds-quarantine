package falco

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/slaskawi/uds-quarantine/internal/quarantine"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/dynamic/dynamicinformer"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/util/workqueue"
)

var Reports = schema.GroupVersionResource{
	Group: "wgpolicyk8s.io", Version: "v1alpha2", Resource: "policyreports",
}

type Source struct {
	Dynamic    dynamic.Interface
	MaxAge     time.Duration
	Severities []string
	Rules      []string
}

type event struct {
	ID          string
	Namespace   string
	Rule        string
	Severity    string
	PublishedAt time.Time
}

func (s *Source) Validate() error {
	if s.MaxAge == 0 {
		s.MaxAge = 5 * time.Minute
	}
	if len(s.Severities) == 0 {
		s.Severities = []string{"critical", "high"}
	}
	for i := range s.Severities {
		severity := strings.ToLower(s.Severities[i])
		switch severity {
		case "critical", "high", "medium", "low", "info":
		default:
			return fmt.Errorf("invalid Falco severity %q", s.Severities[i])
		}
		s.Severities[i] = severity
	}
	for i, rule := range s.Rules {
		trimmed := strings.TrimSpace(rule)
		if trimmed == "" || trimmed != rule || strings.IndexFunc(rule, unicode.IsControl) >= 0 {
			return fmt.Errorf("invalid Falco rule at index %d", i)
		}
	}
	return nil
}

func (s Source) Run(ctx context.Context, store *quarantine.Store) error {
	if err := s.Validate(); err != nil {
		return err
	}

	factory := dynamicinformer.NewFilteredDynamicSharedInformerFactory(s.Dynamic, 0, metav1.NamespaceAll, nil)
	informer := factory.ForResource(Reports).Informer()
	queue := workqueue.NewTypedRateLimitingQueue(workqueue.DefaultTypedControllerRateLimiter[event]())
	defer queue.ShutDown()

	completed := map[string]time.Time{}
	var completedMu sync.Mutex
	enqueue := func(object any) {
		report, ok := object.(*unstructured.Unstructured)
		if !ok {
			return
		}
		now := time.Now().UTC()
		events, err := reportEvents(report, now, s.MaxAge, s.Severities, s.Rules)
		if err != nil {
			slog.Warn("read Falco PolicyReport", "namespace", report.GetNamespace(), "name", report.GetName(), "error", err)
			return
		}
		completedMu.Lock()
		for id, handledAt := range completed {
			if handledAt.Before(now.Add(-s.MaxAge)) {
				delete(completed, id)
			}
		}
		for _, finding := range events {
			if _, handled := completed[finding.ID]; !handled {
				queue.Add(finding)
			}
		}
		completedMu.Unlock()
	}
	if _, err := informer.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc: enqueue,
		UpdateFunc: func(_, next any) {
			enqueue(next)
		},
	}); err != nil {
		return err
	}

	factory.Start(ctx.Done())
	if !cache.WaitForCacheSync(ctx.Done(), informer.HasSynced) {
		return ctx.Err()
	}
	stop := context.AfterFunc(ctx, queue.ShutDown)
	defer stop()
	for {
		finding, shutdown := queue.Get()
		if shutdown {
			return nil
		}
		expires := finding.PublishedAt.Add(s.MaxAge)
		if time.Now().After(expires) {
			queue.Forget(finding)
			queue.Done(finding)
			continue
		}
		op, cancel := context.WithDeadline(ctx, minTime(expires, time.Now().Add(15*time.Second)))
		err := handle(op, store, finding)
		cancel()
		if err != nil && !errors.Is(err, quarantine.ErrTarget) && !errors.Is(err, quarantine.ErrConflict) {
			slog.Warn("process Falco PolicyReport finding", "namespace", finding.Namespace, "rule", finding.Rule, "error", err)
			queue.AddRateLimited(finding)
		} else {
			queue.Forget(finding)
			completedMu.Lock()
			completed[finding.ID] = time.Now().UTC()
			completedMu.Unlock()
		}
		queue.Done(finding)
	}
}

func minTime(left, right time.Time) time.Time {
	if left.Before(right) {
		return left
	}
	return right
}

func handle(ctx context.Context, store *quarantine.Store, finding event) error {
	target, err := store.Resolve(ctx, finding.Namespace, "")
	if err != nil {
		return err
	}
	reason := fmt.Sprintf("Falco %s: %s", finding.Severity, finding.Rule)
	return store.Request(ctx, target, true, reason, finding.PublishedAt, nil)
}

func reportEvents(report *unstructured.Unstructured, now time.Time, maxAge time.Duration, severities, rules []string) ([]event, error) {
	results, _, err := unstructured.NestedSlice(report.Object, "results")
	if err != nil {
		return nil, err
	}
	events := make([]event, 0, len(results))
	for _, raw := range results {
		result, ok := raw.(map[string]any)
		if !ok || !strings.EqualFold(stringField(result, "source"), "Falco") ||
			!strings.EqualFold(stringField(result, "result"), "fail") {
			continue
		}
		severity := strings.ToLower(stringField(result, "severity"))
		rule := firstString(result, "rule", "policy")
		if !slices.Contains(severities, severity) || (len(rules) != 0 && !slices.Contains(rules, rule)) {
			continue
		}
		if !quarantine.ValidReason(fmt.Sprintf("Falco %s: %s", severity, rule)) {
			continue
		}
		publishedAt, ok := resultTime(result)
		if !ok || !publishedAt.After(now.Add(-maxAge)) || publishedAt.After(now.Add(30*time.Second)) {
			continue
		}
		encoded, err := json.Marshal(result)
		if err != nil {
			return nil, err
		}
		digest := sha256.Sum256(append([]byte(report.GetNamespace()+"/"), encoded...))
		events = append(events, event{
			ID: hex.EncodeToString(digest[:]), Namespace: report.GetNamespace(), Rule: rule,
			Severity: severity, PublishedAt: publishedAt,
		})
	}
	return events, nil
}

func stringField(object map[string]any, name string) string {
	value, _ := object[name].(string)
	return value
}

func firstString(object map[string]any, names ...string) string {
	for _, name := range names {
		if value := stringField(object, name); value != "" {
			return value
		}
	}
	return ""
}

func resultTime(result map[string]any) (time.Time, bool) {
	value, ok := result["timestamp"]
	if !ok {
		return time.Time{}, false
	}
	if text, ok := value.(string); ok {
		stamp, err := time.Parse(time.RFC3339Nano, text)
		return stamp, err == nil
	}
	fields, ok := value.(map[string]any)
	if !ok {
		return time.Time{}, false
	}
	seconds, ok := integer(fields["seconds"])
	if !ok {
		return time.Time{}, false
	}
	nanos, _ := integer(fields["nanos"])
	return time.Unix(seconds, nanos).UTC(), true
}

func integer(value any) (int64, bool) {
	switch typed := value.(type) {
	case int64:
		return typed, true
	case int32:
		return int64(typed), true
	case int:
		return int64(typed), true
	case float64:
		return int64(typed), true
	default:
		return 0, false
	}
}
