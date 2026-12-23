package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/slaskawi/uds-quarantine/internal/admin"
	"github.com/slaskawi/uds-quarantine/internal/falco"
	"github.com/slaskawi/uds-quarantine/internal/quarantine"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

func get(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}

func jsonList(key string) ([]string, error) {
	var values []string
	if err := json.Unmarshal([]byte(get(key, "[]")), &values); err != nil {
		return nil, fmt.Errorf("%s must be a JSON string array: %w", key, err)
	}
	return values, nil
}

func httpsURL(value string) (*url.URL, error) {
	u, err := url.Parse(value)
	if err != nil || u.Scheme != "https" || u.Host == "" ||
		u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.ForceQuery {
		return nil, errors.New("expected an HTTPS URL without credentials, query, or fragment")
	}
	return u, nil
}

func run(ctx context.Context, args []string) error {
	if len(args) != 0 {
		return errors.New("usage: quarantine")
	}
	cfg, err := rest.InClusterConfig()
	if err != nil {
		return err
	}
	kube, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return err
	}
	origin, err := httpsURL(os.Getenv("ADMIN_ORIGIN"))
	if err != nil || origin.Path != "" {
		return errors.New("ADMIN_ORIGIN must be an HTTPS origin without a path")
	}
	issuer, err := httpsURL(os.Getenv("OIDC_ISSUER"))
	if err != nil {
		return fmt.Errorf("OIDC_ISSUER: %w", err)
	}
	audience := get("OIDC_CLIENT_ID", "uds-quarantine")
	keys := admin.NewKeySet(issuer.String()+"/protocol/openid-connect/certs", os.Getenv("OIDC_CA_FILE"), os.Getenv("OIDC_DIAL_ADDRESS"))
	verifier := oidc.NewVerifier(issuer.String(), keys, &oidc.Config{
		ClientID: audience, SupportedSigningAlgs: []string{oidc.RS256},
	})

	namespace := os.Getenv("POD_NAMESPACE")
	if namespace == "" {
		return errors.New("POD_NAMESPACE is required")
	}
	entries, err := jsonList("ELIGIBLE_PACKAGES")
	if err != nil {
		return err
	}
	eligible, err := quarantine.ParseEligible(entries, namespace)
	if err != nil {
		return err
	}
	dynamicClient, err := dynamic.NewForConfig(cfg)
	if err != nil {
		return err
	}
	store := &quarantine.Store{Kube: kube, Dynamic: dynamicClient, Namespace: namespace, Eligible: eligible}
	controller := quarantine.Controller{Store: store}
	if get("FALCO_ENABLED", "true") == "true" {
		severities, err := jsonList("FALCO_SEVERITIES")
		if err != nil {
			return err
		}
		rules, err := jsonList("FALCO_RULES")
		if err != nil {
			return err
		}
		source := falco.Source{Dynamic: dynamicClient, Severities: severities, Rules: rules}
		if err := source.Validate(); err != nil {
			return err
		}
		go func() {
			if err := source.Run(ctx, store); err != nil && !errors.Is(err, context.Canceled) {
				slog.Error("Falco PolicyReport source stopped", "error", err)
			}
		}()
	}
	api := admin.API{
		Store: store, Origin: origin, TokenHeader: get("OIDC_TOKEN_HEADER", "Authorization"),
		Verify: admin.VerifyOIDC(verifier, audience),
	}
	server := &http.Server{
		Addr: ":8080", Handler: api.Handler(os.DirFS("/ui")),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
		WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 64 << 10,
	}
	errs := make(chan error, 2)
	go func() { errs <- controller.Run(ctx) }()
	go func() { errs <- server.ListenAndServe() }()
	select {
	case err := <-errs:
		return err
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return server.Shutdown(shutdown)
	}
}

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := run(ctx, os.Args[1:]); err != nil && !errors.Is(err, context.Canceled) {
		slog.Error("quarantine failed", "error", err)
		os.Exit(1)
	}
}
