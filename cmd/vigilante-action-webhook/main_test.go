package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/webong/vigilante/ext/executor"
	"github.com/webong/vigilante/internal/action"
	"github.com/webong/vigilante/internal/decision"
	"github.com/webong/vigilante/internal/extlib"
)

func TestMain(m *testing.M) {
	if ipc := os.Getenv(executor.IPCEnv); ipc != "" {
		guest := &webhookGuest{cfg: configFromEnv()}
		if err := executor.RunWorkerIPC(context.Background(), ipc, guest); err != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestWebhookExecutorSupervisedLifecycle(t *testing.T) {
	var (
		mu       sync.Mutex
		applied  []map[string]any
		reverted []string
		gotAuth  string
	)
	remoteAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		gotAuth = r.Header.Get("Authorization")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/rules":
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			applied = append(applied, body)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id":"rule-42"}`))
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/rules/"):
			reverted = append(reverted, strings.TrimPrefix(r.URL.Path, "/rules/"))
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer remoteAPI.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	store, err := extlib.OpenStore(ctx, "")
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.Close()

	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	client, err := executor.Launch(ctx, executor.LaunchOptions{
		Store:   store,
		Command: self,
		Environment: map[string]string{
			"VIGILANTE_WEBHOOK_URL":        remoteAPI.URL + "/rules",
			"VIGILANTE_WEBHOOK_REVERT_URL": remoteAPI.URL + "/rules/{ref}",
			"VIGILANTE_WEBHOOK_TOKEN":      "secret-token",
			"VIGILANTE_WEBHOOK_CAPABILITY": "cloudflare_waf",
		},
	})
	if err != nil {
		t.Fatalf("executor.Launch: %v", err)
	}
	defer client.Close(ctx)

	reg := action.New(action.Options{
		Set:    decision.NewSet(),
		Allow:  []string{"cloudflare_waf"},
		MaxTTL: time.Hour,
	})
	if err := reg.Register(client); err != nil {
		t.Fatalf("Register: %v", err)
	}

	d, err := reg.Execute(ctx, action.Request{
		Action:   "cloudflare_waf",
		Scope:    decision.ScopeIP,
		Target:   "203.0.113.88",
		Reason:   "repeated SQLi",
		Operator: "operator",
		TTL:      10 * time.Minute,
	})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if d.Status != action.StatusApplied || d.RevertRef != "rule-42" {
		t.Fatalf("unexpected decision: %+v", d)
	}

	if _, err := reg.Revert(ctx, d.ID); err != nil {
		t.Fatalf("Revert: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if gotAuth != "Bearer secret-token" {
		t.Fatalf("Authorization = %q, want Bearer secret-token", gotAuth)
	}
	if len(applied) != 1 || applied[0]["target"] != "203.0.113.88" {
		t.Fatalf("applied = %+v", applied)
	}
	if len(reverted) != 1 || reverted[0] != "rule-42" {
		t.Fatalf("reverted = %+v", reverted)
	}
}
