// Command vigilante-action-webhook is an out-of-process vigilante.action@v1
// executor plugin that forwards applied decisions to any HTTP webhook API
// (WAF, load balancer, ticketing, Slack/PagerDuty) and optionally reverts them
// on expiry or operator undo.
//
// Configure via environment variables and attach with:
//
//	vigilante -action-plugin /path/to/vigilante-action-webhook -action-allow webhook_action
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/webong/vigilante/ext/executor"
)

type webhookConfig struct {
	URL         string
	RevertURL   string
	Token       string
	Capability  string
	Label       string
	Scopes      []string
	DefaultTTL  int64
	MaxTTL      int64
	HTTPClient  *http.Client
}

type webhookGuest struct {
	cfg webhookConfig
}

func configFromEnv() webhookConfig {
	capID := strings.TrimSpace(os.Getenv("VIGILANTE_WEBHOOK_CAPABILITY"))
	if capID == "" {
		capID = "webhook_action"
	}
	label := strings.TrimSpace(os.Getenv("VIGILANTE_WEBHOOK_LABEL"))
	if label == "" {
		label = "Webhook action executor"
	}
	scopes := []string{"ip", "cidr", "fingerprint", "actor"}
	if raw := strings.TrimSpace(os.Getenv("VIGILANTE_WEBHOOK_SCOPES")); raw != "" {
		scopes = nil
		for _, s := range strings.Split(raw, ",") {
			if s = strings.TrimSpace(s); s != "" {
				scopes = append(scopes, s)
			}
		}
	}
	return webhookConfig{
		URL:        strings.TrimSpace(os.Getenv("VIGILANTE_WEBHOOK_URL")),
		RevertURL:  strings.TrimSpace(os.Getenv("VIGILANTE_WEBHOOK_REVERT_URL")),
		Token:      strings.TrimSpace(os.Getenv("VIGILANTE_WEBHOOK_TOKEN")),
		Capability: capID,
		Label:      label,
		Scopes:     scopes,
		DefaultTTL: 3600,
		MaxTTL:     86400,
		HTTPClient: &http.Client{Timeout: 10 * time.Second},
	}
}

func (g *webhookGuest) Capability() executor.Capability {
	return executor.Capability{
		ID:                g.cfg.Capability,
		Label:             g.cfg.Label,
		Scopes:            g.cfg.Scopes,
		DefaultTTLSeconds: g.cfg.DefaultTTL,
		MaxTTLSeconds:     g.cfg.MaxTTL,
		Reversible:        g.cfg.RevertURL != "",
	}
}

func (g *webhookGuest) Execute(ctx context.Context, req executor.Request) (executor.Result, error) {
	if g.cfg.URL == "" {
		return executor.Result{}, fmt.Errorf("VIGILANTE_WEBHOOK_URL is not configured")
	}
	if req.DryRun {
		return executor.Result{
			Detail: fmt.Sprintf("dry-run: would POST %s (%s=%s) to %s", req.Action, req.Scope, req.Target, g.cfg.URL),
		}, nil
	}
	body, err := json.Marshal(map[string]any{
		"action":      req.Action,
		"scope":       req.Scope,
		"target":      req.Target,
		"reason":      req.Reason,
		"operator":    req.Operator,
		"ttl_seconds": req.TTLSeconds,
	})
	if err != nil {
		return executor.Result{}, err
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, g.cfg.URL, bytes.NewReader(body))
	if err != nil {
		return executor.Result{}, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if g.cfg.Token != "" {
		httpReq.Header.Set("Authorization", "Bearer "+g.cfg.Token)
	}
	resp, err := g.client().Do(httpReq)
	if err != nil {
		return executor.Result{}, err
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return executor.Result{}, fmt.Errorf("webhook returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}

	var parsed struct {
		ID        string `json:"id"`
		RevertRef string `json:"revert_ref"`
	}
	_ = json.Unmarshal(respBody, &parsed)
	ref := parsed.RevertRef
	if ref == "" {
		ref = parsed.ID
	}
	return executor.Result{
		RevertRef: ref,
		Detail:    fmt.Sprintf("webhook accepted (%d)", resp.StatusCode),
	}, nil
}

func (g *webhookGuest) Revert(ctx context.Context, d executor.Decision) error {
	if g.cfg.RevertURL == "" {
		return nil
	}
	revertURL := strings.ReplaceAll(g.cfg.RevertURL, "{ref}", d.RevertRef)
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodDelete, revertURL, nil)
	if err != nil {
		return err
	}
	if g.cfg.Token != "" {
		httpReq.Header.Set("Authorization", "Bearer "+g.cfg.Token)
	}
	resp, err := g.client().Do(httpReq)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
		return fmt.Errorf("webhook revert returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}

func (g *webhookGuest) client() *http.Client {
	if g.cfg.HTTPClient != nil {
		return g.cfg.HTTPClient
	}
	return http.DefaultClient
}

func main() {
	ipc := strings.TrimSpace(os.Getenv(executor.IPCEnv))
	if ipc == "" {
		fmt.Fprintf(os.Stderr, "vigilante-action-webhook: %s is required (launched by vigilante -action-plugin)\n", executor.IPCEnv)
		os.Exit(2)
	}
	guest := &webhookGuest{cfg: configFromEnv()}
	if err := executor.RunWorkerIPC(context.Background(), ipc, guest); err != nil {
		fmt.Fprintf(os.Stderr, "vigilante-action-webhook: %v\n", err)
		os.Exit(1)
	}
}
