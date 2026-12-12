package main

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/webong/vigilante/ext/agent"
	"github.com/webong/vigilante/ext/lookout"
	"github.com/webong/vigilante/ext/obs"
	"github.com/webong/vigilante/internal/alert"
	"github.com/webong/vigilante/internal/block"
	"github.com/webong/vigilante/internal/correlator"
	"github.com/webong/vigilante/internal/decision"
	"github.com/webong/vigilante/internal/extlib"
	"github.com/webong/vigilante/internal/fleet"
	"github.com/webong/vigilante/internal/flow"
	"github.com/webong/vigilante/internal/gate"
	"github.com/webong/vigilante/internal/history"
	"github.com/webong/vigilante/pkg/tap"
)

// TestFleetServerAndSensorEndToEnd verifies the complete ADR 0004 loop:
// edge reverse proxy -> correlator -> sensor uplink -> central fleet server ->
// SQLite history + /obs/summary + /lookout/ -> fleet block decision ->
// sensor poll -> dual-set gate + host firewall reconciliation.
func TestFleetServerAndSensorEndToEnd(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	dir := t.TempDir()

	// 1. Central fleet server (SQLite history, publisher, decisions, /obs, /lookout).
	histStore, err := history.Open(filepath.Join(dir, "fleet.db"))
	if err != nil {
		t.Fatalf("history.Open: %v", err)
	}
	defer histStore.Close()

	alertStore, err := alert.Open(alert.Options{Path: filepath.Join(dir, "alerts.jsonl")})
	if err != nil {
		t.Fatalf("alert.Open: %v", err)
	}
	defer alertStore.Close()

	fleetDecisions := decision.NewSet()
	broker := flow.NewBroker(16)
	pub := flow.NewPublisher([]flow.Sink{histStore, broker}, 64, 1)
	defer func() { _ = pub.Close(context.Background()) }()

	obsSvc := obs.NewService(alertStore, obsQueueStats(obsQueueProbe), alertStore.Stats)
	_, obsBridge, obsClose, err := obs.Open(ctx, obsSvc)
	if err != nil {
		t.Fatalf("obs.Open: %v", err)
	}
	defer func() { _ = obsClose(context.Background()) }()
	obsBridge.SetBroker(broker)

	lookoutBridge, lookoutClose, err := lookout.Open(ctx, lookout.Options{}, lookout.CoreHost{
		History: histStore,
	})
	if err != nil {
		t.Fatalf("lookout.Open: %v", err)
	}
	defer func() { _ = lookoutClose(context.Background()) }()

	fleetSrv := fleet.NewServer(fleet.ServerOptions{
		Store: histStore,
		Publish: func(_ context.Context, ev flow.Event) error {
			if !pub.Publish(ev) {
				t.Errorf("fleet publisher dropped flow")
			}
			return nil
		},
		Decisions: fleetDecisions,
	})
	fleetMux := http.NewServeMux()
	fleetSrv.Register(fleetMux)
	central := httptest.NewServer(withStatus(fleetMux, nil, alertStatsOf(alertStore), obsBridge, lookoutBridge, nil))
	defer central.Close()

	// Register edge sensor credentials on the central server.
	sensorKey, keyHash, err := fleet.GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	sensorRec, err := histStore.CreateSensor(ctx, "edge-london-1", keyHash)
	if err != nil {
		t.Fatalf("CreateSensor: %v", err)
	}

	// 2. Edge sensor (reverse proxy + correlator + uplink + remote decision set + host enforcer).
	localDecisions := decision.NewSet()
	remoteDecisions := decision.NewSet()
	var (
		blockMu    sync.Mutex
		blockedIPs []string
	)
	enforcer, err := block.New(block.Options{
		Mode: block.ModeLog,
		OnBlock: func(ip net.IP, _ string) {
			blockMu.Lock()
			blockedIPs = append(blockedIPs, ip.String())
			blockMu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("block.New: %v", err)
	}

	uplink, err := fleet.NewUplink(fleet.UplinkOptions{
		ServerURL:     central.URL,
		SensorKey:     sensorKey,
		Remote:        remoteDecisions,
		Local:         localDecisions,
		Enforcer:      enforcer,
		BatchSize:     1,
		FlushInterval: 25 * time.Millisecond,
		PollInterval:  25 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewUplink: %v", err)
	}
	uplink.Start(ctx)
	defer func() { _ = uplink.Close(context.Background()) }()

	sysGraph, err := extlib.OpenGraph(ctx, "")
	if err != nil {
		t.Fatalf("extlib.OpenGraph: %v", err)
	}
	defer sysGraph.Close()

	gw, err := agent.NewInProcessGateway(ctx, sysGraph.Store, nil, nil)
	if err != nil {
		t.Fatalf("NewInProcessGateway: %v", err)
	}
	defer func() { _ = gw.Close(context.Background()) }()

	corr, err := correlator.New(correlator.Options{
		SystemGraph: sysGraph,
		Gateway:     gw,
		OnVerdict: func(env agent.EnrichedEnvelope, v agent.Verdict) {
			_ = uplink.Ingest(ctx, flow.Event{
				FlowID:    env.Event.FlowID,
				Timestamp: time.Now().UTC(),
				SrcAddr:   "203.0.113.55:44321",
				Method:    env.Event.Method,
				Path:      env.Event.Path,
				Severity:  v.Severity,
				Verdict:   v.Action,
				Summary:   v.Summary,
			})
		},
	})
	if err != nil {
		t.Fatalf("correlator.New: %v", err)
	}

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("app-ok"))
	}))
	defer upstream.Close()
	upURL, _ := url.Parse(upstream.URL)

	queue := tap.NewMirrorQueue(32)
	queue.Drain(ctx, 1, func(c context.Context, ev agent.PacketEvent) {
		_, _ = corr.ProcessPacket(c, ev)
	})
	edge := httptest.NewServer(tap.NewHTTPReverseProxyTap(upURL, queue, "127.0.0.1:8080"))
	defer edge.Close()

	// 3. Send a suspicious request through the edge sensor and wait for it to reach the central server.
	resp, err := http.Get(edge.URL + "/files?name=../../../../etc/passwd")
	if err != nil {
		t.Fatalf("edge GET: %v", err)
	}
	resp.Body.Close()

	deadline := time.Now().Add(5 * time.Second)
	var flows []history.Flow
	for time.Now().Before(deadline) {
		flows, err = histStore.Flows(ctx, "203.0.113.55", time.Time{}, 10)
		if err == nil && len(flows) > 0 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if len(flows) == 0 {
		t.Fatalf("central server never received triaged flow from edge sensor")
	}
	if flows[0].SensorID != sensorRec.ID || flows[0].Severity != "high" {
		t.Fatalf("ingested flow = %+v, want sensor=%d severity=high", flows[0], sensorRec.ID)
	}

	// Verify /lookout/ and /obs/summary respond on central server.
	for _, tc := range []struct {
		path string
		want int
	}{
		{"/lookout/", http.StatusOK},
		{"/obs/summary", http.StatusOK},
	} {
		r, err := http.Get(central.URL + tc.path)
		if err != nil {
			t.Fatalf("GET %s: %v", tc.path, err)
		}
		r.Body.Close()
		if r.StatusCode != tc.want {
			t.Fatalf("GET %s status = %d, want %d", tc.path, r.StatusCode, tc.want)
		}
	}

	// 4. Issue a fleet block on the central server and verify the edge sensor enforces it
	//    both in its dual-set HTTP gate and via host firewall reconciliation.
	if err := fleetDecisions.Put(decision.Entry{
		ID:      "fleet-block-1",
		Action:  "block",
		Scope:   decision.ScopeIP,
		Target:  "203.0.113.55",
		Reason:  "fleet operator block",
		Expires: time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatalf("fleetDecisions.Put: %v", err)
	}

	edgeGate := gate.New(gate.Options{
		Set:    localDecisions,
		Remote: remoteDecisions,
	})
	probeReq := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	probeReq.RemoteAddr = "203.0.113.55:55555"

	hasBlock := func() bool {
		blockMu.Lock()
		defer blockMu.Unlock()
		for _, ip := range blockedIPs {
			if ip == "203.0.113.55" {
				return true
			}
		}
		return false
	}

	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if edgeGate(probeReq) == "block" && hasBlock() {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if got := edgeGate(probeReq); got != "block" {
		t.Fatalf("edge dual-set gate = %q, want block", got)
	}
	if !hasBlock() {
		t.Fatalf("sensor host firewall enforcer did not reconcile fleet IP block")
	}

	// Verify /obs/summary returns valid JSON.
	r, err := http.Get(central.URL + "/obs/summary")
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	var summary map[string]any
	if err := json.NewDecoder(r.Body).Decode(&summary); err != nil {
		t.Fatalf("decode /obs/summary: %v", err)
	}
}
