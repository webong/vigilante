package main

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webong/vigilante/ext/obs"
	"github.com/webong/vigilante/internal/alert"
)

func TestVersionCommand(t *testing.T) {
	for _, args := range [][]string{{"version"}, {"-version"}, {"--version"}} {
		var buf bytes.Buffer
		if err := run(args, &buf); err != nil {
			t.Fatalf("run(%v) failed: %v", args, err)
		}
		if !strings.HasPrefix(buf.String(), "vigilante ") {
			t.Fatalf("run(%v) unexpected output: %q", args, buf.String())
		}
	}
}

func TestInitTemplatesValidAndPassDoctor(t *testing.T) {
	dir := t.TempDir()
	for _, mode := range []string{"reverse", "passive", "middle", "inline", "server"} {
		t.Run(mode, func(t *testing.T) {
			outPath := filepath.Join(dir, mode+".yaml")
			var initOut bytes.Buffer
			if err := run([]string{"init", mode, "-out", outPath}, &initOut); err != nil {
				t.Fatalf("init %s: %v", mode, err)
			}
			data, err := os.ReadFile(outPath)
			if err != nil {
				t.Fatalf("read generated config: %v", err)
			}
			if _, err := decodeConfig(data); err != nil {
				t.Fatalf("generated %s config failed decodeConfig: %v\n%s", mode, err, string(data))
			}

			var docOut bytes.Buffer
			if err := run([]string{"doctor", "-config", outPath}, &docOut); err != nil {
				t.Fatalf("doctor failed on generated %s config: %v\n%s", mode, err, docOut.String())
			}
			if !strings.Contains(docOut.String(), "All checks passed.") {
				t.Fatalf("expected passing doctor summary, got:\n%s", docOut.String())
			}
		})
	}
}

func TestInitOverwriteProtectionAndStdout(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "vigilante.yaml")

	var buf bytes.Buffer
	if err := run([]string{"init", "-mode", "reverse", "-out", target}, &buf); err != nil {
		t.Fatalf("first init failed: %v", err)
	}
	buf.Reset()
	if err := run([]string{"init", "-mode", "passive", "-out", target}, &buf); err == nil {
		t.Fatalf("expected second init without -force to fail")
	}
	buf.Reset()
	if err := run([]string{"init", "-mode", "passive", "-out", target, "-force"}, &buf); err != nil {
		t.Fatalf("init with -force failed: %v", err)
	}
	data, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("read overwritten config: %v", err)
	}
	if !strings.Contains(string(data), "mode: passive") {
		t.Fatalf("expected overwritten passive config, got:\n%s", string(data))
	}

	buf.Reset()
	if err := run([]string{"init", "server", "-out", "-"}, &buf); err != nil {
		t.Fatalf("init stdout failed: %v", err)
	}
	if !strings.Contains(buf.String(), "mode: server") {
		t.Fatalf("expected server YAML on stdout, got:\n%s", buf.String())
	}
}

func TestDoctorCatchesInvalidConfigs(t *testing.T) {
	dir := t.TempDir()

	cases := []struct {
		name string
		yaml string
	}{
		{
			name: "server missing history_file",
			yaml: "mode: server\nlisten: 127.0.0.1:8443\n",
		},
		{
			name: "inline queue out of range",
			yaml: "mode: inline\ninline_queue: 70000\n",
		},
		{
			name: "sensor uplink missing sensor_key",
			yaml: "mode: passive\nserver: https://fleet.example.com\n",
		},
		{
			name: "unknown key",
			yaml: "mode: reverse\nnot_a_real_key: true\n",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(dir, strings.ReplaceAll(tc.name, " ", "_")+".yaml")
			if err := os.WriteFile(p, []byte(tc.yaml), 0o644); err != nil {
				t.Fatal(err)
			}
			var buf bytes.Buffer
			if err := run([]string{"doctor", p}, &buf); err == nil {
				t.Fatalf("expected doctor error for %s, got nil:\n%s", tc.name, buf.String())
			}
		})
	}
}

func TestConfigInlineQueueAndAdminListenOverlay(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "base.yaml")
	override := filepath.Join(dir, "override.yaml")

	if err := os.WriteFile(base, []byte("mode: inline\ninline_queue: 250\nadmin_listen: 127.0.0.1:9091\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(override, []byte("inline_queue: 0\nadmin_listen: 127.0.0.1:9999\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg, err := loadConfigs([]string{base, override})
	if err != nil {
		t.Fatalf("loadConfigs failed: %v", err)
	}
	if !cfg.InlineQueueSet || cfg.InlineQueue != 0 {
		t.Fatalf("expected inline_queue explicitly overridden to 0, got %d (set=%v)", cfg.InlineQueue, cfg.InlineQueueSet)
	}
	if cfg.AdminListen != "127.0.0.1:9999" {
		t.Fatalf("expected admin_listen 127.0.0.1:9999, got %q", cfg.AdminListen)
	}
}

func TestStartupSummaryAndAdminRootRedirect(t *testing.T) {
	var buf bytes.Buffer
	printStartupSummary(&buf, startupSummary{
		Mode:        "http",
		Agent:       "builtin",
		BlockMode:   "log",
		DryRun:      true,
		Listen:      "127.0.0.1:8080",
		AdminListen: "127.0.0.1:9091",
		HasObs:      true,
		HasLookout:  true,
		AuthEnabled: true,
	})
	got := buf.String()
	for _, want := range []string{
		"mode=http",
		"agent=builtin",
		"enforcement=log (dry-run)",
		"bearer-token",
		"lookout=http://127.0.0.1:9091/lookout/",
		"obs=http://127.0.0.1:9091/obs/summary",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("startup summary missing %q:\n%s", want, got)
		}
	}

	// Verify adminHandler mounts /obs/summary, /healthz, and root redirect cleanly.
	store, err := alert.Open(alert.Options{Path: filepath.Join(t.TempDir(), "alerts.jsonl")})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	obsSvc := obs.NewService(store, obsQueueStats(obsQueueProbe), store.Stats)
	_, obsBridge, closeFn, err := obs.Open(context.Background(), obsSvc)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = closeFn(context.Background()) }()

	h := adminHandler(nil, alertStatsOf(store), obsBridge, nil, nil)

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/obs/summary" {
		t.Fatalf("expected 302 -> /obs/summary, got %d (%q)", rec.Code, rec.Header().Get("Location"))
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /healthz, got %d", rec.Code)
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/obs/summary", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /obs/summary, got %d", rec.Code)
	}
}
