package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/webong/vigilante/internal/fleet"
)

// runInit writes a starter vigilante.yaml tailored to the chosen mode.
func runInit(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("vigilante init", flag.ContinueOnError)
	fs.SetOutput(out)

	// Allow positional mode shorthand: `vigilante init reverse -out app.yaml`.
	defaultMode := "reverse"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		defaultMode = args[0]
		args = args[1:]
	}

	mode := fs.String("mode", defaultMode, "Placement mode: reverse, passive, middle, inline, or server")
	outPath := fs.String("out", "vigilante.yaml", "Output file path (use - for stdout)")
	force := fs.Bool("force", false, "Overwrite output file if it already exists")

	if err := fs.Parse(args); err != nil {
		return err
	}

	tmpl, err := starterConfigTemplate(strings.ToLower(strings.TrimSpace(*mode)))
	if err != nil {
		return err
	}

	if *outPath == "-" {
		_, err := io.WriteString(out, tmpl)
		return err
	}

	if !*force {
		if _, err := os.Stat(*outPath); err == nil {
			return fmt.Errorf("%s already exists (pass -force to overwrite, or -out <path>)", *outPath)
		}
	}
	if dir := filepath.Dir(*outPath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("create directory %s: %w", dir, err)
		}
	}
	if err := os.WriteFile(*outPath, []byte(tmpl), 0o644); err != nil {
		return fmt.Errorf("write %s: %w", *outPath, err)
	}

	fmt.Fprintf(out, "Wrote starter %s config to %s\n\nNext steps:\n", *mode, *outPath)
	fmt.Fprintf(out, "  1. Review and customize %s\n", *outPath)
	fmt.Fprintf(out, "  2. Validate: vigilante doctor -config %s\n", *outPath)
	fmt.Fprintf(out, "  3. Start:    vigilante -config %s\n", *outPath)
	return nil
}

func starterConfigTemplate(mode string) (string, error) {
	switch mode {
	case "reverse", "http":
		return `# Vigilante reverse proxy configuration
# Start with: vigilante -config vigilante.yaml
mode: reverse
protocol: http
listen: "127.0.0.1:8080"
target: "http://127.0.0.1:3000"

# Dedicated operator API & Lookout console listener (optional; omit to serve on listen):
admin_listen: "127.0.0.1:9091"

# Agent backend: builtin | opencode | claude | codex | remote:<https-url>
agent: builtin

# Evidence & observability (enables /obs/* API, /obs/stream SSE, and /lookout/ UI)
alert_file: ./alerts.jsonl
history_file: ./vigilante.db
obs: true
lookout: true

# Safe default: log intended firewall blocks without modifying host rules.
block_mode: log

# Optional: map application routes and source snippets for richer agent context.
# codebase:
#   repo: auto
`, nil

	case "passive":
		return `# Vigilante passive network sensor configuration (observe-only)
# Start with: sudo vigilante -config vigilante.yaml
mode: passive
passive_iface: eth0
# passive_ports: "80,443"

# Operator API & Lookout console listener
admin_listen: "127.0.0.1:9091"

# Agent backend: builtin | opencode | claude | codex | remote:<https-url>
agent: builtin

# Evidence & observability
alert_file: ./alerts.jsonl
history_file: ./vigilante.db
obs: true
lookout: true

# Optional: decrypt TLS 1.2/1.3 (HTTP/1, HTTP/2, HTTP/3) via local TShark 4.6+
# decode_tls: true
# tls_keylog: /run/my-app/sessions.keys

# Optional: attach to a central Vigilante fleet server
# server: https://vigilante-server.example.com
# sensor_key: vg_...   # prefer VIGILANTE_SENSOR_KEY env var
`, nil

	case "middle", "sidecar":
		return `# Vigilante middle (ingress sidecar) configuration for nginx / Traefik / Caddy
# Start with: vigilante -config vigilante.yaml
mode: middle
sidecar_listen: "127.0.0.1:9090"
# sidecar_token: changeme  # prefer VIGILANTE_SIDECAR_TOKEN; required for non-loopback bind
target: "http://127.0.0.1:3000"

# Operator API & Lookout console listener
admin_listen: "127.0.0.1:9091"

# Agent backend: builtin | opencode | claude | codex | remote:<https-url>
agent: builtin

# Evidence & observability
alert_file: ./alerts.jsonl
history_file: ./vigilante.db
obs: true
lookout: true

policy:
  rules:
    - name: allow-health
      action: allow
      paths:
        - /healthz
    - name: block-git
      action: block
      path_prefixes:
        - /.git/
`, nil

	case "inline":
		return `# Vigilante Linux inline NFQUEUE configuration
# Requires Linux, CAP_NET_ADMIN, and scoped iptables/nftables queue rules.
# Start with: sudo vigilante -config vigilante.yaml
mode: inline
inline_queue: 100
transports: tcp,udp,icmp,icmpv6

# Operator API & Lookout console listener
admin_listen: "127.0.0.1:9091"

# Agent backend: builtin | opencode | claude | codex | remote:<https-url>
agent: builtin

# Evidence & observability
alert_file: ./alerts.jsonl
history_file: ./vigilante.db
obs: true
lookout: true

# Source IP rules enforced directly on queued packets
policy:
  deny_cidrs:
    - 192.0.2.0/24

# Safe default: log firewall actions until verified
block_mode: log
`, nil

	case "server":
		return `# Vigilante central fleet server configuration (ADR 0004)
# Receives triaged flows from edge sensors and serves /obs/* + /lookout/.
# Start with: vigilante -config vigilante.yaml
mode: server
listen: "127.0.0.1:8443"
# tls_cert: /etc/vigilante/fullchain.pem
# tls_key: /etc/vigilante/privkey.pem

# Persistent fleet SQLite database (required for server mode)
history_file: ./vigilante-fleet.db
alert_file: ./alerts.jsonl

# Enable API + Lookout operator console
obs: true
lookout: true
# Protect /obs/* and /lookout/ with a bearer token (prefer VIGILANTE_OBS_TOKEN env var):
# obs_token: changeme
`, nil

	default:
		return "", fmt.Errorf("unknown init mode %q (choose reverse, passive, middle, inline, or server)", mode)
	}
}

// runDoctor validates configuration files and reports host environment readiness.
func runDoctor(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("vigilante doctor", flag.ContinueOnError)
	fs.SetOutput(out)

	var configPaths stringListFlag
	fs.Var(&configPaths, "config", "Config file to validate (YAML or JSON; repeatable)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	// Accept positional config path(s) for convenience: `vigilante doctor vigilante.yaml`.
	for _, pos := range fs.Args() {
		configPaths = append(configPaths, pos)
	}

	fmt.Fprintf(out, "Vigilante Doctor\n")
	fmt.Fprintf(out, "  version:  %s\n", versionString())
	fmt.Fprintf(out, "  platform: %s/%s\n", runtime.GOOS, runtime.GOARCH)

	// Host tool availability.
	fmt.Fprintf(out, "\nOptional host tools:\n")
	for _, bin := range []string{"tshark", "iptables", "nft", "opencode", "claude", "codex"} {
		if path, err := exec.LookPath(bin); err == nil {
			fmt.Fprintf(out, "  [ok]   %-10s %s\n", bin, path)
		} else {
			fmt.Fprintf(out, "  [--]   %-10s not found on PATH\n", bin)
		}
	}

	if len(configPaths) == 0 {
		fmt.Fprintf(out, "\nNo -config file supplied. Pass -config vigilante.yaml to validate a deployment config.\n")
		return nil
	}

	fmt.Fprintf(out, "\nConfiguration (%s):\n", strings.Join(configPaths, ", "))
	cfg, err := loadConfigs(configPaths)
	if err != nil {
		fmt.Fprintf(out, "  [FAIL] %v\n", err)
		return err
	}
	fmt.Fprintf(out, "  [ok]   syntax & keys valid\n")

	mode := cfg.Mode
	if mode == "" {
		mode = "demo"
	}
	fmt.Fprintf(out, "  mode:       %s\n", mode)
	if cfg.Listen != "" {
		fmt.Fprintf(out, "  listen:     %s\n", cfg.Listen)
	}
	if cfg.AdminListen != "" {
		fmt.Fprintf(out, "  admin:      %s\n", cfg.AdminListen)
	}
	if cfg.Target != "" {
		fmt.Fprintf(out, "  target:     %s\n", cfg.Target)
	}
	agentVal := cfg.Agent
	if agentVal == "" {
		agentVal = "builtin"
	}
	fmt.Fprintf(out, "  agent:      %s\n", agentVal)

	var errs []string
	var warns []string

	switch mode {
	case "server":
		if cfg.HistoryFile == "" {
			errs = append(errs, "server mode requires history_file")
		}
		if cfg.Server != "" {
			errs = append(errs, "server mode cannot also set server (uplink)")
		}
		if cfg.ObsToken == "" && os.Getenv("VIGILANTE_OBS_TOKEN") == "" {
			warns = append(warns, "obs_token / VIGILANTE_OBS_TOKEN is unset; protect /obs and /lookout before exposing on a network")
		}
	case "inline":
		if runtime.GOOS != "linux" {
			warns = append(warns, fmt.Sprintf("inline NFQUEUE mode requires Linux (current OS is %s)", runtime.GOOS))
		}
		if cfg.InlineQueueSet && (cfg.InlineQueue < 0 || cfg.InlineQueue > 65535) {
			errs = append(errs, fmt.Sprintf("inline_queue %d out of range [0, 65535]", cfg.InlineQueue))
		}
	case "passive":
		if cfg.PassiveIface == "" && cfg.CaptureFile == "" && runtime.GOOS == "linux" {
			warns = append(warns, "passive_iface is empty; set passive_iface (e.g. eth0) on Linux")
		}
	case "reverse":
		proto := cfg.Protocol
		if proto == "" {
			proto = "http"
		}
		if proto != "http" && proto != "tcp" {
			errs = append(errs, fmt.Sprintf("reverse protocol must be http or tcp, got %q", proto))
		}
	}

	if cfg.Server != "" {
		insecure := cfg.ServerInsecure != nil && *cfg.ServerInsecure
		if _, err := fleet.ValidateServerURL(cfg.Server, insecure); err != nil {
			errs = append(errs, fmt.Sprintf("server URL: %v", err))
		}
		key := firstNonEmpty(cfg.SensorKey, os.Getenv("VIGILANTE_SENSOR_KEY"))
		if key == "" {
			errs = append(errs, "sensor_key (or VIGILANTE_SENSOR_KEY) is required when server is set")
		} else if _, err := fleet.HashKey(key); err != nil {
			errs = append(errs, fmt.Sprintf("sensor_key: %v", err))
		}
	}

	if cfg.BlockMode == "iptables" || cfg.BlockMode == "nft" {
		if _, err := exec.LookPath(cfg.BlockMode); err != nil {
			warns = append(warns, fmt.Sprintf("block_mode is %q but %q was not found on PATH", cfg.BlockMode, cfg.BlockMode))
		}
	}

	decodeTLS := (cfg.DecodeTLS != nil && *cfg.DecodeTLS) || cfg.TLSKeyLog != "" || cfg.CaptureFile != ""
	if decodeTLS && cfg.DecoderCommand == "" {
		if _, err := exec.LookPath("tshark"); err != nil {
			warns = append(warns, "TLS/capture decoding is configured but tshark was not found on PATH")
		}
	}

	switch agentVal {
	case "opencode", "claude", "codex":
		bin := firstNonEmpty(cfg.AgentCommand, agentVal)
		if _, err := exec.LookPath(bin); err != nil {
			warns = append(warns, fmt.Sprintf("agent preset %q configured, but %q was not found on PATH", agentVal, bin))
		}
	}

	for _, w := range warns {
		fmt.Fprintf(out, "  [warn] %s\n", w)
	}
	for _, e := range errs {
		fmt.Fprintf(out, "  [FAIL] %s\n", e)
	}
	if len(errs) > 0 {
		return errors.New("doctor found configuration errors")
	}
	fmt.Fprintf(out, "\nAll checks passed.\n")
	return nil
}

func printUsage(out io.Writer, fs *flag.FlagSet) {
	fmt.Fprintf(out, `%s

Usage:
  vigilante -config vigilante.yaml [flags]
  vigilante run <reverse|passive|middle|inline> [flags]
  vigilante <command> [flags]

Placement commands:
  run reverse    Put Vigilante in front of an HTTP or TCP service (-protocol http|tcp)
  run passive    Watch an interface or capture file without rerouting traffic
  run middle     Run the ingress decision sidecar for nginx, Traefik, or Caddy
  run inline     Inspect and enforce Linux NFQUEUE packets transparently
  server         Run the central fleet server (/v1/ingest, /v1/decisions, /obs, /lookout)

Utility commands:
  demo           Run an offline self-contained demo with sample traffic
  init           Generate a starter vigilante.yaml (-mode reverse|passive|middle|inline|server)
  doctor         Validate configuration files and check host environment readiness
  agent-test     Send a synthetic flow to test the configured agent backend
  eval           Score the detector against a labelled JSONL corpus
  version        Print version and build metadata

Quick start:
  vigilante demo
  vigilante init reverse
  vigilante doctor -config vigilante.yaml
  vigilante -config vigilante.yaml

Flags:
`, versionString())
	fs.PrintDefaults()
}
