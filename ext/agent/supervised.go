package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"time"

	cledger "github.com/webong/ext/pkg/ext-go/cengine/ledger"
	"github.com/webong/ext/pkg/ext-go/cengine/ledger/supervisor"
	engine "github.com/webong/ext/pkg/ext-go/engine/plugin"
	"github.com/webong/ext/pkg/ext-go/engine/plugin/transport/jsonline"
)

// SecretReference names an opaque secret resolved by SecretResolver before
// starting a supervised worker so secret values never enter the ledger graph.
type SecretReference struct {
	Scope string
	ID    string
}

// SupervisedOptions configures an out-of-process agent managed by
// cengine/ledger/supervisor and connected over jsonline IPC.
type SupervisedOptions struct {
	Store           *cledger.NativeStore
	Repo            SourceReader
	Command         string
	Args            []string
	Environment     map[string]string
	SecretRefs      map[string]SecretReference
	SecretResolver  func(context.Context, SecretReference) (string, error)
	RequireChecksum bool
}

// NewSupervisedGateway launches an out-of-process agent via
// cengine/ledger/supervisor (verifying SHA-256 artifact checksums, managing
// process leases in ext.runtime, and resolving opaque SecretReferences) and
// connects to it over a local socket speaking ext.plugin/v1 JSON-line with
// bidirectional reverse host callbacks.
func NewSupervisedGateway(ctx context.Context, opts SupervisedOptions) (*Gateway, *supervisor.Native, error) {
	if opts.Store == nil {
		return nil, nil, fmt.Errorf("ledger store is required for supervisor")
	}
	cmdPath := opts.Command
	if cmdPath == "" {
		var err error
		cmdPath, err = os.Executable()
		if err != nil {
			return nil, nil, err
		}
	}

	checksum, err := fileSHA256(cmdPath)
	if err != nil {
		return nil, nil, fmt.Errorf("checksum agent binary: %w", err)
	}

	var secrets map[string]string
	if len(opts.SecretRefs) > 0 {
		if opts.SecretResolver == nil {
			return nil, nil, fmt.Errorf("secret resolver is required when SecretRefs are configured")
		}
		secrets = make(map[string]string, len(opts.SecretRefs))
		for envKey, ref := range opts.SecretRefs {
			val, rErr := opts.SecretResolver(ctx, ref)
			if rErr != nil {
				return nil, nil, fmt.Errorf("resolve secret %s: %w", envKey, rErr)
			}
			secrets[envKey] = val
		}
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, nil, err
	}
	defer ln.Close()
	ipcAddr := ln.Addr().String()

	sup, err := supervisor.OpenNative(ctx, opts.Store, supervisor.NativeOptions{
		RequireChecksum:   opts.RequireChecksum,
		OrphanPolicy:      "terminate",
		LeaseMilliseconds: 15000,
	})
	if err != nil {
		return nil, nil, err
	}
	closeSup := func(id string) func(context.Context) error {
		return func(c context.Context) error {
			if id != "" {
				_ = sup.Stop(c, id)
				_, _ = sup.Await(c, id, supervisor.StateStopped, supervisor.StateCrashed)
			}
			return sup.Close()
		}
	}

	env := map[string]string{
		"VIGILANTE_AGENT_IPC": ipcAddr,
	}
	for k, v := range opts.Environment {
		env[k] = v
	}

	args := opts.Args
	if len(args) == 0 {
		args = []string{"-mode", "agent-worker", "-agent-ipc", ipcAddr}
	}

	connCh := make(chan net.Conn, 1)
	errCh := make(chan error, 1)
	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			errCh <- acceptErr
			return
		}
		connCh <- conn
	}()

	desc, _, err := BuildGuest(nil)
	if err != nil {
		_ = sup.Close()
		return nil, nil, err
	}

	spec := supervisor.NativeSpec{
		Artifact: supervisor.Artifact{
			ID:       "vigilante-agent",
			Revision: "v1.1.0",
			Checksum: "sha256:" + checksum,
		},
		Command:     cmdPath,
		Args:        args,
		Environment: env,
		Endpoints: []supervisor.Endpoint{
			{
				ID:        "agent-ipc",
				Address:   ipcAddr,
				Transport: "tcp-jsonline",
				Direction: "bidirectional",
			},
		},
		AwaitReadiness:               true,
		ReadinessTimeoutMilliseconds: 10000,
	}

	inst, err := sup.Start(ctx, spec, secrets)
	if err != nil {
		_ = sup.Close()
		return nil, nil, err
	}

	hCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	var openedSession *engine.Session
	select {
	case <-hCtx.Done():
		_ = closeSup(inst.ID)(ctx)
		return nil, nil, fmt.Errorf("supervised agent timed out waiting for IPC: %w", hCtx.Err())
	case acceptErr := <-errCh:
		_ = closeSup(inst.ID)(ctx)
		return nil, nil, acceptErr
	case conn := <-connCh:
		client := jsonline.NewClient(conn)
		sess, openErr := engine.Open(hCtx, desc, engine.Options{
			Verify: func(_ context.Context, actual engine.Descriptor) error {
				return engine.MatchHandshake(desc, actual)
			},
			Authorize: func(_ context.Context, req engine.Request) error {
				_, lErr := desc.Lookup(req.Contract, req.Operation)
				return lErr
			},
			Connect: func(context.Context, engine.Descriptor) (engine.Backend, error) {
				return client, nil
			},
			Reverse: BuildHostReverseOptions(opts.Store, opts.Repo),
		})
		if openErr != nil {
			_ = conn.Close()
			_ = closeSup(inst.ID)(ctx)
			return nil, nil, openErr
		}
		openedSession = sess
	}

	running, err := sup.Await(hCtx, inst.ID, supervisor.StateRunning, supervisor.StateReady, supervisor.StateCrashed, supervisor.StateStopped)
	if err != nil || running.State == supervisor.StateCrashed || running.State == supervisor.StateStopped {
		_ = openedSession.Close(ctx)
		_ = closeSup(inst.ID)(ctx)
		return nil, nil, fmt.Errorf("supervised agent failed to reach ready state: %v", err)
	}
	if err := sup.Ready(hCtx, inst.ID, running.PID, true); err != nil {
		_ = openedSession.Close(ctx)
		_ = closeSup(inst.ID)(ctx)
		return nil, nil, err
	}

	gw := NewSessionGateway(openedSession, closeSup(inst.ID))
	return gw, sup, nil
}

// RunWorkerIPC dials the host's IPC socket and serves the ext.plugin/v1 JSON-line
// agent guest.
func RunWorkerIPC(ctx context.Context, ipcAddr string, handler Handler) error {
	dialer := net.Dialer{Timeout: 5 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", ipcAddr)
	if err != nil {
		return err
	}
	return ServeStdio(ctx, conn, handler)
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
