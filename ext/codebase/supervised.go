package codebase

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"time"

	cledger "github.com/webong/ext/pkg/ext-go/cengine/ledger"
	"github.com/webong/ext/pkg/ext-go/cengine/ledger/supervisor"
	engine "github.com/webong/ext/pkg/ext-go/engine/plugin"
	"github.com/webong/ext/pkg/ext-go/engine/plugin/transport/jsonline"
)

// LaunchOptions configures an out-of-process codebase guest supervised by
// cengine/ledger/supervisor.
type LaunchOptions struct {
	Store       *cledger.NativeStore
	Command     string
	Args        []string
	Environment map[string]string
}

// Launch starts Command under the native C supervisor (checksum-pinned, leased,
// terminated with the host), hands it the IPC address in IPCEnv, and returns a
// Client once the guest completes the ext.plugin/v1 handshake and provides its
// initial codebase snapshot. Closing the Client stops the process.
func Launch(ctx context.Context, opts LaunchOptions) (*Client, error) {
	if opts.Store == nil {
		return nil, fmt.Errorf("codebase: ledger store is required for supervisor")
	}
	if opts.Command == "" {
		return nil, fmt.Errorf("codebase: command is required")
	}
	checksum, err := fileSHA256(opts.Command)
	if err != nil {
		return nil, fmt.Errorf("checksum codebase binary: %w", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	defer ln.Close()
	addr := ln.Addr().String()

	sup, err := supervisor.OpenNative(ctx, opts.Store, supervisor.NativeOptions{
		RequireChecksum:   true,
		OrphanPolicy:      "terminate",
		LeaseMilliseconds: 15000,
	})
	if err != nil {
		return nil, err
	}
	closeSup := func(stopCtx context.Context, id string) func(context.Context) error {
		return func(c context.Context) error {
			if id != "" {
				_ = sup.Stop(c, id)
				_, _ = sup.Await(c, id, supervisor.StateStopped, supervisor.StateCrashed)
			}
			return sup.Close()
		}
	}

	env := map[string]string{IPCEnv: addr}
	for k, v := range opts.Environment {
		env[k] = v
	}

	desc, _, err := BuildGuest(nopService{})
	if err != nil {
		_ = sup.Close()
		return nil, err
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

	inst, err := sup.Start(ctx, supervisor.NativeSpec{
		Artifact: supervisor.Artifact{
			ID:       "vigilante-codebase-" + filepath.Base(opts.Command),
			Revision: "v1",
			Checksum: "sha256:" + checksum,
		},
		Command:     opts.Command,
		Args:        opts.Args,
		Environment: env,
		Endpoints: []supervisor.Endpoint{{
			ID: "codebase-ipc", Address: addr, Transport: "tcp-jsonline", Direction: "bidirectional",
		}},
		AwaitReadiness:               true,
		ReadinessTimeoutMilliseconds: 10000,
	}, nil)
	if err != nil {
		_ = sup.Close()
		return nil, err
	}

	hCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	var sess *engine.Session
	select {
	case <-hCtx.Done():
		_ = closeSup(ctx, inst.ID)(ctx)
		return nil, fmt.Errorf("codebase plugin %s timed out waiting for IPC: %w", opts.Command, hCtx.Err())
	case acceptErr := <-errCh:
		_ = closeSup(ctx, inst.ID)(ctx)
		return nil, acceptErr
	case conn := <-connCh:
		sess, err = openSession(hCtx, desc, jsonline.NewClient(conn))
		if err != nil {
			_ = conn.Close()
			_ = closeSup(ctx, inst.ID)(ctx)
			return nil, err
		}
	}

	running, err := sup.Await(hCtx, inst.ID, supervisor.StateRunning, supervisor.StateReady, supervisor.StateCrashed, supervisor.StateStopped)
	if err != nil || running.State == supervisor.StateCrashed || running.State == supervisor.StateStopped {
		_ = sess.Close(ctx)
		_ = closeSup(ctx, inst.ID)(ctx)
		return nil, fmt.Errorf("codebase plugin %s failed to reach running state: %v", opts.Command, err)
	}
	if err := sup.Ready(hCtx, inst.ID, running.PID, true); err != nil {
		_ = sess.Close(ctx)
		_ = closeSup(ctx, inst.ID)(ctx)
		return nil, err
	}
	return NewSessionClient(ctx, sess, closeSup(ctx, inst.ID))
}

type nopService struct{}

func (nopService) Snapshot() Snapshot                             { return Snapshot{} }
func (nopService) MatchRoute(string, string) (RouteHandler, bool) { return RouteHandler{}, false }
func (nopService) ReadSnippet(string, int, int) (string, error)   { return "", nil }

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
