//go:build nocodebase

package main

import (
	"context"
	"io"

	cledger "github.com/webong/ext/pkg/ext-go/cengine/ledger"
	"github.com/webong/vigilante/ext/agent"
)

func openCodebase(context.Context, io.Writer, *Config, string, string, *cledger.NativeStore) (agent.CodebaseService, func(context.Context) error, error) {
	return nil, nil, nil
}
