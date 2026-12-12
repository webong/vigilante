package extlib

import (
	"context"
	"testing"

	cledger "github.com/webong/ext/pkg/ext-go/cengine/ledger"
)

func TestOpenGraphRoundTrip(t *testing.T) {
	ctx := context.Background()
	g, err := OpenGraph(ctx, "")
	if err != nil {
		t.Fatalf("OpenGraph: %v", err)
	}
	defer g.Close()

	if err := g.Store.Register(ctx, cledger.Schema{
		Namespace: "vigilante.test",
		Version:   "1",
		Kinds:     []string{"vigilante.test/node"},
	}); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if _, err := g.Store.Apply(ctx, cledger.Transaction{
		Namespace: "vigilante.test",
		Vertices:  []cledger.Vertex{{ID: "n1", Kind: "vigilante.test/node"}},
	}); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	snap, err := g.Store.Snapshot(ctx, "vigilante.test")
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	if len(snap.Vertices) != 1 || snap.Vertices[0].ID != "n1" {
		t.Fatalf("unexpected snapshot: %+v", snap)
	}
}
