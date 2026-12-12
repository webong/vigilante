// Package schema defines the vigilante.net consumer graph vocabulary on top of
// github.com/webong/ext/pkg/ext-go/engine/ledger.
package schema

import (
	"context"

	"github.com/webong/ext/pkg/ext-go/engine/ledger"
)

const (
	Namespace = "vigilante.net"
	Version   = "1"

	KindListener     = Namespace + "/listener"
	KindFlow         = Namespace + "/flow"
	KindProcessRef   = Namespace + "/process-ref"
	KindDependency   = Namespace + "/dependency"
	KindNetTopology  = Namespace + "/network-topology"
	KindAgentAlert   = Namespace + "/agent-alert"
	KindCodebase     = Namespace + "/codebase"
	KindRouteHandler = Namespace + "/route-handler"

	RelAcceptsFlow   = Namespace + "/accepts-flow"
	RelOwnedBy       = Namespace + "/owned-by"
	RelDependsOn     = Namespace + "/depends-on"
	RelRoutesThrough = Namespace + "/routes-through"
	RelTriggered     = Namespace + "/triggered"
	RelBuiltFrom     = Namespace + "/built-from"
	RelExposesRoute  = Namespace + "/exposes-route"
	RelMatchesRoute  = Namespace + "/matches-route"
)

// Definition returns the declarative vigilante.net schema enforced by the C ledger.
func Definition() ledger.Schema {
	return ledger.Schema{
		Namespace: Namespace,
		Version:   Version,
		Kinds: []string{
			KindListener,
			KindFlow,
			KindProcessRef,
			KindDependency,
			KindNetTopology,
			KindAgentAlert,
			KindCodebase,
			KindRouteHandler,
		},
		Relationships: []ledger.Relationship{
			{Type: RelAcceptsFlow, From: KindListener, To: KindFlow},
			{Type: RelOwnedBy, From: KindFlow, To: KindProcessRef},
			{Type: RelDependsOn, From: KindProcessRef, To: KindDependency},
			{Type: RelRoutesThrough, From: KindFlow, To: KindNetTopology},
			{Type: RelTriggered, From: KindFlow, To: KindAgentAlert},
			{Type: RelBuiltFrom, From: KindProcessRef, To: KindCodebase},
			{Type: RelExposesRoute, From: KindCodebase, To: KindRouteHandler},
			{Type: RelMatchesRoute, From: KindFlow, To: KindRouteHandler},
		},
	}
}

// Register registers the vigilante.net schema on store.
func Register(ctx context.Context, store ledger.Store) error {
	return store.Register(ctx, Definition())
}
