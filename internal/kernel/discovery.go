package kernel

import (
	"context"

	"github.com/jackc/pgx/v5"
)

type ProtocolNodeSummary struct {
	ID   string            `json:"id"`
	Kind string            `json:"kind"`
	Mode string            `json:"mode,omitempty"`
	Next map[string]string `json:"next,omitempty"`
}

func (p Protocol) summary() []ProtocolNodeSummary {
	var nodes []ProtocolNodeSummary
	seen := map[string]bool{}
	queue := []string{p.Entry}
	for len(queue) > 0 {
		id := queue[0]
		queue = queue[1:]
		n, ok := p.Nodes[id]
		if !ok || seen[id] {
			continue
		}
		seen[id] = true
		nodes = append(nodes, ProtocolNodeSummary{id, n.Kind, n.Mode, n.Next})
		for _, edge := range sorted(n.Next) {
			queue = append(queue, n.Next[edge])
		}
	}
	return nodes
}

func (p Protocol) integrationGate() string {
	for _, node := range p.summary() {
		for _, check := range p.Nodes[node.ID].Checks {
			if check.Kind == "childrenIntegrated" {
				return node.ID
			}
		}
	}
	return ""
}

func (s *Store) protocols(ctx context.Context, tx pgx.Tx, r ScopeRef) (any, error) {
	v, e := head(ctx, tx, r, false)
	if e != nil {
		return nil, e
	}
	cfg, e := loadConfig(ctx, tx, r, v)
	if e != nil {
		return nil, e
	}
	items := []object{}
	for _, id := range sorted(cfg.Protocols) {
		p := cfg.Protocols[id]
		code, spawn, err := cfg.protocolRequirements(p)
		if err != nil {
			return nil, err
		}
		items = append(items, object{"id": id, "autonomy": p.Autonomy, "entry": p.Entry, "requiresCode": code, "requiresWorkspace": code, "supportsChildren": spawn, "supportsPreplannedChildren": p.integrationGate() != "", "nodes": p.summary()})
	}
	return object{"scope": r, "protocols": items}, nil
}

// Discovery describes the published release even when an execution asset is offline.
func (c candidate) protocolRequirements(p Protocol) (code, spawn bool, err error) {
	for _, n := range p.Nodes {
		if n.Kind == "agent" {
			settings, err := ResolveSettings(c.Profiles[n.Profile.ID].Defaults, n.Override)
			if err != nil {
				return false, false, err
			}
			code = code || settings.CanWriteCode
			spawn = spawn || settings.CanSpawnChild
		}
		code = code || n.RunOn == "workspace"
	}
	return code, spawn, nil
}
