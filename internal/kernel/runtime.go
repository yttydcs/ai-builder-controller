package kernel

import (
	"context"
	"slices"

	"github.com/jackc/pgx/v5"
)

// RuntimeAccessTx checks the lease and the frozen profile ceiling. App also
// checks the live module ACL for the concrete object in this transaction.
func (s *Store) RuntimeAccessTx(ctx context.Context, tx pgx.Tx, a Actor, module string, write bool, script *Ref) error {
	if !a.Runtime || a.Execution == nil {
		return forbidden()
	}
	r := *a.Execution
	if e := s.AuthorizeTx(ctx, tx, a, a.Scope, "write"); e != nil {
		return e
	}
	c, e := Load(ctx, tx, r.CaseID, true)
	if e != nil {
		return e
	}
	if c.Scope != a.Scope || c.RunAs != a.UserID || c.Execution == nil || *c.Execution != r || !c.Dispatched || !s.now().Before(*c.LeaseUntil) {
		return stale()
	}
	settings := c.Snapshot.Profiles[c.NodeID]
	switch module {
	case "scripts":
		if script != nil && slices.Contains(settings.AllowedScripts, *script) {
			return nil
		}
	case "children":
		if settings.CanSpawnChild && !c.Frozen {
			return nil
		}
	default:
		capability := map[string]string{"messages": "messaging", "memory": "knowledge", "tables": "tables", "files": "storage"}[module]
		level := access(settings.Capabilities[capability])
		if capability != "" && (level == 2 || level == 1 && !write) {
			return nil
		}
	}
	return forbidden()
}
