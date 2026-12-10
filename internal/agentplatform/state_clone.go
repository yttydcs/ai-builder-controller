package agentplatform

import (
	"encoding/json"
	"maps"
	"slices"
)

// cloneState produces an isolated copy of state for transactional mutation
// without JSON-marshaling high-volume append-only/immutable containers
// (session Events, EventHashes, Replays, and historical Commands).
func cloneState(original state) (state, error) {
	// Build a lightweight metadata shell without mutating original.
	shell := original
	shell.Replays = nil
	shell.Commands = nil
	shell.ResidentMessageChanges = nil

	if original.Sessions != nil {
		stripped := make(map[string]*sessionRecord, len(original.Sessions))
		for id, rec := range original.Sessions {
			if rec == nil {
				stripped[id] = nil
				continue
			}
			cp := *rec
			cp.Events = nil
			cp.EventHashes = nil
			stripped[id] = &cp
		}
		shell.Sessions = stripped
	}

	data, err := json.Marshal(shell)
	if err != nil {
		return state{}, err
	}
	var next state
	if err := json.Unmarshal(data, &next); err != nil {
		return state{}, err
	}

	// Re-attach high-volume fields with fast copy-on-write / structural copies.
	if original.Replays != nil {
		next.Replays = maps.Clone(original.Replays)
	}
	if original.ResidentMessageChanges != nil {
		next.ResidentMessageChanges = append([]residentMessageChange(nil), original.ResidentMessageChanges...)
	}
	if original.Commands != nil {
		cmds := make([]*commandRecord, len(original.Commands))
		for i, c := range original.Commands {
			cmds[i] = cloneCommandRecord(c)
		}
		next.Commands = cmds
	}
	if original.Sessions != nil && next.Sessions != nil {
		for id, origRec := range original.Sessions {
			nextRec := next.Sessions[id]
			if origRec == nil || nextRec == nil {
				continue
			}
			if origRec.Events != nil {
				// Full-slice expression forces copy-on-append while sharing
				// existing immutable events at zero allocation cost.
				nextRec.Events = slices.Clip(origRec.Events)
			} else {
				nextRec.Events = nil
			}
			if origRec.EventHashes != nil {
				nextRec.EventHashes = maps.Clone(origRec.EventHashes)
			} else {
				nextRec.EventHashes = nil
			}
			nextRec.eventsLazy = origRec.eventsLazy
			nextRec.lazyEventCount = origRec.lazyEventCount
			nextRec.lazyLastResultSeq = origRec.lazyLastResultSeq
		}
	}
	return next, nil
}

func cloneCommandRecord(src *commandRecord) *commandRecord {
	if src == nil {
		return nil
	}
	// Completed and retired commands are immutable historical records.
	if src.Retired && src.Result != nil {
		cp := *src
		r := *src.Result
		cp.Result = &r
		return &cp
	}
	cp := *src
	if src.Result != nil {
		r := *src.Result
		cp.Result = &r
	}
	if src.WorkspaceResult != nil {
		cp.WorkspaceResult = append(json.RawMessage(nil), src.WorkspaceResult...)
	}
	if src.GitCredentialCipher != nil {
		cp.GitCredentialCipher = append([]byte(nil), src.GitCredentialCipher...)
	}
	if src.GitCredentialsCipher != nil {
		cp.GitCredentialsCipher = append([]byte(nil), src.GitCredentialsCipher...)
	}
	if src.RuntimeTokenCipher != nil {
		cp.RuntimeTokenCipher = append([]byte(nil), src.RuntimeTokenCipher...)
	}
	if src.Command.Payload != nil {
		cp.Command.Payload = maps.Clone(src.Command.Payload)
	}
	return &cp
}
