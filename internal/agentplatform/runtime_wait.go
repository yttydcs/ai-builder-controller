package agentplatform

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"time"
)

// All access to the generation channel is under store.mu. Each committed
// transaction wakes readers, which re-check state and authorization without
// holding a lock while waiting. Nothing is persisted for HTTP waiters.
func (s *Server) runtimeChangeChannel() <-chan struct{} {
	if s.runtimeChanged == nil {
		s.runtimeChanged = make(chan struct{})
	}
	return s.runtimeChanged
}
func (s *Server) notifyRuntimeChanged() {
	if s.runtimeChanged != nil {
		close(s.runtimeChanged)
		s.runtimeChanged = nil
	}
	if s.messages != nil && s.messages.outboxDirty.Load() {
		s.messages.signalOutbox()
	}
}
func (s *Server) saveRuntimeState(next state) error {
	encoded, err := json.Marshal(next)
	if err != nil {
		return err
	}
	if len(encoded) > 60<<20 {
		return errStateLimit
	}
	if err := s.store.save(next, encoded); err != nil {
		return err
	}
	s.notifyRuntimeChanged()
	s.notifyDevicePermissions()
	return nil
}

func (s *Server) runtimeWaitHTTP(w http.ResponseWriter, r *http.Request) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		writeError(w, invalid("Unable to read wait request."))
		return
	}
	var input struct {
		TimeoutMS *int `json:"timeoutMs,omitempty"`
	}
	if err := decodeBody(raw, &input); err != nil {
		writeError(w, err)
		return
	}
	timeout := 20000
	if input.TimeoutMS != nil {
		timeout = *input.TimeoutMS
	}
	if timeout < 0 || timeout > 60000 {
		writeError(w, invalid("timeoutMs must be between 0 and 60000."))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), time.Duration(timeout)*time.Millisecond)
	defer cancel()
	for {
		s.store.mu.Lock()
		st := &s.store.state
		err := s.authorize(st, r, "runtime")
		if err == nil {
			err = s.authorizeRuntimeRequest(st, r)
		}
		if err != nil {
			s.store.mu.Unlock()
			writeError(w, err)
			return
		}
		target := st.Sessions[r.PathValue("id")]
		share, err := s.sessionRequestShare(st, r, target.Session)
		if err != nil {
			s.store.mu.Unlock()
			writeError(w, err)
			return
		}
		visible := sharedSessionRecord(target, share)
		busy := (share == nil || share.Share.ContentMode == "live") && (visible.Session.Status == "opening" || visible.Session.Status == "running")
		timedOut := ctx.Err() != nil && busy
		if !busy || ctx.Err() != nil {
			result := map[string]any{"session": s.sessionViewFor(st, target, share, nil), "timedOut": timedOut, "pendingPermissions": visible.PendingPermissions}
			// Encode the snapshot while locked; maps must not escape to a writer
			// concurrently with another transaction.
			writeJSON(w, 200, result)
			s.store.mu.Unlock()
			return
		}
		changed := s.runtimeChangeChannel()
		s.store.mu.Unlock()
		select {
		case <-changed:
		case <-ctx.Done():
		}
	}
}

func (s *Server) runtimeTargetsHTTP(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	inspectionID := ""
	for {
		s.store.mu.Lock()
		st := &s.store.state
		err := s.authorize(st, r, "runtime")
		project := ""
		if err == nil {
			err = s.authorizeRuntimeRequest(st, r)
		}
		if err == nil {
			project, err = runtimeProject(st, r, r.URL.Query().Get("projectId"))
		}
		if err != nil {
			s.store.mu.Unlock()
			writeError(w, err)
			return
		}
		targets := s.runtimeTargets(st, r, project)
		if machine := r.URL.Query().Get("machineId"); machine != "" {
			filtered := []runtimeTarget{}
			for _, t := range targets {
				if t.MachineID == machine {
					filtered = append(filtered, t)
				}
			}
			targets = filtered
		}
		result := map[string]any{"targets": targets}
		harness := r.URL.Query().Get("inspectHarnessId")
		if harness == "" {
			writeJSON(w, 200, result)
			s.store.mu.Unlock()
			return
		}
		var target *runtimeTarget
		// Prefer the caller's machine, then another capable machine in scope.
		for i := range targets {
			if !targetHasHarness(targets[i], harness) {
				continue
			}
			if target == nil {
				target = &targets[i]
			}
			if source := runtimeSource(st, r); source != nil && source.Session.MachineID == targets[i].MachineID {
				target = &targets[i]
				break
			}
		}
		if target == nil {
			s.store.mu.Unlock()
			writeError(w, &apiError{status: 422, code: "HARNESS_UNAVAILABLE", message: "No scoped online target has the requested Harness.", details: map[string]any{"availableTargets": targets}})
			return
		}
		if inspectionID == "" {
			for _, id := range sortedKeys(st.Operations) {
				op := st.Operations[id]
				o := op.Operation
				if op.OwnerID == actor(r).UserID && op.CatalogModelID == "" && op.CatalogSessionID == "" && o.MachineID == target.MachineID && o.HarnessID == harness && o.ProjectID == project && op.Cwd == target.Cwd && o.Kind == "catalog" && s.now().Before(o.ExpiresAt) && (o.Status == "succeeded" || o.Status == "pending") {
					if o.Status == "succeeded" && o.Result != nil && o.Result.Catalog != nil {
						record := st.CatalogRecords[catalogKey(o.MachineID, o.HarnessID)]
						if record != nil && !record.Invalidated && o.Result.Catalog.State == "ready" && o.Result.Catalog.Revision == record.Revision {
							inspectionID = id
							break
						}
						continue
					}
					for _, worker := range st.Machines {
						if lease := worker.CatalogProbeLease; lease != nil && lease.InspectionID == id {
							inspectionID = id
							break
						}
					}
					for _, c := range st.Commands {
						execMachine := st.Machines[c.Command.MachineID]
						if c.Command.ID == id && execMachine != nil && c.InstanceID == execMachine.Machine.InstanceID && !c.Retired {
							inspectionID = id
							break
						}
					}
					if inspectionID != "" {
						break
					}
				}
			}
			if inspectionID == "" {
				next, cloneErr := cloneState(*st)
				if cloneErr != nil {
					s.store.mu.Unlock()
					writeError(w, cloneErr)
					return
				}
				request := r.Clone(r.Context())
				request.SetPathValue("id", target.MachineID)
				request.SetPathValue("harnessId", harness)
				body, _ := json.Marshal(map[string]any{"kind": "catalog", "cwd": target.Cwd, "projectId": project, "refreshPolicy": "auto"})
				_, response, inspectErr := s.inspect(&next, request, body)
				if inspectErr == nil {
					inspectErr = s.saveRuntimeState(next)
				}
				if inspectErr != nil {
					s.store.mu.Unlock()
					writeError(w, inspectErr)
					return
				}
				inspectionID = response.(map[string]any)["operation"].(Operation).ID
				st = &s.store.state
			}
		}
		op := st.Operations[inspectionID]
		if op == nil || op.Operation.MachineID != target.MachineID || s.executionScope(st, actor(r).UserID, op.Operation.MachineID, project, op.Cwd, false) != nil {
			s.store.mu.Unlock()
			writeError(w, missing())
			return
		}
		if op.Operation.Status == "succeeded" && op.Operation.Result != nil {
			result["inspection"] = op.Operation.Result
			writeJSON(w, 200, result)
			s.store.mu.Unlock()
			return
		}
		if op.Operation.Status != "pending" {
			s.store.mu.Unlock()
			writeError(w, problem(422, "INSPECTION_FAILED", op.Operation.Error))
			return
		}
		if ctx.Err() != nil {
			s.store.mu.Unlock()
			writeError(w, problem(504, "INSPECTION_TIMEOUT", "Catalog inspection did not complete within 15 seconds; retry when the Node is responsive."))
			return
		}
		changed := s.runtimeChangeChannel()
		s.store.mu.Unlock()
		select {
		case <-changed:
		case <-ctx.Done():
		}
	}
}
