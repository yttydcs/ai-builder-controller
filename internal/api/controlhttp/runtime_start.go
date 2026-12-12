package controlhttp

import (
	"context"
	"net/http"
	"strings"

	"github.com/ai-builder/controller/internal/api"
	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/control/sessions"
	"github.com/jackc/pgx/v5"
)

type delegatedStart struct {
	MachineID        string            `json:"machineId"`
	ProjectID        string            `json:"projectId"`
	WorkspaceID      string            `json:"workspaceId"`
	HarnessID        string            `json:"harnessId"`
	Cwd              string            `json:"cwd"`
	Title            string            `json:"title"`
	Prompt           string            `json:"prompt"`
	ModelID          string            `json:"modelId"`
	ConfigOptions    map[string]string `json:"configOptions"`
	Watch            *bool             `json:"watch"`
	Worktree         bool              `json:"worktree"`
	TaskKey          string            `json:"taskKey"`
	UncommittedPatch string            `json:"uncommittedPatch"`
}

func (h *Handler) runtimeStart(w http.ResponseWriter, r *http.Request, raw []byte) {
	actor, err := h.runtimeActor(r)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	var input delegatedStart
	if err := decode(raw, &input); err != nil {
		api.WriteError(w, err)
		return
	}
	if strings.TrimSpace(input.Prompt) == "" || len(input.Prompt) > 100000 || !contract.EntityID(input.HarnessID).Valid() || input.UncommittedPatch != "" {
		api.WriteError(w, invalid("Provide a harness and prompt of at most 100000 characters."))
		return
	}
	repo := h.Control.Sessions
	identity := actor.account.Principal.UserID
	if actor.source.ID != "" {
		identity = "runtime:" + actor.source.ID
	}
	var tx pgx.Tx
	out, err := h.mutation.Execute(r.Context(), r, identity, raw, h.now(), func(ctx context.Context, tr pgx.Tx) error {
		tx = tr
		if actor.secret == "" {
			return h.requireScope(ctx, tr, r, actor.account, Account, raw)
		}
		source, err := repo.RuntimeTx(ctx, tr, actor.secret, true)
		if err != nil {
			return err
		}
		if input.ProjectID != "" && input.ProjectID != source.ProjectID || source.DelegationDepth >= 4 || source.ResidentScope == "system" {
			return problem(403, "RUNTIME_SCOPE_DENIED", "This credential cannot delegate outside its execution scope.")
		}
		actor.source = source
		return nil
	}, func(ctx context.Context) (int, any, error) {
		source := actor.source
		user := actor.account.Principal.UserID
		if source.ID != "" {
			user = source.OwnerID
			input.ProjectID = source.ProjectID
			if input.MachineID == "" {
				input.MachineID = source.MachineID
			}
			if input.WorkspaceID == "" {
				input.WorkspaceID = source.WorkspaceID
			}
			if input.Cwd == "" {
				input.Cwd = source.Cwd
			}
		}
		machine, err := h.Control.Fleet.Machine(ctx, user, input.MachineID, h.now())
		if err != nil {
			return 0, nil, err
		}
		if !machine.Online {
			return 0, nil, problem(409, "MACHINE_OFFLINE", "The selected Node is offline.")
		}
		endpoint := ""
		if machine.AIBRuntime {
			endpoint = machine.ControllerURL
			if endpoint == "" {
				endpoint = h.security.publicOrigin
			}
			if endpoint == "" {
				return 0, nil, invalid("The Node must report controllerUrl before using the session runtime.")
			}
		}
		path := ""
		if input.Worktree {
			path = input.Cwd
		}
		start := sessions.Start{OwnerID: user, ProjectID: input.ProjectID, HarnessID: input.HarnessID, MachineID: machine.ID, WorkspaceID: input.WorkspaceID,
			ParentSessionID: source.ID, ExpectedWorktreePath: path, RuntimeEndpoint: endpoint,
			Target:      sessions.Instance{MachineID: machine.ID, InstanceID: machine.InstanceID},
			Details:     sessions.Details{Cwd: input.Cwd, Title: input.Title, ModelID: input.ModelID, ConfigOptions: input.ConfigOptions, Worktree: input.Worktree},
			OpenPayload: map[string]any{"cwd": input.Cwd, "harnessId": input.HarnessID, "projectId": input.ProjectID, "modelId": input.ModelID, "configOptions": input.ConfigOptions, "worktree": input.Worktree},
		}
		var value sessions.Session
		if actor.secret != "" {
			start.Details.DelegationDepth = source.DelegationDepth + 1
			value, err = h.Control.StartAutomation(ctx, start, h.now())
		} else {
			value, err = h.Control.StartSession(ctx, actor.account.Principal, start, h.now())
		}
		if err != nil {
			return 0, nil, err
		}
		entry, change, err := repo.EnqueueInboxTx(ctx, tx, value.ID, digest([]byte(identity+"\n"+r.Header.Get("Idempotency-Key"))), sessions.InboxEntry{Kind: "message", SenderUserID: user, Source: "delegation", Text: input.Prompt}, h.now())
		if err != nil {
			return 0, nil, err
		}
		h.changes(r.WithContext(ctx), change)
		watched := source.ID != "" && (input.Watch == nil || *input.Watch)
		if watched {
			err = repo.PutWatchTx(ctx, tx, value.ID, sessions.Watch{WatcherSessionID: source.ID, CreatedAt: h.now()})
			if err != nil {
				return 0, nil, err
			}
		}
		return 201, map[string]any{"session": value, "watching": watched, "envelopeId": entry.ID}, nil
	})
	respond(w, out.Status, out.Body, err)
}
