package scripts

import (
	"context"
	"net/url"
	"time"

	"github.com/ai-builder/controller/internal/contract"
	"github.com/jackc/pgx/v5"
)

type Activity func(ScriptRun, string, string, bool)

type Control struct {
	Seal            func([]byte) ([]byte, error)
	Unseal          func([]byte) ([]byte, error)
	SigningKey      string
	Decode          func([]byte, any) error
	Activity        Activity
	MemberSuspended func(ScriptCanceledRuns)
	DemandChanged   func()
	RunFinished     func()
}

type Actor struct {
	UserID                   string
	Scopes                   []string
	Write, Delete, Automated bool
	Origin                   Origin
	Access                   func(scope, owner, project string) (string, error)
	Edit                     func(ScriptDetail) bool
	MachineAllowed           func(ScriptDetail, string) bool
	FailureSource            func(context.Context, pgx.Tx, ScriptDetail) error
	Activity                 func(contract.ResourceActivity)
}

type Executor struct{ ID, Name, Instance string }

type Runtime struct {
	Authorized     func(ScriptRun) bool
	MachineAllowed func(ScriptDetail, string, string) bool
	ExecutorState  func(logical, worker, instance string) (lost, provenStopped bool)
	Pick           func(ScriptDetail, ScriptRun, bool) (logical, worker *Executor)
	Touch          func(string, time.Time)
	Failure        func(context.Context, pgx.Tx, ScriptRun, string, string) error
	Workspace      func(ScriptDetail, ScriptRun, string) (Workspace, bool)
	Endpoint       func(string) string
	GitCredentials func(project, machine string, payload map[string]any) error
}

type Workspace struct {
	Cwd          string
	LocationMode string
	RepoManifest any
}

type NodeCommand struct {
	ID, Type, MachineID string
	CreatedAt           time.Time
	Payload             map[string]any
}

type ReplayLedger interface {
	Lookup(context.Context, pgx.Tx, string, string, string, string, time.Time) (*string, error)
	Record(context.Context, pgx.Tx, string, string, string, string, string, time.Time) error
}

type Request struct {
	ID, RunID, Action string
	Query             url.Values
	Body              []byte
	CLI               bool
	IdempotencyKey    string
	ValidKey          bool
}
