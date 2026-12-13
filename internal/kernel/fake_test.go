package kernel

import (
	"context"
	_ "embed"
	"encoding/json"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

//go:embed protocol/instances.json
var instances []byte
var project = ScopeRef{"project", "p"}
var user = Actor{UserID: "owner", Via: "dashboard"}
var at = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

func check(t *testing.T, e error) {
	t.Helper()
	if e != nil {
		t.Fatal(e)
	}
}

func fixture(t *testing.T) ChangeSet {
	t.Helper()
	var ch ChangeSet
	check(t, Decode(instances, &ch))
	return ch
}

type fake struct{}

func (fake) AuthorizeTx(context.Context, pgx.Tx, Actor, ScopeRef, string) error { return nil }

func (fake) AuthorizeEventTx(context.Context, pgx.Tx, Case, AppendEvent) error { return nil }

func (fake) CheckProfileTx(context.Context, pgx.Tx, Actor, ScopeRef, Settings) error { return nil }

func (fake) ResourceTx(_ context.Context, _ pgx.Tx, _ Actor, _ ScopeRef, k string) (string, error) {
	return k, nil
}

func (fake) ScriptTx(_ context.Context, _ pgx.Tx, _ Actor, _ ScopeRef, r Ref, _ []string) (ScriptInfo, error) {
	if r.ID == "load" {
		return ScriptInfo{Purpose: "scoped_write"}, nil
	}
	return ScriptInfo{Purpose: "read_only"}, nil
}

func (fake) WorkspaceTx(context.Context, pgx.Tx, Actor, ScopeRef, string) (string, error) {
	return "repo", nil
}

func (fake) RegularBlob(context.Context, pgx.Tx, Actor, ScopeRef, RepoImport) ([]byte, error) {
	return nil, bad("no blob")
}

func (fake) ActivateTx(context.Context, pgx.Tx, Actor, ScopeRef, map[string]json.RawMessage) error {
	return nil
}

func (fake) ValidateRouteTx(context.Context, pgx.Tx, Actor, ScopeRef, json.RawMessage, map[string]int64) error {
	return nil
}

func (fake) HistoryTx(ctx context.Context, tx pgx.Tx, _ Actor, _ ScopeRef, _ History, _ int) ([]Trigger, error) {
	var mode string
	if e := tx.QueryRow(ctx, "show transaction_read_only").Scan(&mode); e != nil {
		return nil, e
	}
	if mode != "on" {
		return nil, conflict("expected read only")
	}
	return []Trigger{{EventID: "1", EventType: "incident", SourceID: "source", RecordedAt: at}}, nil
}

func (fake) Match(json.RawMessage, Trigger) ([]Match, error) {
	return []Match{{"target", "incident-auto/v1", "key", 1, 10}}, nil
}

func (fake) Candidates(context.Context, PlacementQuery) ([]MachineCandidate, error) {
	return []MachineCandidate{{CandidateIdentity: CandidateIdentity{"m", "i", 1}, Online: true, Workspace: true, Runner: true, Capacity: 8, CaseExecutionVersion: 1, Harnesses: []string{"fixture"}}}, nil
}

func (fake) ReserveTx(_ context.Context, _ pgx.Tx, m CandidateIdentity, r ExecutionRef) (MachineReservation, error) {
	return MachineReservation{r.ExternalID, m.MachineID, m.InstanceID, 1}, nil
}

func (fake) ReleaseTx(context.Context, pgx.Tx, MachineReservation) error { return nil }

func (fake) SelectTx(_ context.Context, _ pgx.Tx, _ MachineReservation, p []Preference) (AccountSelection, error) {
	return AccountSelection{"account", p[0], 1}, nil
}

func (fake) BindTx(context.Context, pgx.Tx, AccountSelection, ExecutionRef) (BindingRef, error) {
	return BindingRef{"binding", 1, true}, nil
}

func (fake) OpenTx(_ context.Context, _ pgx.Tx, d AgentDispatch) (ExecutionBinding, error) {
	return ExecutionBinding{d.ExecutionRef, "open"}, nil
}

func (fake) Retire(context.Context, ExecutionRef) error { return nil }

func (fake) EnqueueTx(_ context.Context, _ pgx.Tx, d ExecDispatch) (ExecutionBinding, error) {
	return ExecutionBinding{d.ExecutionRef, d.Script.ID}, nil
}

func (fake) Result(_ context.Context, b ExecutionBinding) (ScriptObservation, error) {
	return ScriptObservation{Done: true, Exit: &ScriptExit{b.CommandID, 1, b.ExternalID, 0}}, nil
}

func (fake) Cancel(context.Context, ExecutionRef) error { return nil }

type fakeGit struct{}

func (fakeGit) EnqueueTx(_ context.Context, _ pgx.Tx, d GitDispatch) (ExecutionBinding, error) {
	return ExecutionBinding{d.ExecutionRef, "merge"}, nil
}

func (fakeGit) Result(context.Context, ExecutionBinding) (GitObservation, error) {
	return GitObservation{Done: true, Head: merged}, nil
}

const base = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
const candidateHead = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
const merged = "cccccccccccccccccccccccccccccccccccccccc"

func fakeStore() *Store {
	f := fake{}
	return &Store{Access: f, Assets: f, Routes: f, Fleet: f, Accounts: f, Sessions: f, Scripts: f, Git: fakeGit{}, Clock: func() time.Time { return at }}
}
