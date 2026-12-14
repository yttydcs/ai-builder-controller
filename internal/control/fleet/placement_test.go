package fleet

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/testkit"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func casePool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	ctx := t.Context()
	pool, err := pgxpool.New(ctx, testkit.Postgres(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	files, err := filepath.Glob("../schema/*.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range files {
		sql, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = pool.Exec(ctx, string(sql)); err != nil {
			t.Fatal(name, err)
		}
	}
	return pool
}

func TestCaseAccountPlacementPG(t *testing.T) {
	pool := casePool(t)
	ctx := t.Context()
	now := time.Now().UTC()
	block, err := aes.NewCipher(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	codec, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	r := New(pool, pool, codec)
	var nodes []Node
	for _, name := range []string{"first", "second"} {
		report := NodeReport{InstanceID: "instance_" + name, OS: "linux", Arch: "amd64", Version: "v1", Capacity: 1, Roots: []string{"/workspace"}, Harnesses: []Harness{{ID: "codex", Name: "Codex", Protocol: "codex-app-server", Available: true}}, AccountSync: true, AIBRuntime: true, CaseExecutionVersion: 1}
		ticket, err := r.IssueEnrollment(ctx, "owner", name, time.Hour, now)
		if err != nil {
			t.Fatal(err)
		}
		reg, err := r.Register(ctx, ticket.Token, name, report, now)
		if err != nil {
			t.Fatal(err)
		}
		nodes = append(nodes, Node{Instance{reg.MachineID, report.InstanceID}, reg.NodeToken})
	}
	n := nodes[0]
	if n.MachineID < nodes[1].MachineID {
		n = nodes[1]
	}
	q := PlacementQuery{Scope: "personal", RunAs: "owner", Kind: "agent", Harnesses: []string{"codex"}, Affinity: n.MachineID}
	rows, err := r.Candidates(ctx, q, now)
	if err != nil || len(rows) != 2 || rows[0].ID != n.MachineID {
		t.Fatal(rows, err)
	}
	if _, _, err = r.SetCaseLabels(ctx, "owner", n.MachineID, rows[0].MetadataVersion, []string{"gpu"}, now); err == nil {
		t.Fatal("non-admin label change")
	}
	if _, err = pool.Exec(ctx, `INSERT INTO aib_cp_users(id,email,is_site_admin,record,created_at,password_hash) VALUES('admin','admin@example.test',true,'{}',now(),'fixture')`); err != nil {
		t.Fatal(err)
	}
	if _, _, err = r.SetCaseLabels(ctx, "admin", n.MachineID, rows[0].MetadataVersion, []string{"gpu"}, now); err != nil {
		t.Fatal(err)
	}
	if _, err = r.Heartbeat(ctx, n.MachineID, n.Token, rows[0].NodeReport, now); err != nil {
		t.Fatal(err)
	}
	q.Labels = []string{"gpu", "os:linux"}
	rows, err = r.Candidates(ctx, q, now)
	if err != nil || len(rows) != 1 || rows[0].ID != n.MachineID {
		t.Fatal(rows, err)
	}
	winners := make(chan MachineReservation, 8)
	for i := range 8 {
		go func() {
			var p MachineReservation
			err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
				var e error
				p, e = r.ReserveTx(ctx, tx, q, n.Instance, ExecutionRef{fmt.Sprintf("case_%d", i), "work", 1, 1}, now)
				return e
			})
			var problem *contract.Problem
			if err != nil && (!errors.As(err, &problem) || problem.Code != "NO_CAPACITY") {
				t.Error(err)
			}
			winners <- p
		}()
	}
	count := 0
	var p MachineReservation
	for range 8 {
		if w := <-winners; w.ReservationID != "" {
			count++
			p = w
		}
	}
	if count != 1 {
		t.Fatal(count)
	}
	// Candidates must retain full eligible machines so kernel.Rank can distinguish
	// no_capacity from no_matching_project_location_or_machine.
	fullRows, err := r.Candidates(ctx, q, now)
	if err != nil || len(fullRows) != 1 || fullRows[0].ID != n.MachineID || fullRows[0].Used != 1 || fullRows[0].Capacity != 1 {
		t.Fatalf("expected full eligible candidate with Used==Capacity==1, got %+v err=%v", fullRows, err)
	}
	var id string
	request := AccountRequest{HarnessID: "codex", Purpose: "default", PoolID: "pool", ExpiresAt: now.Add(time.Minute), Selection: AccountSelection{AccountID: "acct", AccountVersion: 1, Vendor: "codex", PayloadHash: strings.Repeat("a", 64), Secret: []byte("fixture")}}
	err = pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		var err error
		id, _, err = r.BindTx(ctx, tx, p, request, now)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	check := func(want string) {
		t.Helper()
		err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
			status, err := r.CaseAccountStatusTx(ctx, tx, p, now)
			if status != want {
				t.Error(status, want)
			}
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	check("pending")
	_, _, err = r.AcknowledgeSync(ctx, n, SyncACK{CommandID: id, Version: 1, Outcome: CommandResult{OK: true}, Result: json.RawMessage(`{"action":"push","vendor":"codex","applied":true,"accountId":"acct","accountVersion":1}`)}, now)
	if err != nil {
		t.Fatal(err)
	}
	check("succeeded")
	err = pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		choices, _, err := r.CaseChoicesTx(ctx, tx, n.Instance, "codex", "m", "deep")
		if err != nil {
			return err
		}
		if choices.ModelID != "" {
			t.Error("stale catalog")
		}
		_, err = tx.Exec(ctx, `UPDATE aib_cp_catalog_records SET invalidated=false,record='{"snapshot":{"models":[{"id":"m","configOptions":[{"id":"reasoning_effort","options":[{"value":"deep"}]}]}]}}' WHERE machine_id=$1`, n.MachineID)
		if err != nil {
			return err
		}
		choices, _, err = r.CaseChoicesTx(ctx, tx, n.Instance, "codex", "m", "deep")
		if err == nil && choices.ConfigOptions["reasoning_effort"] != "deep" {
			t.Error("unresolved native effort")
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	err = pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		bad := p
		bad.LeaseEpoch++
		if r.ReleaseTx(ctx, tx, bad) == nil {
			t.Error("released wrong epoch")
		}
		if err := r.ReleaseTx(ctx, tx, p); err != nil {
			return err
		}
		again, err := r.ReserveTx(ctx, tx, q, n.Instance, ExecutionRef{"case_next", "work", 1, 1}, now)
		if err != nil {
			return err
		}
		for range 2 {
			op, changes, err := r.BindTx(ctx, tx, again, request, now)
			if err != nil {
				return err
			}
			if op != id || len(changes) != 0 {
				t.Error("unchanged binding pushed again")
			}
		}
		if _, _, err = r.CaseChoicesTx(ctx, tx, n.Instance, "codex", "m", "unsupported"); err == nil {
			t.Error("missing effort needs explicit error")
		}
		return r.ReleaseTx(ctx, tx, again)
	})
	if err != nil {
		t.Fatal(err)
	}
}
