package messaging

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type HealthEvent struct {
	Scope, Project, Owner               string
	Kind, Ref, EventType, Severity      string
	SubjectKind, SubjectID, Dedup, Root string
	Hop                                 int
	Scopes                              []string
	Details                             map[string]any
}

func (d *Store) ObservesHealth(e HealthEvent) bool {
	return d.HasScopedConsumer(e.Scope, e.Kind, e.Ref, e.Project, e.Owner, e.EventType)
}

func (s *Store) EmitHealthTx(ctx context.Context, tx pgx.Tx, e HealthEvent) error {
	if !s.ObservesHealth(e) {
		return nil
	}
	now := s.now().UTC()
	source, err := EnsureAssetMessageSource(ctx, tx, e.Scope, e.Project, e.Owner, e.Kind, e.Ref, e.Kind, "lifecycle", now)
	if err != nil {
		return err
	}
	payload, err := json.Marshal(e.Details)
	if err != nil {
		return err
	}
	scriptRef := ""
	if e.SubjectKind == "script" {
		scriptRef = e.SubjectID
	}
	_, _, err = s.EmitEventTx(ctx, tx, source, EventInput{
		EventType: e.EventType, Severity: e.Severity, Summary: e.EventType + " · " + e.SubjectID,
		Payload: payload, DedupKey: e.Dedup, SubjectKind: e.SubjectKind, SubjectID: e.SubjectID,
		routeSourceKind: e.Kind, routeSourceRef: e.Ref, AllowedScopes: e.Scopes,
		routeScriptRef: scriptRef,
	}, e.Hop, e.Root, now)
	return err
}

func (s *Store) EmitHealth(e HealthEvent) {
	if !s.ObservesHealth(e) {
		return
	}
	d := s
	d.healthMu.Lock()
	if len(d.HealthEvents) >= 1024 {
		d.healthMu.Unlock()
		slog.Warn("Health event queue is full", "eventType", e.EventType)
		return
	}
	d.HealthEvents = append(d.HealthEvents, e)
	d.healthMu.Unlock()
	s.OutboxDirty.Store(true)
	d.SignalOutbox()
}

func (s *Store) FlushHealthEvents(ctx context.Context) {
	d := s
	d.healthMu.Lock()
	events := d.HealthEvents
	d.HealthEvents = nil
	d.healthMu.Unlock()
	for _, e := range events {
		if !d.ObservesHealth(e) {
			continue
		}
		if e.Dedup == "" {
			// Keep the same dedup key if the first commit's outcome is unknown.
			var err error
			e.Dedup, err = newID("health_")
			if err != nil {
				slog.Warn("Could not identify health event", "eventType", e.EventType)
				continue
			}
		}
		err := RetryHealthWrite(ctx, func(job context.Context) error {
			return pgx.BeginFunc(job, d.Pool, func(tx pgx.Tx) error { return s.EmitHealthTx(job, tx, e) })
		})
		if err != nil {
			slog.Warn("Could not persist health event", "eventType", e.EventType, "subjectId", e.SubjectID)
			continue
		}
		d.Signal()
		d.SignalBulk()
	}
}

func RetryHealthWrite(ctx context.Context, write func(context.Context) error) error {
	for attempt := 0; ; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		job, cancel := context.WithTimeout(ctx, 3*time.Second)
		err := write(job)
		cancel()
		if err == nil || attempt == 2 || !temporaryHealthWriteError(err) {
			return err
		}
		timer := time.NewTimer(time.Duration(1<<attempt) * 50 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func temporaryHealthWriteError(err error) bool {
	var dbErr *pgconn.PgError
	if errors.As(err, &dbErr) {
		return strings.HasPrefix(dbErr.Code, "08") || strings.HasPrefix(dbErr.Code, "40") ||
			dbErr.Code == "53300" || dbErr.Code == "57P01" || dbErr.Code == "57P02" || dbErr.Code == "57P03"
	}
	var networkErr *net.OpError
	return pgconn.SafeToRetry(err) || errors.As(err, &networkErr) || errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
}

func (s *Store) SystemHealth(eventType, kind, id, dedup string) {
	s.EmitHealth(HealthEvent{Scope: "system", Kind: "system_health", Ref: "platform", EventType: eventType,
		Severity: "error", SubjectKind: kind, SubjectID: id, Dedup: dedup})
}

func (s *Store) ProjectHealth(project, eventType, severity, kind, id, dedup string) {
	s.EmitHealth(HealthEvent{Scope: "project", Project: project, Kind: "project_health", Ref: project,
		EventType: eventType, Severity: severity, SubjectKind: kind, SubjectID: id, Dedup: dedup})
}

func (s *Store) DeviceHealth(owner, id, eventType string, cause HealthEvent) {
	s.EmitHealth(HealthEvent{Scope: "personal", Owner: owner, Kind: "device", Ref: id, EventType: eventType,
		Severity: "error", SubjectKind: "device", SubjectID: id, Root: cause.Root, Hop: cause.Hop, Scopes: cause.Scopes})
}

func (d *Store) ObservesMachine(id, owner, eventType string) bool {
	return d.HasScopedConsumer("personal", "machine", id, "", owner, eventType) ||
		d.HasScopedConsumer("system", "machine", id, "", "", eventType)
}
