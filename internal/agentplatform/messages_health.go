package agentplatform

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type healthEvent struct {
	scope, project, owner               string
	kind, ref, eventType, severity      string
	subjectKind, subjectID, dedup, root string
	hop                                 int
	scopes                              []string
	details                             map[string]any
}

func (e healthEvent) causedBy(rec *sessionRecord) healthEvent {
	if rec != nil {
		e.root, e.hop = rec.AutoRootEventID, sessionMessageHop(rec)
		e.scopes = slices.Clone(sessionAutomationScopes(rec))
	}
	return e
}

func (d *messageStore) observesHealth(e healthEvent) bool {
	return d.hasScopedConsumer(e.scope, e.kind, e.ref, e.project, e.owner, e.eventType)
}

func (s *Server) emitHealthTx(ctx context.Context, tx pgx.Tx, e healthEvent) error {
	if !s.messages.observesHealth(e) {
		return nil
	}
	now := s.now().UTC()
	source, err := ensureAssetMessageSource(ctx, tx, e.scope, e.project, e.owner, e.kind, e.ref, e.kind, "lifecycle", now)
	if err != nil {
		return err
	}
	payload, err := json.Marshal(e.details)
	if err != nil {
		return err
	}
	scriptRef := ""
	if e.subjectKind == "script" {
		scriptRef = e.subjectID
	}
	_, _, err = s.emitEventTx(ctx, tx, source, eventEmitInput{
		EventType: e.eventType, Severity: e.severity, Summary: e.eventType + " · " + e.subjectID,
		Payload: payload, DedupKey: e.dedup, subjectKind: e.subjectKind, subjectID: e.subjectID,
		routeSourceKind: e.kind, routeSourceRef: e.ref, allowedScopes: e.scopes,
		routeScriptRef: scriptRef,
	}, e.hop, e.root, now)
	return err
}

func (s *Server) emitHealth(e healthEvent) {
	if !s.messages.observesHealth(e) {
		return
	}
	d := s.messages
	d.healthMu.Lock()
	if len(d.healthEvents) >= 1024 {
		d.healthMu.Unlock()
		slog.Warn("Health event queue is full", "eventType", e.eventType)
		return
	}
	d.healthEvents = append(d.healthEvents, e)
	d.healthMu.Unlock()
	s.markSessionOutboxDirty()
	d.signalOutbox()
}

func (s *Server) flushHealthEvents(ctx context.Context) {
	d := s.messages
	d.healthMu.Lock()
	events := d.healthEvents
	d.healthEvents = nil
	d.healthMu.Unlock()
	for _, e := range events {
		if !d.observesHealth(e) {
			continue
		}
		if e.dedup == "" {
			// Keep the same dedup key if the first commit's outcome is unknown.
			var err error
			e.dedup, err = newID("health_")
			if err != nil {
				slog.Warn("Could not identify health event", "eventType", e.eventType)
				continue
			}
		}
		err := retryHealthWrite(ctx, func(job context.Context) error {
			return pgx.BeginFunc(job, d.pg, func(tx pgx.Tx) error { return s.emitHealthTx(job, tx, e) })
		})
		if err != nil {
			slog.Warn("Could not persist health event", "eventType", e.eventType, "subjectId", e.subjectID)
			continue
		}
		d.signal()
		d.signalBulk()
	}
}

func retryHealthWrite(ctx context.Context, write func(context.Context) error) error {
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

func (s *Server) systemHealth(eventType, kind, id, dedup string) {
	s.emitHealth(healthEvent{scope: "system", kind: "system_health", ref: "platform", eventType: eventType,
		severity: "error", subjectKind: kind, subjectID: id, dedup: dedup})
}

func (s *Server) projectHealth(project, eventType, severity, kind, id, dedup string) {
	s.emitHealth(healthEvent{scope: "project", project: project, kind: "project_health", ref: project,
		eventType: eventType, severity: severity, subjectKind: kind, subjectID: id, dedup: dedup})
}

func (s *Server) machineHealth(m Machine, eventType, severity, cause string) {
	e := healthEvent{scope: "personal", owner: m.OwnerID, kind: "machine", ref: m.ID, eventType: eventType,
		severity: severity, subjectKind: "machine", subjectID: m.ID, dedup: cause}
	s.emitHealth(e)
	e.scope, e.owner = "system", ""
	s.emitHealth(e)
}

func (s *Server) deviceHealth(owner, id, eventType string, cause healthEvent) {
	s.emitHealth(healthEvent{scope: "personal", owner: owner, kind: "device", ref: id, eventType: eventType,
		severity: "error", subjectKind: "device", subjectID: id, root: cause.root, hop: cause.hop, scopes: cause.scopes})
}

func (s *Server) machineRecovered(before, after Machine) {
	if after.Kind == "kubernetes_cluster" || before.LastSeen.IsZero() ||
		!s.messages.hasScopedConsumer("personal", "machine", after.ID, "", after.OwnerID, "machine.online") &&
			!s.messages.hasScopedConsumer("system", "machine", after.ID, "", "", "machine.online") &&
			!s.messages.hasScopedConsumer("personal", "machine", after.ID, "", after.OwnerID, "machine.offline") &&
			!s.messages.hasScopedConsumer("system", "machine", after.ID, "", "", "machine.offline") {
		return
	}
	if !machineOnline(before, after.LastSeen) && before.Online {
		s.machineHealth(before, "machine.offline", "error", "offline:"+before.LastSeen.Format(time.RFC3339Nano))
	}
	if !before.Online || !machineOnline(before, after.LastSeen) {
		s.machineHealth(after, "machine.online", "warning", "online:"+after.LastSeen.Format(time.RFC3339Nano))
	}
}

func (d *messageStore) observesMachine(m Machine, eventType string) bool {
	return d.hasScopedConsumer("personal", "machine", m.ID, "", m.OwnerID, eventType) ||
		d.hasScopedConsumer("system", "machine", m.ID, "", "", eventType)
}
