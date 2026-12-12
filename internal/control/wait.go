package control

import (
	"context"
	"time"

	"github.com/ai-builder/controller/internal/control/fleet"
	"github.com/ai-builder/controller/internal/control/sessions"
)

// WaitCommands registers before reading the queue, so committed commands
// between the first read and the wait cannot strand a responding Node.
func (s *Service) WaitCommands(ctx context.Context, node fleet.Node, limit int) ([]sessions.Command, error) {
	key := WakeKey{Kind: "machine", ID: node.MachineID}
	for {
		wake, release := s.Runtime.Watch(key)
		commands, err := s.PendingCommands(ctx, node, limit, s.now())
		if err != nil || len(commands) != 0 {
			release()
			return commands, err
		}
		select {
		case <-ctx.Done():
			release()
			return nil, ctx.Err()
		case <-wake:
			release()
		}
	}
}

func (s *Service) WaitOperation(ctx context.Context, owner, id string) (sessions.Operation, error) {
	key := WakeKey{Kind: "operation", ID: id}
	for {
		wake, release := s.Runtime.Watch(key)
		operation, err := s.Sessions.Operation(ctx, owner, id)
		if err != nil || operation.Status != "pending" {
			release()
			return operation, err
		}
		until := operation.ExpiresAt.Sub(s.now())
		if until <= 0 {
			release()
			return s.expireOperation(ctx, owner, id, operation.ExpiresAt)
		}
		timer := time.NewTimer(until)
		select {
		case <-ctx.Done():
			timer.Stop()
			release()
			return sessions.Operation{}, ctx.Err()
		case <-wake:
			timer.Stop()
			release()
		case <-timer.C:
			release()
			return s.expireOperation(ctx, owner, id, operation.ExpiresAt)
		}
	}
}

func (s *Service) expireOperation(ctx context.Context, owner, id string, at time.Time) (sessions.Operation, error) {
	changes, err := s.Sessions.ExpireOperation(ctx, owner, id, at)
	if err != nil {
		return sessions.Operation{}, err
	}
	s.Publish(changes)
	return s.Sessions.Operation(ctx, owner, id)
}
