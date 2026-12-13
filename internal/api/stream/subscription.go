package stream

import (
	"context"
	"errors"
	"time"

	"github.com/ai-builder/controller/internal/contract"
)

type subscription struct {
	client    *client
	ctx       context.Context
	cancel    context.CancelFunc
	id        string
	viewToken string
	after     int64
	wake      chan struct{}
	high      int64 // guarded by Hub.mu
}

type sessionEvents struct {
	Type      string           `json:"type"`
	SessionID string           `json:"sessionId"`
	Events    []contract.Event `json:"events"`
	HasMore   bool             `json:"hasMore"`
}

type sessionError struct {
	Type      string             `json:"type"`
	SessionID string             `json:"sessionId"`
	Status    int                `json:"status"`
	Code      contract.ErrorCode `json:"code"`
	Message   string             `json:"message"`
}

func streamProblem(err error) *contract.Problem {
	var p *contract.Problem
	if errors.As(err, &p) {
		return p
	}
	return &contract.Problem{Status: 503, Code: "EVENT_HISTORY_UNAVAILABLE", Message: "Could not load session history."}
}

func (s *subscription) run() {
	initial := true
	var expires *time.Time
	for {
		page, err := s.client.hub.reader.ReadEvents(s.ctx, s.client.actor, s.id, s.viewToken, s.after, pageSize)
		if err != nil {
			if s.ctx.Err() != nil {
				return
			}
			p := streamProblem(err)
			if p.Status == 401 || !initial && (p.Status == 403 || p.Status == 404 || p.Status == 410) {
				s.client.stop()
			} else {
				s.client.enqueue(outbound{sub: s, body: sessionError{"session_error", s.id, p.Status, p.Code, p.Message}})
			}
			return
		}
		if s.ctx.Err() != nil {
			return
		}
		expires = page.AuthorizationExpiresAt
		more := page.NextSequence < page.HighWater
		if initial || len(page.Events) > 0 {
			if page.Events == nil {
				page.Events = []contract.Event{}
			}
			if !s.client.enqueue(outbound{sub: s, body: sessionEvents{"session_events", s.id, page.Events, more}}) {
				return
			}
		}
		initial = false
		s.after = page.NextSequence
		if more {
			continue
		}
		s.client.hub.mu.Lock()
		high := s.high
		s.client.hub.mu.Unlock()
		// A snapshot share can have an immutable upper bound below high. Wait
		// for the next wake after one authorized read of that publication.
		if high > s.after && page.HighWater == s.after {
			select {
			case <-s.wake:
				continue
			default:
			}
		}
		if !s.wait(expires) {
			return
		}
	}
}

func (s *subscription) wait(expires *time.Time) bool {
	var expiry <-chan time.Time
	if expires != nil {
		timer := time.NewTimer(time.Until(*expires))
		defer timer.Stop()
		expiry = timer.C
	}
	select {
	case <-s.ctx.Done():
		return false
	case <-s.wake:
		return true
	case <-expiry:
		s.client.stop()
		return false
	}
}

func (c *client) runOverview() {
	for {
		select {
		case <-c.ctx.Done():
			return
		case <-c.overviewWake:
		}
		c.hub.mu.Lock()
		changes := make(contract.CommittedChanges, 0, len(c.overviewPending))
		for _, v := range c.overviewPending {
			changes = append(changes, v)
		}
		clear(c.overviewPending)
		c.hub.mu.Unlock()
		visible, err := c.hub.reader.ReadOverview(c.ctx, c.actor, changes)
		if err != nil {
			var p *contract.Problem
			if errors.As(err, &p) && (p.Status == 401 || p.Status == 403) {
				c.stop()
				return
			}
			continue
		}
		if visible.Machines || visible.Sessions || len(visible.Hints) > 0 {
			c.enqueue(outbound{overview: true, body: struct {
				Type string `json:"type"`
				Overview
			}{"overview_changed", visible}})
		}
	}
}
