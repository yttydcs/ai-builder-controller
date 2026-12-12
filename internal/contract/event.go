package contract

import "time"

type IncomingEvent struct {
	EventID   string         `json:"eventId"`
	Type      string         `json:"type"`
	Text      string         `json:"text,omitempty"`
	Data      map[string]any `json:"data,omitempty"`
	CreatedAt string         `json:"createdAt,omitempty"`
}

type Event struct {
	IncomingEvent
	Sequence  int64  `json:"sequence"`
	SessionID string `json:"sessionId"`
}

type EventPage struct {
	Events                 []Event    `json:"events"`
	NextSequence           int64      `json:"nextSequence"`
	HighWater              int64      `json:"-"`
	AuthorizationExpiresAt *time.Time `json:"-"`
}
