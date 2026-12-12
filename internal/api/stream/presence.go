package stream

import (
	"slices"
	"sync"
	"time"
)

type PresenceViewer struct {
	Key           string    `json:"key"`
	UserID        string    `json:"userId,omitempty"`
	Name          string    `json:"name"`
	Role          string    `json:"role"`
	IsAnonymous   bool      `json:"isAnonymous,omitempty"`
	LastSeenAt    time.Time `json:"lastSeenAt"`
	FocusSequence int64     `json:"focusSequence,omitempty"`
}

type presenceTab struct{ viewer, tab string }

type Presence struct {
	mu        sync.Mutex
	sessions  map[string]map[presenceTab]PresenceViewer
	nextSweep time.Time
}

func (p *Presence) Update(session, tab string, v PresenceViewer, leave bool, through int64, now time.Time) []PresenceViewer {
	const ttl = 25 * time.Second
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.sessions == nil {
		p.sessions = make(map[string]map[presenceTab]PresenceViewer)
	}
	if !now.Before(p.nextSweep) {
		for id, tabs := range p.sessions {
			for key, v := range tabs {
				if !now.Before(v.LastSeenAt.Add(ttl)) {
					delete(tabs, key)
				}
			}
			if len(tabs) == 0 {
				delete(p.sessions, id)
			}
		}
		p.nextSweep = now.Add(ttl)
	}
	tabs := p.sessions[session]
	key := presenceTab{v.Key, tab}
	if leave {
		delete(tabs, key)
	} else {
		if tabs == nil {
			tabs = make(map[presenceTab]PresenceViewer)
			p.sessions[session] = tabs
		}
		v.LastSeenAt = now
		v.FocusSequence = min(v.FocusSequence, through)
		tabs[key] = v
	}
	latest := make(map[string]PresenceViewer)
	for key, current := range tabs {
		if !now.Before(current.LastSeenAt.Add(ttl)) {
			delete(tabs, key)
			continue
		}
		if current.FocusSequence > through {
			current.FocusSequence = 0
		}
		if previous, ok := latest[key.viewer]; !ok || current.LastSeenAt.After(previous.LastSeenAt) {
			latest[key.viewer] = current
		}
	}
	if len(tabs) == 0 {
		delete(p.sessions, session)
	}
	result := make([]PresenceViewer, 0, len(latest))
	for _, v := range latest {
		result = append(result, v)
	}
	slices.SortFunc(result, func(a, b PresenceViewer) int {
		if a.Key < b.Key {
			return -1
		}
		if a.Key > b.Key {
			return 1
		}
		return 0
	})
	return result
}
