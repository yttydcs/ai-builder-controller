package control

import (
	"sync"

	"github.com/ai-builder/controller/internal/contract"
)

type WakeKey struct {
	Kind string
	ID   string
}

// Runtime holds one-shot waiters keyed by the entity being read.
type Runtime struct {
	mu      sync.Mutex
	waiters map[WakeKey]map[chan struct{}]struct{}
}

func NewRuntime() *Runtime { return &Runtime{waiters: map[WakeKey]map[chan struct{}]struct{}{}} }

func (r *Runtime) Watch(key WakeKey) (<-chan struct{}, func()) {
	ch := make(chan struct{})
	r.mu.Lock()
	if r.waiters[key] == nil {
		r.waiters[key] = map[chan struct{}]struct{}{}
	}
	r.waiters[key][ch] = struct{}{}
	r.mu.Unlock()
	return ch, func() {
		r.mu.Lock()
		delete(r.waiters[key], ch)
		if len(r.waiters[key]) == 0 {
			delete(r.waiters, key)
		}
		r.mu.Unlock()
	}
}

func (r *Runtime) Publish(changes contract.CommittedChanges) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, v := range changes {
		switch v.Kind {
		case "command", "operation", "resident", "workspace", "device_approval":
			r.signal(WakeKey{v.Kind, string(v.ID)})
		case "inspection", "sync_operation":
			r.signal(WakeKey{"operation", string(v.ID)})
		case "session", "session_events":
			r.signal(WakeKey{"session", string(v.ID)})
		}
		if v.MachineID != "" && (v.Kind == "command" || v.Kind == "machine") {
			r.signal(WakeKey{"machine", string(v.MachineID)})
		}
	}
}

func (r *Runtime) signal(k WakeKey) {
	for ch := range r.waiters[k] {
		close(ch)
	}
	delete(r.waiters, k)
}
