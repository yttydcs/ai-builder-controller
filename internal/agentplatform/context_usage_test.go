package agentplatform

import (
	"testing"
	"time"
)

func TestContextUsageProjection(t *testing.T) {
	f, machine, node, id, _ := m2Root(t, 4)
	path := "/api/v1/sessions/" + id
	eventsPath := "/api/v1/machines/" + machine + "/sessions/" + id + "/events"
	record := f.server.store.state.Sessions[id]
	eventCount := len(record.Events)
	hashCount := len(record.EventHashes)

	f.advance(time.Second)
	now := f.now()
	f.server.store.mu.Lock()
	changed := f.server.runtimeChangeChannel()
	f.server.store.mu.Unlock()
	f.event(machine, node, id, "usage-one", "context_usage", map[string]any{
		"usedTokens": 42, "contextWindow": 100, "inputTokens": 30, "cachedTokens": 10, "outputTokens": 12, "totalTokens": 42,
	})
	select {
	case <-changed:
	default:
		t.Fatal("context usage did not notify subscribers")
	}
	record = f.server.store.state.Sessions[id]
	want := SessionContextUsage{UsedTokens: 42, ContextWindow: 100, InputTokens: 30, CachedTokens: 10, OutputTokens: 12, TotalTokens: 42, UpdatedAt: now}
	if got := record.Session.ContextUsage; got == nil || *got != want || record.Session.UpdatedAt != now {
		t.Fatalf("first projection = %+v, session updated at %v, want %+v", got, record.Session.UpdatedAt, want)
	}
	if len(record.Events) != eventCount || len(record.EventHashes) != hashCount {
		t.Fatal("context usage grew the transcript or event hashes")
	}
	snapshot := projectSessionView(record.Session, &SharedSessionAccess{ContentMode: "snapshot"}, record.Events)
	if snapshot.ContextUsage != nil {
		t.Fatal("live context usage appeared in a frozen share")
	}

	f.advance(time.Second)
	now = f.now()
	code, value := f.request("POST", eventsPath, node, "", map[string]any{"events": []IncomingEvent{
		{EventID: "usage-two", Type: "context_usage", Data: map[string]any{"usedTokens": 58}},
		{EventID: "next-reply", Type: "assistant_message", Text: "Reply"},
	}})
	expect(t, code, 200, value)
	f.restart()
	code, value = f.request("GET", path, ownerToken, "", nil)
	expect(t, code, 200, value)
	usage := value["contextUsage"].(map[string]any)
	if usage["usedTokens"] != float64(58) || usage["contextWindow"] != float64(100) || usage["inputTokens"] != nil ||
		usage["updatedAt"] != now.Format(time.RFC3339Nano) || value["lastResultSequence"] != float64(eventCount+1) {
		t.Fatal(value)
	}

	f.event(machine, node, id, "usage-three", "context_usage", map[string]any{"usedTokens": 60, "contextWindow": 0})
	if got := f.server.store.state.Sessions[id].Session.ContextUsage; got.UsedTokens != 60 || got.ContextWindow != 0 {
		t.Fatalf("explicit zero window did not replace the old value: %+v", got)
	}
}

func TestContextUsageValidation(t *testing.T) {
	f, machine, node, id, _ := m2Root(t, 4)
	path := "/api/v1/machines/" + machine + "/sessions/" + id + "/events"
	for _, data := range []string{
		`{"usedTokens":0,"contextWindow":0,"inputTokens":1}`,
		`{"usedTokens":1,"cachedTokens":-1}`,
		`{"usedTokens":1,"outputTokens":2.5}`,
		`{"usedTokens":1,"inputTokens":"2"}`,
		`{"usedTokens":1,"contextWindow":null}`,
		`{"usedTokens":9223372036854775808}`,
	} {
		code, value := f.raw("POST", path, node, "", []byte(`{"events":[{"eventId":"invalid-usage","type":"context_usage","data":`+data+`}]}`))
		expect(t, code, 400, value)
	}
	if f.server.store.state.Sessions[id].Session.ContextUsage != nil {
		t.Fatal("invalid events changed the projection")
	}
	f.event(machine, node, id, "window-only", "context_usage", map[string]any{"contextWindow": 100})
	if got := f.server.store.state.Sessions[id].Session.ContextUsage; got == nil || got.UsedTokens != 0 || got.ContextWindow != 100 {
		t.Fatalf("window-only projection = %+v", got)
	}
	f.event(machine, node, id, "exact-count", "context_usage", map[string]any{"usedTokens": int64(1<<63 - 1)})
	if got := f.server.store.state.Sessions[id].Session.ContextUsage; got.UsedTokens != 1<<63-1 {
		t.Fatalf("large integer lost precision: %+v", got)
	}
}
