package control_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ai-builder/controller/internal/api/stream"
	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/control/identity"
	"github.com/ai-builder/controller/internal/control/remote"
	"github.com/ai-builder/controller/internal/control/sessions"
	"github.com/coder/websocket"
)

type snapshotBarrier struct {
	stream.Reader
	entered chan struct{}
	release chan struct{}
	once    atomic.Bool
}

func (b *snapshotBarrier) ReadEvents(ctx context.Context, actor stream.Actor, id, viewToken string, after int64, limit int) (contract.EventPage, error) {
	out, err := b.Reader.ReadEvents(ctx, actor, id, viewToken, after, limit)
	if err == nil && id == "history" && !b.once.Swap(true) {
		close(b.entered)
		select {
		case <-ctx.Done():
			return contract.EventPage{}, ctx.Err()
		case <-b.release:
		}
	}
	return out, err
}

type wireFrame struct {
	Type      string
	SessionID string
	Events    []contract.Event
	HasMore   bool
	Machines  bool
	Sessions  bool
	Code      string
}

func TestControlPGWebSocketCatchupOverviewAndRevocation(t *testing.T) {
	pool := fresh(t)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	svc := controlFor(t, pool, remote.New(pool))
	owner, p, _ := account(t, svc.Identity, "stream-owner@example.test")
	project, err := svc.Identity.CreateProject(ctx, p, identity.ProjectConfig{Name: "shared"}, now)
	must(t, err)
	_, invite, err := svc.Identity.IssueInvitation(ctx, p, identity.Invitation{ProjectID: project.ID, Role: identity.Viewer}, now)
	must(t, err)
	user, err := svc.Identity.Register(ctx, identity.AccountInput{Email: "stream-viewer@example.test", Name: "Viewer", Password: password}, invite, now)
	must(t, err)
	_, cookie, err := svc.Identity.Login(ctx, user.Email, password, now, time.Now().Add(time.Hour))
	must(t, err)
	node := enroll(t, svc.Fleet, owner.ID, "stream", fleetReport("stream-instance"))
	startSession(t, pool, svc.Sessions, sessionNode(node), "history", owner.ID, project.ID)
	startSession(t, pool, svc.Sessions, sessionNode(node), "empty", owner.ID, project.ID)
	for _, id := range []string{"history", "empty"} {
		_, _, err := svc.Sessions.CreateShare(ctx, owner.ID, id, sessions.Share{Scope: "project", Audience: "all", Permission: "read", ContentMode: "live"}, now)
		must(t, err)
	}
	startSession(t, pool, svc.Sessions, sessionNode(node), "limited", owner.ID, project.ID)
	_, _, err = svc.Sessions.CreateShare(ctx, owner.ID, "limited", sessions.Share{Scope: "project", Audience: "all", Permission: "read", ContentMode: "live", MaxViews: 1}, now)
	must(t, err)
	view, err := svc.Sessions.OpenProjectShare(ctx, sessions.Viewer{UserID: user.ID}, "limited", now)
	must(t, err)
	for batch := 0; batch < 2; batch++ {
		events := make([]contract.IncomingEvent, 101)
		for i := range events {
			events[i] = contract.IncomingEvent{EventID: fmt.Sprintf("event-%03d", batch*101+i), Type: "assistant_delta", Text: "fixture"}
		}
		_, err = svc.AppendEvents(ctx, node, "history", sessions.Ingest{Events: events}, now)
		must(t, err)
	}
	b := &snapshotBarrier{Reader: svc, entered: make(chan struct{}), release: make(chan struct{})}
	var once sync.Once
	release := func() { once.Do(func() { close(b.release) }) }
	defer release()
	svc.Stream.Close()
	svc.Stream = stream.NewHub(b)
	defer svc.Stream.Close()
	h := svc.StreamHandler(func(_ *http.Request, origin string) bool { return origin == "https://dashboard.example.test" },
		func(r *http.Request) string {
			c, _ := r.Cookie("test_session")
			if c == nil {
				return ""
			}
			return c.Value
		})
	server := httptest.NewServer(h)
	defer server.Close()
	options := &websocket.DialOptions{HTTPHeader: http.Header{"Origin": {"https://untrusted.example.test"}, "Cookie": {"test_session=" + cookie}}}
	url := "ws" + strings.TrimPrefix(server.URL, "http")
	bad, resp, err := websocket.Dial(ctx, url, options)
	if bad != nil {
		bad.CloseNow()
	}
	if err == nil || resp == nil || resp.StatusCode != 403 {
		t.Fatalf("wrong-origin websocket response %#v %v", resp, err)
	}
	options.HTTPHeader.Set("Origin", "https://dashboard.example.test")
	socket, _, err := websocket.Dial(ctx, url, options)
	must(t, err)
	defer socket.CloseNow()
	frames := make(chan wireFrame, 32)
	ended := make(chan error, 1)
	go func() {
		for {
			_, data, err := socket.Read(ctx)
			if err != nil {
				ended <- err
				return
			}
			var frame wireFrame
			if err := json.Unmarshal(data, &frame); err != nil {
				ended <- err
				return
			}
			select {
			case frames <- frame:
			case <-ctx.Done():
				return
			}
		}
	}()
	read := func() wireFrame {
		t.Helper()
		select {
		case f := <-frames:
			return f
		case err := <-ended:
			t.Fatalf("stream stopped: %v", err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		return wireFrame{}
	}
	if f := read(); f.Type != "ready" {
		t.Fatalf("first frame %#v", f)
	}
	must(t, socket.Write(ctx, websocket.MessageText, []byte(`{"type":"subscribe","sessions":{"limited":0}}`)))
	if f := read(); f.Type != "session_error" {
		t.Fatal(f)
	}
	must(t, socket.Write(ctx, websocket.MessageText, []byte(fmt.Sprintf(`{"type":"subscribe","sessions":{"limited":0},"shareViewTokens":{"limited":%q}}`, view))))
	if f := read(); f.Type != "session_events" || f.SessionID != "limited" {
		t.Fatal(f)
	}
	must(t, socket.Write(ctx, websocket.MessageText, []byte(`{"type":"subscribe","sessions":{"history":0,"empty":0},"overview":true}`)))
	select {
	case <-b.entered:
	case <-ctx.Done():
		t.Fatal("initial authorized snapshot did not start")
	}
	_, err = svc.AppendEvents(ctx, node, "history", sessions.Ingest{Events: []contract.IncomingEvent{{EventID: "interleaved", Type: "assistant_delta", Text: "committed during catch-up"}}}, now)
	must(t, err)
	release()
	seenEmpty, seenMore := false, false
	cursor := int64(0)
	for !seenEmpty || cursor < 203 {
		f := read()
		if f.Type != "session_events" {
			t.Fatalf("unexpected catch-up frame %#v", f)
		}
		if f.SessionID == "empty" {
			seenEmpty = f.Events != nil && len(f.Events) == 0 && !f.HasMore
			continue
		}
		if f.HasMore {
			seenMore = true
		}
		for _, e := range f.Events {
			if e.Sequence != cursor+1 {
				t.Fatalf("interleaving duplicate or gap: %d after %d", e.Sequence, cursor)
			}
			cursor = e.Sequence
		}
	}
	if !seenMore {
		t.Fatal("first history page had no hasMore marker")
	}
	select {
	case f := <-frames:
		t.Fatalf("delta-only commit pushed overview %#v", f)
	case <-time.After(250 * time.Millisecond):
	}
	for i, status := range []string{"running", "idle"} {
		_, err = svc.AppendEvents(ctx, node, "history", sessions.Ingest{Events: []contract.IncomingEvent{
			{EventID: fmt.Sprintf("status-%d", i), Type: "status", Data: map[string]any{"status": status}},
		}}, now)
		must(t, err)
	}
	found := false
	for !found {
		f := read()
		if f.Type == "overview_changed" {
			if f.Machines || !f.Sessions {
				t.Fatalf("wrong overview mask %#v", f)
			}
			found = true
		}
	}
	drain := time.NewTimer(250 * time.Millisecond)
	defer drain.Stop()
wait:
	for {
		select {
		case f := <-frames:
			if f.Type == "overview_changed" {
				t.Fatal("overview changes were not debounced")
			}
		case <-drain.C:
			break wait
		}
	}
	must(t, socket.Write(ctx, websocket.MessageText, []byte(`{"type":"ping"}`)))
	if f := read(); f.Type != "pong" {
		t.Fatalf("ping frame %#v", f)
	}
	ids := map[string]int64{}
	for i := range 33 {
		ids[fmt.Sprintf("missing%d", i)] = 0
	}
	data, err := json.Marshal(map[string]any{"type": "subscribe", "sessions": ids})
	must(t, err)
	must(t, socket.Write(ctx, websocket.MessageText, data))
	if f := read(); f.Code != "SUBSCRIPTION_LIMIT" {
		t.Fatal(f)
	}
	for range 32 {
		if f := read(); f.Type != "session_error" || f.SessionID == "" {
			t.Fatal(f)
		}
	}
	must(t, svc.RemoveMember(ctx, p, project.ID, user.ID, now))
	select {
	case err := <-ended:
		if err == nil {
			t.Fatal("revoked stream remained readable")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("revoked stream was not disconnected")
	}
}
