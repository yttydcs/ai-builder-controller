package agentplatform

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
)

func readCollabFrameUntil(t *testing.T, conn *websocket.Conn, match func(map[string]any) bool) map[string]any {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for {
		_, raw, err := conn.Read(ctx)
		if err != nil {
			t.Fatalf("read websocket frame: %v", err)
		}
		var frame map[string]any
		if err := json.Unmarshal(raw, &frame); err != nil {
			t.Fatalf("decode websocket frame: %v", err)
		}
		if match(frame) {
			return frame
		}
	}
}

func TestTableCollabRealtimeWorkspaceAndPublicShare(t *testing.T) {
	f, d, owner, actor := nasTables(t)
	t.Cleanup(d.close)

	tbl := integrationTable(t, d, actor, tableCreateInput{
		Scope:             "personal",
		Name:              "Realtime Collab Grid",
		PrimaryColumnName: "Title",
	})
	base := "/api/v1/tables/" + tbl.ID
	createdCol := tableTestRequest(t, owner, "POST", base+"/columns", map[string]any{"name": "Status", "type": "text"}, 201)
	colID := createdCol["column"].(map[string]any)["id"].(string)

	appended := tableTestRequest(t, owner, "POST", base+"/rows/append", map[string]any{
		"rows": []any{map[string]any{"Title": "Initial Row", "Status": "Draft"}},
	}, 200)
	rowID := appended["rowIds"].([]any)[0].(string)

	shareResp := tableTestRequest(t, owner, "POST", base+"/shares", map[string]any{
		"mode":           "public",
		"contentMode":    "live",
		"permission":     "write",
		"permanent":      true,
		"unlimitedViews": true,
	}, 201)
	share := shareResp["share"].(map[string]any)
	shareID := share["id"].(string)
	shareToken := share["shareToken"].(string)

	_, openBody := f.request("POST", "/api/v1/public-table-shares/"+shareToken+"/open", "", "", map[string]any{
		"visitorId":   "visitor_writer_1",
		"visitorName": "外部写作者",
	})
	viewToken := openBody["viewToken"].(string)

	srv := httptest.NewServer(f.server)
	defer srv.Close()
	wsBase := "ws" + strings.TrimPrefix(srv.URL, "http")

	// 1. Connect workspace owner over WebSocket
	ownerHdr := http.Header{}
	ownerHdr.Set("Origin", "http://localhost:5173")
	ownerHdr.Set("Cookie", owner.cookie.String())
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	ownerWS, _, err := websocket.Dial(ctx, wsBase+base+"/collab", &websocket.DialOptions{HTTPHeader: ownerHdr})
	if err != nil {
		t.Fatalf("dial owner collab ws: %v", err)
	}
	defer ownerWS.CloseNow()

	helloOwner, _ := json.Marshal(map[string]any{"type": "hello", "tabId": "tab_owner_1"})
	if err := ownerWS.Write(ctx, websocket.MessageText, helloOwner); err != nil {
		t.Fatal(err)
	}
	welcomeOwner := readCollabFrameUntil(t, ownerWS, func(m map[string]any) bool { return m["type"] == "welcome" })
	if welcomeOwner["selfId"] != owner.userID {
		t.Fatalf("unexpected owner selfId: %v", welcomeOwner)
	}

	// 2. Connect public share writer over WebSocket to the same live table room
	pubHdr := http.Header{}
	pubHdr.Set("Origin", "http://localhost:5173")
	pubWS, _, err := websocket.Dial(ctx, wsBase+"/api/v1/public-table-shares/"+shareToken+"/collab", &websocket.DialOptions{HTTPHeader: pubHdr})
	if err != nil {
		t.Fatalf("dial public collab ws: %v", err)
	}
	defer pubWS.CloseNow()

	helloPub, _ := json.Marshal(map[string]any{
		"type":        "hello",
		"visitorId":   "visitor_writer_1",
		"visitorName": "外部写作者",
		"viewToken":   viewToken,
		"tabId":       "tab_pub_1",
	})
	if err := pubWS.Write(ctx, websocket.MessageText, helloPub); err != nil {
		t.Fatal(err)
	}
	welcomePub := readCollabFrameUntil(t, pubWS, func(m map[string]any) bool { return m["type"] == "welcome" })
	// Public peer sees both viewers, with workspace owner's internal user_ ID anonymized to peer_*!
	pubViewers := welcomePub["viewers"].([]any)
	if len(pubViewers) != 2 {
		t.Fatalf("expected 2 merged viewers in live room, got %d: %v", len(pubViewers), pubViewers)
	}
	for _, raw := range pubViewers {
		v := raw.(map[string]any)
		id := v["id"].(string)
		if strings.HasPrefix(id, "user_") {
			t.Fatalf("public collab ws leaked internal userId: %v", v)
		}
	}

	// Owner immediately receives presence update containing "外部写作者"
	ownerPresence := readCollabFrameUntil(t, ownerWS, func(m map[string]any) bool {
		if m["type"] != "presence" {
			return false
		}
		list, _ := m["viewers"].([]any)
		return len(list) == 2
	})
	if len(ownerPresence["viewers"].([]any)) != 2 {
		t.Fatal(ownerPresence)
	}

	// 3. Public writer moves cursor & starts editing cell -> owner receives live cursor & editing state!
	stateFrame, _ := json.Marshal(map[string]any{
		"type":        "state",
		"visitorName": "外部写作者·改名",
		"focus": map[string]any{
			"focusRowId":       rowID,
			"focusColId":       colID,
			"editing":          true,
			"viewportFirstRow": 0,
			"cursor": map[string]any{
				"rowId":    rowID,
				"rowIndex": 0,
				"colId":    colID,
				"relX":     0.35,
				"relY":     0.5,
			},
		},
	})
	if err := pubWS.Write(ctx, websocket.MessageText, stateFrame); err != nil {
		t.Fatal(err)
	}
	cursorPresence := readCollabFrameUntil(t, ownerWS, func(m map[string]any) bool {
		if m["type"] != "presence" {
			return false
		}
		for _, item := range m["viewers"].([]any) {
			v := item.(map[string]any)
			if v["id"] == "public:visitor_writer_1" && v["editing"] == true && v["cursor"] != nil {
				return true
			}
		}
		return false
	})
	foundCursor := false
	for _, item := range cursorPresence["viewers"].([]any) {
		v := item.(map[string]any)
		if v["id"] == "public:visitor_writer_1" {
			if v["name"] != "外部写作者·改名" {
				t.Fatalf("expected updated nickname, got %v", v["name"])
			}
			c := v["cursor"].(map[string]any)
			if c["colId"] != colID || c["relX"] != 0.35 {
				t.Fatalf("unexpected cursor payload: %v", c)
			}
			foundCursor = true
		}
	}
	if !foundCursor {
		t.Fatal("cursor payload missing")
	}

	// 4. Public writer patches cell -> owner immediately receives mutated frame with scalarPatches!
	code, patchResp := f.request("POST", "/api/v1/public-table-shares/"+shareToken+"/rows/patch", "", "", map[string]any{
		"visitorId": "visitor_writer_1",
		"viewToken": viewToken,
		"patches": []any{
			map[string]any{
				"rowId": rowID,
				"cells": map[string]any{colID: "Synced Live!"},
			},
		},
	})
	if code != 200 {
		t.Fatalf("public patch failed: %d %v", code, patchResp)
	}
	mutated := readCollabFrameUntil(t, ownerWS, func(m map[string]any) bool { return m["type"] == "mutated" })
	if mutated["kind"] != "rows_patch" || mutated["actorId"] != "public:visitor_writer_1" {
		t.Fatalf("unexpected mutated frame: %v", mutated)
	}
	patches, _ := mutated["scalarPatches"].([]any)
	if len(patches) != 1 || patches[0].(map[string]any)["cells"].(map[string]any)[colID] != "Synced Live!" {
		t.Fatalf("expected instant scalarPatches in mutated frame: %v", mutated)
	}

	// 5. Owner revokes share -> public writer receives expired frame & owner sees viewer count drop to 1!
	tableTestRequest(t, owner, "POST", base+"/shares/"+shareID+"/revoke", map[string]any{}, 200)
	expiredFrame := readCollabFrameUntil(t, pubWS, func(m map[string]any) bool { return m["type"] == "expired" })
	if expiredFrame["type"] != "expired" {
		t.Fatal(expiredFrame)
	}
	afterRevoke := readCollabFrameUntil(t, ownerWS, func(m map[string]any) bool {
		if m["type"] != "presence" {
			return false
		}
		list, _ := m["viewers"].([]any)
		return len(list) == 1
	})
	if len(afterRevoke["viewers"].([]any)) != 1 {
		t.Fatal(afterRevoke)
	}
}
