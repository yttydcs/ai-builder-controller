package agentplatform

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestFeishuInteractionCardLayoutAndStates(t *testing.T) {
	createdAt := time.Date(2026, 12, 7, 1, 25, 0, 0, time.UTC)
	resolvedAt := createdAt.Add(12 * time.Second)

	openItem := MessageInteraction{
		ID:         "intr_test_1",
		SubjectID:  "session_1",
		RequestRef: "perm_1",
		Title:      `aib table list --personal --format json @all`,
		Summary:    `权限测试会话 · aib table list --personal --format json @all`,
		Details: map[string]any{
			"tool":   "shell",
			"cwd":    "/home/zyh/workspaces/demo",
			"reason": "查看个人数据表",
		},
		Options: []PermissionOptionMeta{
			{ID: "allow_once", Name: "Allow", Kind: "allow_once", ExternalAllowed: true},
			{ID: "reject_once", Name: "Deny", Kind: "reject_once", ExternalAllowed: true},
			{ID: "allow_always", Name: "Always allow", Kind: "allow_always", ExternalAllowed: false},
		},
		Status:    "open",
		CreatedAt: createdAt,
	}

	card := feishuInteractionCardWithOrigin(openItem, true, "http://103.217.191.211:24443/")
	rawBytes, err := json.Marshal(card)
	if err != nil {
		t.Fatal(err)
	}
	raw := string(rawBytes)

	// Safety invariants
	if strings.Contains(raw, "allow_always") {
		t.Fatalf("web-only option leaked into Feishu card: %s", raw)
	}
	if strings.Contains(raw, "@all") {
		t.Fatalf("raw @all mention leaked into Feishu card: %s", raw)
	}

	header := card["header"].(map[string]any)
	if header["template"] != "orange" {
		t.Fatalf("expected orange header for open permission, got %v", header["template"])
	}
	if sub := header["subtitle"].(map[string]string)["content"]; sub != "权限测试会话" {
		t.Fatalf("expected parsed session subtitle, got %q", sub)
	}

	// Verify primary/danger button styling and web link button
	elements := card["elements"].([]any)
	var foundAction bool
	for _, el := range elements {
		m := el.(map[string]any)
		if m["tag"] == "action" {
			foundAction = true
			acts := m["actions"].([]any)
			if len(acts) != 3 {
				t.Fatalf("expected 3 buttons (Allow, Deny, Web), got %d: %v", len(acts), acts)
			}
			b0 := acts[0].(map[string]any)
			b1 := acts[1].(map[string]any)
			b2 := acts[2].(map[string]any)
			if b0["type"] != "primary" || b1["type"] != "danger" || b2["url"] != "http://103.217.191.211:24443" {
				t.Fatalf("unexpected button types/url: %v | %v | %v", b0, b1, b2)
			}
		}
	}
	if !foundAction {
		t.Fatalf("expected action element in open card: %s", raw)
	}

	// Resolved (approved) -> green header, no action buttons
	approvedItem := openItem
	approvedItem.Status = "resolved"
	approvedItem.Resolution = &InteractionResolution{
		OptionID:   "allow_once",
		ActorName:  "Yihang",
		Via:        "feishu",
		ResolvedAt: resolvedAt,
	}
	approvedCard := feishuInteractionCard(approvedItem, false)
	if approvedCard["header"].(map[string]any)["template"] != "green" {
		t.Fatalf("expected green header for approved card, got %v", approvedCard["header"])
	}
	approvedRaw, _ := json.Marshal(approvedCard)
	if strings.Contains(string(approvedRaw), `"tag":"action"`) {
		t.Fatalf("resolved card should not contain action buttons: %s", approvedRaw)
	}
	if !strings.Contains(string(approvedRaw), "飞书卡片") || !strings.Contains(string(approvedRaw), "Yihang") {
		t.Fatalf("resolved card missing resolution metadata: %s", approvedRaw)
	}

	// Resolved (rejected) -> red header
	rejectedItem := openItem
	rejectedItem.Status = "resolved"
	rejectedItem.Resolution = &InteractionResolution{
		OptionID:   "reject_once",
		Via:        "web",
		ResolvedAt: resolvedAt,
	}
	rejectedCard := feishuInteractionCard(rejectedItem, false)
	if rejectedCard["header"].(map[string]any)["template"] != "red" {
		t.Fatalf("expected red header for rejected card, got %v", rejectedCard["header"])
	}

	// Expired -> grey header
	expiredItem := openItem
	expiredItem.Status = "expired"
	expiredCard := feishuInteractionCard(expiredItem, false)
	if expiredCard["header"].(map[string]any)["template"] != "grey" {
		t.Fatalf("expected grey header for expired card, got %v", expiredCard["header"])
	}

	// Question -> wathet header
	questionItem := openItem
	questionItem.interactionKind = "question"
	questionCard := feishuInteractionCard(questionItem, true)
	if questionCard["header"].(map[string]any)["template"] != "wathet" {
		t.Fatalf("expected wathet header for question card, got %v", questionCard["header"])
	}
}

func TestMultilinePermissionRequestTitleAccepted(t *testing.T) {
	f, owner, project, machine, node := nasMessages(t, false)
	session := fixtureSession(t, owner, project, machine)
	f.event(machine, node, session, "perm-running", "status", map[string]any{"status": "running"})

	multilineTitle := "$ErrorActionPreference = 'Stop'\r\n$utf8 = [System.Text.UTF8Encoding]::new($false)\n\taib table create --personal\n" + strings.Repeat("x", 2200)
	f.event(machine, node, session, "perm-multiline", "permission_request", map[string]any{
		"requestId": "perm_multiline_1",
		"title":     multilineTitle,
		"options": []map[string]any{
			{"id": "allow_once", "name": "Allow", "kind": "allow_once"},
			{"id": "reject_once", "name": "Deny", "kind": "reject_once"},
		},
	})

	rec := f.server.store.state.Sessions[session]
	meta, ok := rec.PendingPermissionDetails["perm_multiline_1"]
	if !ok {
		t.Fatalf("expected multiline permission_request to be accepted and recorded")
	}
	if strings.ContainsAny(meta.Title, "\r\n\t") || !label(meta.Title, 2048) {
		t.Fatalf("expected normalized single-line title <=2048 runes, got len=%d title=%q", len([]rune(meta.Title)), meta.Title[:min(len(meta.Title), 80)])
	}
	if !strings.HasPrefix(meta.Title, "$ErrorActionPreference = 'Stop' $utf8 =") {
		t.Fatalf("unexpected normalized prefix: %q", meta.Title[:min(len(meta.Title), 80)])
	}
}
