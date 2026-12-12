package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/ai-builder/controller/internal/testkit"
	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
)

func TestAppPostgresNodeArtifactsAndRemoteRelay(t *testing.T) {
	cfg := appTestConfig(t, testkit.Postgres(t))
	_, owner := serveApp(t, cfg)
	owner.signIn("bootstrap", "relay@example.test", "")
	n := &client{testing: t, url: owner.url}
	e := owner.account("/api/v1/enrollment-tokens", `{"name":"Remote Node"}`, 201)
	_, registered := n.request("POST", "/api/v1/machines/enroll", `{"name":"Remote Node","instanceId":"relay-test","os":"linux","arch":"amd64","version":"1.0.0","capacity":2,"roots":["/workspace"],"harnesses":[{"id":"mock","name":"Mock","protocol":"acp","available":true}]}`, e["enrollmentToken"].(string), "", 201)
	machine, token := registered["machineId"].(string), registered["nodeToken"].(string)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	path := "/api/v1/machines/" + machine
	socketURL := "ws" + strings.TrimPrefix(owner.url, "http")
	relay, _, err := websocket.Dial(ctx, socketURL+path+"/remote-relay", &websocket.DialOptions{HTTPHeader: http.Header{"Authorization": {"Bearer " + token}}})
	require(t, err)
	defer relay.CloseNow()
	require(t, wsjson.Write(ctx, relay, map[string]any{"type": "hello", "protocolVersion": 1, "instanceId": "relay-test"}))
	var frame map[string]any
	require(t, wsjson.Read(ctx, relay, &frame))
	if frame["type"] != "hello_ack" {
		t.Fatal(frame)
	}
	credential := owner.account("/api/v1/credentials", `{"name":"Relay test credential","type":"password","username":"test","secret":"local fixture password"}`, 201)["credential"].(map[string]any)["id"].(string)
	device := owner.account("/api/v1/device-resources", fmt.Sprintf(`{"name":"Fixture SSH","type":"ssh","endpoint":"ssh://192.0.2.1:22","credentialId":%q}`, credential), 201)["device"].(map[string]any)["id"].(string)
	openPath := "/api/v1/device-resources/" + device + "/remote-sessions"
	openBody := fmt.Sprintf(`{"expectedDeviceVersion":1,"expectedSettingsVersion":0,"executorMachineId":%q,"expectedInstanceId":"relay-test","kind":"ssh"}`, machine)
	openKey := "22bba8d2-97ab-4bc7-8c00-000000000001"
	_, opened := owner.request("POST", openPath, openBody, "", openKey, 202)
	id := opened["session"].(map[string]any)["id"].(string)
	require(t, wsjson.Read(ctx, relay, &frame))
	if frame["type"] != "start_session" || frame["sessionId"] != id {
		t.Fatal("unexpected start frame")
	}
	require(t, wsjson.Write(ctx, relay, map[string]any{"type": "session_state", "sessionId": id, "epoch": 1, "session": map[string]string{"status": "active"}}))
	sessionPath := "/api/v1/remote-sessions/" + id
	ticket := owner.account(sessionPath+"/attach", `{}`, 200)["ticket"].(string)
	view, _, err := websocket.Dial(ctx, socketURL+sessionPath+"/stream", &websocket.DialOptions{HTTPHeader: http.Header{"Origin": {owner.url}, "Cookie": {owner.cookie.String()}}})
	require(t, err)
	defer view.CloseNow()
	require(t, wsjson.Write(ctx, view, map[string]any{"type": "attach", "ticket": ticket}))
	require(t, wsjson.Read(ctx, view, &frame))
	if frame["type"] != "state" {
		t.Fatal(frame)
	}
	require(t, wsjson.Write(ctx, relay, map[string]any{"type": "output", "sessionId": id, "epoch": 1, "data": "Zml4dHVyZQ=="}))
	for {
		require(t, wsjson.Read(ctx, view, &frame))
		if frame["type"] == "output" {
			if frame["data"] != "Zml4dHVyZQ==" {
				t.Fatal(frame)
			}
			break
		}
	}
	owner.account(sessionPath+"/close", `{"expectedEpoch":1}`, 200)
	require(t, wsjson.Read(ctx, relay, &frame))
	if frame["type"] != "close_session" {
		t.Fatal(frame)
	}
	require(t, wsjson.Write(ctx, relay, map[string]any{"type": "exit", "sessionId": id, "epoch": 1, "exitCode": 0}))
	for {
		_, out := owner.request("GET", sessionPath, "", "", "", 200)
		if out["session"].(map[string]any)["status"] == "closed" {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("remote session did not close")
		case <-time.After(10 * time.Millisecond):
		}
	}
	owner.account(sessionPath+"/delete", `{"expectedEpoch":1}`, 200)
	owner.request("GET", sessionPath, "", "", "", 410)
	owner.request("POST", openPath, openBody, "", openKey, 410)
	data := bytes.Repeat([]byte("app-ota-"), 150000)
	checksum := fmt.Sprintf("%x", sha256.Sum256(data))
	signature := strings.Repeat("ab", 64)
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	for key, value := range map[string]string{"version": "dev-fixture", "os": "linux", "arch": "amd64", "sha256": checksum, "signature": signature} {
		require(t, form.WriteField(key, value))
	}
	file, err := form.CreateFormFile("file", "linux-amd64")
	require(t, err)
	_, err = file.Write(data)
	require(t, err)
	require(t, form.Close())
	upload, err := http.NewRequestWithContext(ctx, "POST", owner.url+"/api/v1/node-releases/upload", &body)
	require(t, err)
	upload.AddCookie(owner.cookie)
	upload.Header.Set("Origin", owner.url)
	upload.Header.Set("Content-Type", form.FormDataContentType())
	upload.Header.Set("X-CSRF-Token", owner.csrf)
	resp, err := http.DefaultClient.Do(upload)
	require(t, err)
	response, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	require(t, err)
	if resp.StatusCode != 200 {
		t.Fatalf("upload: %d %s", resp.StatusCode, response)
	}
	const offset = (1 << 20) - 8
	download, err := http.NewRequestWithContext(ctx, "GET", owner.url+path+"/node-releases/dev-fixture/binary/linux/amd64", nil)
	require(t, err)
	download.Header.Set("Authorization", "Bearer "+token)
	download.Header.Set("Range", fmt.Sprintf("bytes=%d-%d", offset, offset+31))
	resp, err = http.DefaultClient.Do(download)
	require(t, err)
	chunk, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	require(t, err)
	if resp.StatusCode != 206 || !bytes.Equal(chunk, data[offset:offset+32]) || resp.Header.Get("X-Signature-Ed25519") != signature || resp.Header.Get("X-Checksum-SHA256") != checksum {
		t.Fatalf("download status=%d size=%d headers=%v", resp.StatusCode, len(chunk), resp.Header)
	}
	for _, signed := range []bool{false, true} {
		t.Run(fmt.Sprintf("signed_%t", signed), func(t *testing.T) {
			account, node := *owner, *n
			account.testing, node.testing = t, t
			defer func() { owner.key = account.key }()
			enroll := account.account("/api/v1/enrollment-tokens", `{"name":"OTA fixture"}`, 201)["enrollmentToken"].(string)
			_, reg := node.request("POST", "/api/v1/machines/enroll", fmt.Sprintf(`{"name":"OTA fixture","instanceId":"ota-instance","os":"linux","arch":"amd64","version":"1.0.0","capacity":1,"roots":["/workspace"],"selfUpdate":true,"selfUpdateMode":"binary","signedSelfUpdate":%t,"harnesses":[{"id":"mock","name":"Mock","protocol":"acp","available":true}]}`, signed), enroll, "", 201)
			m, p := reg["machineId"].(string), reg["nodeToken"].(string)
			base := "/api/v1/machines/" + m
			job := account.account(base+"/update", `{"version":"dev-fixture"}`, 202)["commandId"].(string)
			_, wire := node.request("GET", base+"/commands", "", p, "", 200)
			cmd := wire["commands"].([]any)[0].(map[string]any)
			payload := cmd["payload"].(map[string]any)
			value, hasSignature := payload["signature"]
			if cmd["id"] != job || cmd["type"] != "self_update" || cmd["sessionId"] != "" || payload["sha256"] != checksum || hasSignature != signed || signed && value != signature {
				t.Fatal(cmd)
			}
			ack := `{"ok":false,"error":"fixture rejected binary"}`
			if signed {
				ack = `{"ok":true,"restarting":true,"version":"dev-fixture"}`
			}
			node.request("POST", base+"/commands/"+job+"/result", ack, p, "", 200)
			_, list := account.request("GET", "/api/v1/machines", "", "", "", 200)
			want := "failed"
			if signed {
				want = "restarting"
			}
			for _, raw := range list["machines"].([]any) {
				machine := raw.(map[string]any)
				if machine["id"] == m {
					if machine["updateStatus"] != want {
						t.Fatal(machine)
					}
					return
				}
			}
			t.Fatal("OTA target missing")
		})
	}

}
