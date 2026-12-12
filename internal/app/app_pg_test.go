package app

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ai-builder/controller/internal/crypto"
	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/ai-builder/controller/internal/testkit"
	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
)

const appAdmin = "app-test-bootstrap-owner-token-fixture"
const appPassword = "password for the app test suite"

func require(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

type client struct {
	testing *testing.T
	url     string
	cookie  *http.Cookie
	csrf    string
	key     int
}

func (c *client) request(method, path, body, token, key string, expected int) (*http.Response, map[string]any) {
	c.testing.Helper()
	r, err := http.NewRequestWithContext(c.testing.Context(), method, c.url+path, strings.NewReader(body))
	require(c.testing, err)
	if c.cookie != nil {
		r.AddCookie(c.cookie)
	}
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	if key != "" {
		r.Header.Set("Idempotency-Key", key)
	}
	r.Header.Set("Origin", c.url)
	r.Header.Set("X-AIBuilder-Request", "1")
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	if c.csrf != "" {
		r.Header.Set("X-CSRF-Token", c.csrf)
	}
	res, err := http.DefaultClient.Do(r)
	require(c.testing, err)
	defer res.Body.Close()
	data, err := io.ReadAll(res.Body)
	require(c.testing, err)
	if res.StatusCode != expected {
		c.testing.Fatalf("%s %s = %d, want %d: %s", method, path, res.StatusCode, expected, data)
	}
	var value map[string]any
	if len(data) > 0 {
		require(c.testing, json.Unmarshal(data, &value))
	}
	return res, value
}

func (c *client) account(path, body string, expected int) map[string]any {
	c.testing.Helper()
	c.key++
	_, value := c.request("POST", path, body, "", fmt.Sprintf("33bba8d2-97ab-4bc7-8c00-%012d", c.key), expected)
	return value
}

func (c *client) signIn(mode, email, token string) {
	c.testing.Helper()
	body := fmt.Sprintf(`{"name":"App Tester","email":%q,"password":%q,"inviteToken":%q}`, email, appPassword, token)
	proof := ""
	if mode == "bootstrap" {
		proof = appAdmin
	}
	res, out := c.request("POST", "/api/v1/auth/"+mode, body, proof, "", 200)
	if len(res.Cookies()) != 1 || !res.Cookies()[0].HttpOnly {
		c.testing.Fatalf("invalid account cookie: %v", res.Cookies())
	}
	c.cookie, c.csrf = res.Cookies()[0], out["csrfToken"].(string)
	if res.Header.Get("X-AIBuilder-Actor-Id") != out["user"].(map[string]any)["id"] {
		c.testing.Fatal("actor header did not match cookie")
	}
}

func appTestConfig(t *testing.T, dsn string) Config {
	t.Helper()
	return Config{PostgresDSN: dsn, AdminToken: appAdmin, StorageDirectory: t.TempDir()}
}

func serveApp(t *testing.T, c Config) (*App, *client) {
	t.Helper()
	a, err := New(t.Context(), c)
	require(t, err)
	t.Cleanup(a.Close)
	server := httptest.NewServer(a)
	t.Cleanup(server.Close)
	return a, &client{testing: t, url: server.URL}
}

func TestAppPostgresControlHTTP(t *testing.T) {
	a, owner := serveApp(t, appTestConfig(t, testkit.Postgres(t)))
	owner.request("GET", "/healthz", "", "", "", 200)
	owner.request("GET", "/api/v1/tables", "", "", "", 503)
	owner.signIn("bootstrap", "app.owner@example.test", "")
	owner.signIn("login", "app.owner@example.test", "")
	const replay = "55bba8d2-97ab-4bc7-8c00-000000000001"
	_, created := owner.request("POST", "/api/v1/projects", `{"name":"Private"}`, "", replay, 201)
	_, duplicate := owner.request("POST", "/api/v1/projects", `{"name":"Private"}`, "", replay, 201)
	if created["id"] != duplicate["id"] {
		t.Fatal("idempotent replay produced a second project")
	}
	_, conflict := owner.request("POST", "/api/v1/projects", `{"name":"Different"}`, "", replay, 409)
	if conflict["error"].(map[string]any)["code"] != "IDEMPOTENCY_CONFLICT" {
		t.Fatal(conflict)
	}
	project := created["id"].(string)
	member := &client{testing: t, url: owner.url}
	invitation := owner.account("/api/v1/projects/"+project+"/invitations", `{"role":"viewer","permanent":true}`, 201)
	member.signIn("register", "app.viewer@example.test", invitation["inviteToken"].(string))
	_, me := member.request("GET", "/api/v1/auth/me", "", "", "", 200)
	memberID := me["user"].(map[string]any)["id"].(string)
	member.request("GET", "/api/v1/projects/"+project, "", "", "", 200)
	private := owner.account("/api/v1/projects", `{"name":"Unshared"}`, 201)["id"].(string)
	member.request("GET", "/api/v1/projects/"+private, "", "", "", 404)
	csrf := owner.csrf
	owner.csrf = ""
	owner.account("/api/v1/projects", `{"name":"Missing CSRF"}`, 403)
	owner.csrf = csrf
	for _, path := range []string{"/api/v1/account/tokens", "/api/v1/memory/tokens"} {
		_, list := owner.request("GET", path, "", "", "", 200)
		want := map[string]any{"maxContentBytes": 65536.0, "maxItemsPerScope": 2000.0, "maxTotalItems": 10000.0, "maxHistoryPerItem": 10.0, "maxTokensPerUser": 32.0}
		if !reflect.DeepEqual(list["tokens"], []any{}) || !reflect.DeepEqual(list["limits"], want) {
			t.Fatalf("%s: %v", path, list)
		}
	}
	pat := owner.account("/api/v1/account/tokens", `{"name":"Test memory","mode":"read","scopes":["memory"],"allScopes":true}`, 201)
	bearer := pat["secret"].(string)
	anon := &client{testing: t, url: owner.url}
	anon.request("GET", "/api/v1/memory/scopes", "", bearer, "", 200)
	anon.request("GET", "/api/v1/scripts", "", bearer, "", 403)
	tokenID := pat["token"].(map[string]any)["id"].(string)
	member.account("/api/v1/account/tokens/"+tokenID+"/revoke", `{}`, 404)
	revoked := owner.account("/api/v1/account/tokens/"+tokenID+"/revoke", `{}`, 200)["token"].(map[string]any)
	_, err := time.Parse(time.RFC3339, revoked["revokedAt"].(string))
	require(t, err)
	again := owner.account("/api/v1/memory/tokens/"+tokenID+"/revoke", `{}`, 200)
	if revoked["id"] != tokenID || !reflect.DeepEqual(again["token"], revoked) {
		t.Fatalf("unexpected revoke responses: %v %v", revoked, again)
	}
	anon.request("GET", "/api/v1/memory/scopes", "", bearer, "", 401)
	enroll := owner.account("/api/v1/enrollment-tokens", `{"name":"app-node"}`, 201)
	report := fmt.Sprintf(`{"name":"app-node","instanceId":"test-instance","os":"linux","arch":"amd64","version":"1.0.0","capacity":2,"aibRuntime":true,"controllerUrl":%q,"roots":["/workspace"],"harnesses":[{"id":"mock","name":"Mock","protocol":"acp","available":true}]}`, owner.url)
	_, enrolled := anon.request("POST", "/api/v1/machines/enroll", report, enroll["enrollmentToken"].(string), "", 201)
	machine, token := enrolled["machineId"].(string), enrolled["nodeToken"].(string)
	machinePath := "/api/v1/machines/" + machine
	anon.request("POST", machinePath+"/heartbeat", strings.Replace(report, `"name":"app-node",`, "", 1), token, "", 200)
	session := owner.account("/api/v1/sessions", fmt.Sprintf(`{"machineId":%q,"harnessId":"mock","cwd":"/workspace","title":"App E2E"}`, machine), 201)
	sessionID := session["id"].(string)
	_, poll := anon.request("GET", machinePath+"/commands", "", token, "", 200)
	commands := poll["commands"].([]any)
	if len(commands) != 1 {
		t.Fatal(commands)
	}
	command := commands[0].(map[string]any)
	if command["type"] != "open" || command["sessionId"] != sessionID {
		t.Fatal(command)
	}
	payload := command["payload"].(map[string]any)
	if _, present := payload["projectId"]; present {
		t.Fatal("personal open included a project identity")
	}
	runtimeToken := payload["sessionToken"].(string)
	if payload["runtimeEndpoint"] != owner.url || !strings.HasPrefix(runtimeToken, "asess_") {
		t.Fatal("invalid runtime command credentials")
	}
	var secretStored bool
	require(t, a.state.QueryRow(t.Context(), `SELECT strpos(record::text,$2)>0 FROM aib_cp_commands WHERE id=$1`, command["id"].(string), runtimeToken).Scan(&secretStored))
	if secretStored {
		t.Fatal("runtime command token was stored in plaintext")
	}
	anon.request("POST", machinePath+"/commands/"+command["id"].(string)+"/result", `{"ok":true}`, token, "", 200)
	anon.request("GET", "/api/v1/runtime/status", "", runtimeToken, "", 200)
	anon.request("POST", "/api/v1/runtime/sessions/"+sessionID+"/wait", `{"timeoutMs":0}`, runtimeToken, "", 200)
	socketURL := "ws" + strings.TrimPrefix(owner.url, "http") + "/api/v1/stream"
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	socket, _, err := websocket.Dial(ctx, socketURL, &websocket.DialOptions{HTTPHeader: http.Header{"Origin": {owner.url}, "Cookie": {owner.cookie.String()}}})
	require(t, err)
	defer socket.CloseNow()
	var frame map[string]any
	require(t, wsjson.Read(ctx, socket, &frame))
	if frame["type"] != "ready" {
		t.Fatal(frame)
	}
	require(t, wsjson.Write(ctx, socket, map[string]any{"type": "subscribe", "sessions": map[string]int{sessionID: 0}}))
	for {
		require(t, wsjson.Read(ctx, socket, &frame))
		if frame["type"] == "session_events" {
			break
		}
	}
	anon.request("POST", machinePath+"/sessions/"+sessionID+"/events", `{"events":[{"eventId":"app-test-event","type":"assistant_delta","text":"live from PG"}]}`, token, "", 200)
	for {
		_, data, err := socket.Read(ctx)
		require(t, err)
		if bytes.Contains(data, []byte("live from PG")) {
			break
		}
	}
	_, history := owner.request("GET", "/api/v1/sessions/"+sessionID+"/events", "", "", "", 200)
	if len(history["events"].([]any)) == 0 {
		t.Fatal(history)
	}
	sessionPath := "/api/v1/sessions/" + sessionID
	msg := owner.account(sessionPath+"/messages", `{"text":"Follow the Node delivery order"}`, 202)
	eventPath := machinePath + "/sessions/" + sessionID + "/events"
	anon.request("POST", eventPath, `{"events":[{"eventId":"late-opening-idle","type":"status","data":{"status":"idle"}}]}`, token, "", 200)
	if _, view := owner.request("GET", sessionPath, "", "", "", 200); view["status"] != "running" {
		t.Fatalf("delayed opening idle finished a prompt before it started: %v", view["status"])
	}
	anon.request("POST", eventPath, `{"events":[{"eventId":"node-turn-start","type":"status","data":{"status":"running"}}]}`, token, "", 200)
	anon.request("POST", eventPath, `{"events":[{"eventId":"node-turn-end","type":"status","data":{"status":"idle"}}]}`, token, "", 200)
	if _, view := owner.request("GET", sessionPath, "", "", "", 200); view["status"] != "idle" {
		t.Fatalf("Node turn completion before command ACK left the session %v", view["status"])
	}
	anon.request("POST", machinePath+"/commands/"+msg["commandId"].(string)+"/result", `{"ok":true}`, token, "", 200)
	viewer, _, err := websocket.Dial(ctx, socketURL, &websocket.DialOptions{HTTPHeader: http.Header{"Origin": {member.url}, "Cookie": {member.cookie.String()}}})
	require(t, err)
	defer viewer.CloseNow()
	require(t, wsjson.Read(ctx, viewer, &frame))
	owner.account("/api/v1/projects/"+project+"/members/"+memberID+"/remove", `{}`, 200)
	if _, _, err = viewer.Read(ctx); err == nil || errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("viewer did not disconnect: %v", err)
	}
	member.request("GET", "/api/v1/projects/"+project, "", "", "", 404)
	owner.account("/api/v1/auth/logout", `{}`, 200)
	for {
		_, _, err := socket.Read(ctx)
		if err != nil {
			if errors.Is(err, context.DeadlineExceeded) {
				t.Fatal("logout did not disconnect the revoked browser stream")
			}
			break
		}
	}
	owner.request("GET", "/api/v1/auth/me", "", "", "", 401)
	var rows int
	require(t, a.state.QueryRow(t.Context(), `SELECT count(*) FROM aib_http_idempotency WHERE namespace='control.http'`).Scan(&rows))
	if rows < 1 {
		t.Fatal("no durable HTTP replay receipts")
	}
}

func TestAppPostgresCapabilitySwitchesAndLockLoss(t *testing.T) {
	c := appTestConfig(t, testkit.Postgres(t))
	c.DisableKnowledge, c.DisableMessaging, c.DisableStorage, c.DisableTables = true, true, true, true
	a, who := serveApp(t, c)
	who.signIn("bootstrap", "disabled@example.test", "")
	for _, path := range []string{"/api/v1/event-sources", "/api/v1/memory/scopes", "/api/v1/storage/drivers", "/api/v1/tables"} {
		_, e := who.request("GET", path, "", "", "", 503)
		if e["error"].(map[string]any)["code"] != "DATA_STORE_UNCONFIGURED" {
			t.Fatalf("%s: %v", path, e)
		}
	}
	who.request("GET", "/api/v1/cases?scope=personal", "", "", "", 200)
	who.request("GET", "/api/v1/machines", "", "", "", 200)
	var schema string
	require(t, a.state.QueryRow(t.Context(), "SELECT current_schema()").Scan(&schema))
	class, obj := pgutil.AdvisoryLockKeys(schema)
	var stopped bool
	require(t, a.state.QueryRow(t.Context(), `SELECT pg_terminate_backend(pid) FROM pg_locks WHERE locktype='advisory' AND granted AND objsubid=2 AND classid=$1::oid AND objid=$2::oid`, uint32(class), uint32(obj)).Scan(&stopped))
	if !stopped || a.lock.Verify(t.Context()) {
		t.Fatal("schema lock was not lost")
	}
	select {
	case err := <-a.Fatal():
		if !errors.Is(err, pgutil.ErrSchemaLockLost) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("no fatal signal")
	}
	who.request("GET", "/api/v1/healthz", "", "", "", 503)
}

func TestAppPostgresElasticsearchTables(t *testing.T) {
	dsn, es := testkit.PostgresAndElasticsearch(t)
	c := appTestConfig(t, dsn)
	c.ElasticsearchURL, c.ElasticsearchUser, c.ElasticsearchPassword, c.ElasticsearchIndex = es.URL, es.User, es.Password, es.Index
	_, who := serveApp(t, c)
	who.signIn("bootstrap", "tables@example.test", "")
	who.request("GET", "/api/v1/tables", "", "", "", 200)
}

func TestAppPostgresStoragePrivatePolicy(t *testing.T) {
	for _, allow := range []bool{false, true} {
		t.Run(fmt.Sprintf("allow_private_%t", allow), func(t *testing.T) {
			cfg := appTestConfig(t, testkit.Postgres(t))
			cfg.AllowPrivateStorageEndpoints = allow
			_, who := serveApp(t, cfg)
			who.signIn("bootstrap", "storage@example.test", "")
			var requests atomic.Int64
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				w.Header().Set("DAV", "1")
				w.WriteHeader(http.StatusMultiStatus)
				_, _ = io.WriteString(w, `<D:multistatus xmlns:D="DAV:"><D:response><D:href>/</D:href><D:propstat><D:prop><D:resourcetype><D:collection/></D:resourcetype></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response></D:multistatus>`)
			}))
			t.Cleanup(upstream.Close)
			project := who.account("/api/v1/projects", `{"name":"Storage scope"}`, 201)["id"].(string)
			member := &client{testing: t, url: who.url}
			invite := who.account("/api/v1/projects/"+project+"/invitations", `{"role":"editor","permanent":true}`, 201)["inviteToken"].(string)
			member.signIn("register", "storage-member@example.test", invite)
			member.account("/api/v1/storage/devices", fmt.Sprintf(`{"scope":"global","driver":"webdav","name":"Untrusted global","config":{"endpointUrl":%q}}`, upstream.URL), 403)
			personal := member.account("/api/v1/storage/devices", fmt.Sprintf(`{"scope":"personal","driver":"webdav","name":"Member drive","config":{"endpointUrl":%q}}`, upstream.URL), 201)["device"].(map[string]any)["id"].(string)
			result := member.account("/api/v1/storage/devices/"+personal+"/test", `{}`, 200)
			if result["ok"] != false || requests.Load() != 0 {
				t.Fatalf("member reached private storage: %v", result)
			}
			for _, scope := range []string{"personal", "global"} {
				record := who.account("/api/v1/storage/devices", fmt.Sprintf(`{"scope":%q,"driver":"webdav","name":"WebDAV","config":{"endpointUrl":%q},"secrets":{"username":"test","password":"fixture"}}`, scope, upstream.URL), 201)
				id := record["device"].(map[string]any)["id"].(string)
				result := who.account("/api/v1/storage/devices/"+id+"/test", `{}`, 200)
				want := allow && scope == "global"
				if result["ok"] != want || (requests.Load() > 0) != want {
					t.Fatalf("scope=%s allow=%t upstream=%d result=%v", scope, allow, requests.Load(), result)
				}
			}
		})
	}
}

func TestAppPostgresUpgradeAndRestart(t *testing.T) {
	dsn := testkit.Postgres(t)
	config := appTestConfig(t, dsn)
	config.Now = func() time.Time { return time.Date(2026, time.January, 10, 0, 0, 0, 0, time.UTC) }
	pool, err := pgxpool.New(t.Context(), dsn)
	require(t, err)
	defer pool.Close()
	raw, err := os.ReadFile("../control/testdata/pg-before-row-migration.sql")
	require(t, err)
	// The Step 4 fixture's reduced capability rows have no production blobs.
	_, err = pool.Exec(t.Context(), string(raw)+` DELETE FROM aib_mem_tokens; DELETE FROM aib_res_records;`, pgx.QueryExecModeSimpleProtocol)
	require(t, err)
	_, err = pool.Exec(t.Context(), `CREATE TABLE aib_cp_crypto_keys(key_id text PRIMARY KEY,version integer NOT NULL,salt text NOT NULL,wrapped_dek text NOT NULL,created_at timestamptz NOT NULL,rotated_at timestamptz NOT NULL)`)
	require(t, err)
	ring, err := crypto.OpenMasterKeyring(t.Context(), pool, appAdmin, "", config.Now())
	require(t, err)
	cipher, err := ring.DomainAEAD("ai-builder-idempotency-v1:")
	require(t, err)
	nonce := make([]byte, cipher.NonceSize())
	rand.Read(nonce)
	archive := []byte{0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 255, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	sealed := cipher.Seal(nonce, nonce, archive, []byte("session-archive:s"))
	_, err = pool.Exec(t.Context(), `CREATE TABLE aib_cp_session_archives(session_id text PRIMARY KEY REFERENCES aib_cp_sessions(id) ON DELETE CASCADE,ciphertext bytea NOT NULL)`)
	require(t, err)
	_, err = pool.Exec(t.Context(), `INSERT INTO aib_cp_session_archives VALUES('s',$1)`, sealed)
	require(t, err)
	const nodeToken = "node_fixture_private_value_for_upgrade"
	hash := fmt.Sprintf("%x", sha256.Sum256([]byte(nodeToken)))
	_, err = pool.Exec(t.Context(), `UPDATE aib_cp_machines SET record=jsonb_set(record,'{tokenHash}',to_jsonb($1::text)) WHERE id='m'`, hash)
	require(t, err)
	a, who := serveApp(t, config)
	who.cookie = &http.Cookie{Name: "ai_builder_session", Value: "cookie-secret-for-old-data"}
	_, p := who.request("GET", "/api/v1/projects/p", "", "", "", 200)
	if p["project"].(map[string]any)["name"] != "Project" {
		t.Fatal(p)
	}
	a.Close()
	_, restarted := serveApp(t, config)
	restarted.cookie = who.cookie
	_, settings := restarted.request("GET", "/api/v1/system-settings", "", "", "", 200)
	if settings["settings"].(map[string]any)["version"] != float64(5) {
		t.Fatal(settings)
	}
	req, err := http.NewRequestWithContext(t.Context(), "GET", restarted.url+"/api/v1/machines/m/sessions/s/archive", nil)
	require(t, err)
	req.Header.Set("Authorization", "Bearer "+nodeToken)
	res, err := http.DefaultClient.Do(req)
	require(t, err)
	defer res.Body.Close()
	data, err := io.ReadAll(res.Body)
	require(t, err)
	if res.StatusCode != 200 || !bytes.Equal(data, archive) {
		t.Fatalf("migrated archive returned %d %q", res.StatusCode, data)
	}
}
