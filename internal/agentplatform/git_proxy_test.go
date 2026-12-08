package agentplatform

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cgi"
	"net/http/httptest"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

type gitRoundTripFunc func(*http.Request) (*http.Response, error)

func (f gitRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestWorkspaceGitProxyRealSmartHTTP(t *testing.T) {
	m3Isolate(t)
	git, err := exec.LookPath("git")
	if err != nil {
		t.Fatal("Git is required for Smart HTTP integration tests")
	}
	fixtureRoot := t.TempDir()
	seed := t.TempDir()
	m3Git(t, seed, "init", "-b", "main")
	m3Git(t, seed, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.test", "commit", "--allow-empty", "-m", "initial")
	initial := strings.TrimSpace(m3Git(t, seed, "rev-parse", "HEAD"))
	bare := filepath.Join(fixtureRoot, "repo.git")
	m3Git(t, seed, "clone", "--bare", "--", seed, bare)
	m3Git(t, bare, "config", "http.receivepack", "true")
	m3Git(t, bare, "update-ref", "refs/heads/master", initial)
	m3Git(t, bare, "update-ref", "refs/heads/release", initial)
	backend := &cgi.Handler{Path: git, Args: []string{"http-backend"}, Env: []string{
		"GIT_PROJECT_ROOT=" + filepath.ToSlash(fixtureRoot), "GIT_HTTP_EXPORT_ALL=1", "REMOTE_USER=fixture",
	}}
	const secret = "synthetic-git-upstream-test-credential"
	var reads, writes, badAuth atomic.Int32
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, password, ok := r.BasicAuth()
		if !ok || user != "fixture" || password != secret {
			badAuth.Add(1)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/git-receive-pack") {
			writes.Add(1)
		}
		if strings.Contains(r.RequestURI, "git-upload-pack") {
			reads.Add(1)
		}
		backend.ServeHTTP(w, r)
	}))
	t.Cleanup(upstream.Close)

	f := setup(t)
	s := f.server
	target, _ := url.Parse(upstream.URL)
	s.gitUpstreamTransport = gitRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Scheme != "https" || r.URL.Host != "git.example.test" {
			return nil, fmt.Errorf("unexpected test Git upstream")
		}
		urlCopy := *r.URL
		urlCopy.Host = target.Host
		r.URL, r.Host = &urlCopy, target.Host
		return upstream.Client().Transport.RoundTrip(r)
	})

	machine, node := workspaceTestMachine(t, f)
	owner := newAccount(f, "git-proxy-owner@example.test", "bootstrap", "")
	credential := createPrivateProfile(t, owner, "credentials", "credential", map[string]any{
		"name": "Fixture", "type": "password", "username": "fixture", "secret": secret,
	})
	const remote = "https://git.example.test/repo.git"
	status, body := owner.request("POST", "/api/v1/projects", map[string]any{
		"name": "Git proxy", "gitCredentialIds": map[string]string{"git.example.test": credential}, "gitPushPolicy": "deny",
		"repoManifest":     map[string]any{"primaryRemoteUrl": remote, "defaultBranch": "main"},
		"initialLocations": []any{map[string]any{"machineId": machine, "cwd": "/work/source", "mode": "attached"}},
	})
	expect(t, status, 201, body)
	projectID := body["id"].(string)
	status, body = owner.request("GET", "/api/v1/workspaces?projectId="+projectID, nil)
	expect(t, status, 200, body)
	parent := body["workspaces"].([]any)[0].(map[string]any)["id"]
	request := startWorkspaceRequest(f, "POST", "/api/v1/workspaces", ownerToken, f.key(), map[string]any{
		"parentWorkspaceId": parent, "kind": "branch", "name": "Fixture", "branchName": "ws/fixture",
	})
	command := awaitWorkspaceCommand(t, f, machine, node, "workspace_derive")
	finishWorkspaceCommand(t, f, machine, node, command, true, readyWorkspacePayload(command))
	workspaceID := awaitWorkspaceResponse(t, request, 201)["workspace"].(map[string]any)["id"]
	status, body = owner.request("POST", "/api/v1/sessions", map[string]any{"workspaceId": workspaceID, "harnessId": "codex", "title": "Git proxy"})
	expect(t, status, 201, body)
	session := body["id"]
	command = awaitWorkspaceCommand(t, f, machine, node, "open")
	raw, _ := json.Marshal(command)
	if bytes.Contains(raw, []byte(secret)) {
		t.Fatal("upstream Git credential in Node command")
	}
	sessionToken := command["payload"].(map[string]any)["sessionToken"].(string)
	controller := httptest.NewServer(s)
	t.Cleanup(controller.Close)
	if !strings.Contains(string(raw), `"gitProxyHosts":["git.example.test"]`) {
		t.Fatal("open command did not advertise the allowed HTTPS host to the Node")
	}
	bootstrap := startWorkspaceRequest(f, "POST", "/api/v1/workspaces", ownerToken, f.key(), map[string]any{
		"kind": "main", "name": "Bootstrap fixture", "machineId": machine, "projectId": projectID, "path": "/work/bootstrap", "bootstrapFromManifest": true,
	})
	prepare := awaitWorkspaceCommand(t, f, machine, node, "workspace_prepare")
	bootstrapPayload := prepare["payload"].(map[string]any)
	if bootstrapPayload["gitBootstrapProxy"] != true || bootstrapPayload["gitCredential"] != nil || bootstrapPayload["gitCredentials"] != nil {
		t.Fatal("workspace bootstrap did not receive a credential-free proxy payload")
	}
	bootstrapGet := func(token, route string, status int) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), "GET", controller.URL+nodeGitProxyPrefix+machine+"/"+prepare["id"].(string)+"/git.example.test/"+route, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		res, err := controller.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		out, _ := io.ReadAll(res.Body)
		if res.StatusCode != status || bytes.Contains(out, []byte(secret)) {
			t.Fatalf("bootstrap route %s: HTTP %d, want %d", route, res.StatusCode, status)
		}
	}
	const bootstrapRead = "repo.git/info/refs?service=git-upload-pack"
	bootstrapGet(node, bootstrapRead, 200)
	bootstrapGet(node, "repo.git/info/refs?service=git-receive-pack", 403)
	bootstrapGet(node, "other.git/info/refs?service=git-upload-pack", 403)
	bootstrapGet(sessionToken, bootstrapRead, 403)
	finishWorkspaceCommand(t, f, machine, node, prepare, true, readyWorkspacePayload(prepare))
	awaitWorkspaceResponse(t, bootstrap, 201)
	bootstrapGet(node, bootstrapRead, 403)

	peer := os.Getenv("AIB_GIT_RELAY_TEST_BINARY")
	t.Setenv("GIT_TERMINAL_PROMPT", "0")
	if peer == "" {
		controllerURL, _ := url.Parse(controller.URL)
		proxy := httputil.NewSingleHostReverseProxy(controllerURL)
		loopback := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "" {
				t.Error("Git client sent an Authorization header to the relay")
			}
			r.URL.Path = runtimeGitProxyPrefix + "git.example.test" + r.URL.Path
			r.Header.Set("Authorization", "Bearer "+sessionToken)
			proxy.ServeHTTP(w, r)
		}))
		t.Cleanup(loopback.Close)
		t.Setenv("GIT_CONFIG_COUNT", "1")
		t.Setenv("GIT_CONFIG_KEY_0", "url."+loopback.URL+"/.insteadOf")
		t.Setenv("GIT_CONFIG_VALUE_0", "https://git.example.test/")
	} else {
		t.Log("Git commands run inside the Node's actual Harness Wire and runtime relay")
	}
	gitCommand := func(cwd string, args ...string) ([]byte, bool) {
		t.Helper()
		if peer == "" {
			out, err := exec.CommandContext(t.Context(), git, append([]string{"-C", cwd}, args...)...).CombinedOutput()
			return out, err == nil
		}
		request, _ := json.Marshal(map[string]string{"Endpoint": controller.URL, "Token": sessionToken})
		process := exec.CommandContext(t.Context(), peer, append([]string{"-test.run=^TestWorkspaceGitProxyExternalPeer$", "--", "aib-git-external-peer"}, args...)...)
		process.Dir, process.Stdin = cwd, bytes.NewReader(request)
		out, err := process.Output()
		var receipt struct {
			Output     string
			OK, Leaked bool
		}
		if err != nil || json.Unmarshal(out, &receipt) != nil || receipt.Leaked || strings.Contains(receipt.Output, secret) || strings.Contains(receipt.Output, sessionToken) {
			t.Fatalf("Node Git relay fixture failed or leaked credentials: %v", err)
		}
		return []byte(receipt.Output), receipt.OK
	}
	gitOK := func(cwd string, args ...string) string {
		t.Helper()
		out, ok := gitCommand(cwd, args...)
		if !ok {
			t.Fatalf("Git %v failed: %s", args, out)
		}
		return strings.TrimSpace(string(out))
	}
	deniedGit := func(cwd string, args ...string) {
		t.Helper()
		before := writes.Load()
		out, ok := gitCommand(cwd, args...)
		if ok || !bytes.Contains(out, []byte("403")) || writes.Load() != before {
			t.Fatalf("Git push did not fail with 403 before the upstream write: %s", out)
		}
	}
	checkout := filepath.Join(t.TempDir(), "checkout")
	gitOK(seed, "clone", "--", remote, checkout)
	gitOK(checkout, "fetch", "origin")
	status, body = owner.request("PATCH", "/api/v1/projects/"+projectID, map[string]any{
		"gitCredentialIds": map[string]string{}, "gitCredentialId": credential,
	})
	expect(t, status, 200, body)
	if !strings.Contains(gitOK(checkout, "ls-remote", "origin"), initial) || reads.Load() < 3 || badAuth.Load() != 0 {
		t.Fatal("Git did not fetch from the authenticated HTTPS backend")
	}
	config, err := os.ReadFile(filepath.Join(checkout, ".git", "config"))
	if err != nil || bytes.Contains(config, []byte(secret)) || bytes.Contains(config, []byte(sessionToken)) || !bytes.Contains(config, []byte(remote)) {
		t.Fatal("Git configuration did not retain only the canonical credential-free remote")
	}

	branch := "refs/heads/ws/fixture"
	if !testing.Short() {
		deniedGit(checkout, "push", "origin", "HEAD:"+branch)
	}
	policy := func(value string) {
		t.Helper()
		status, body := owner.request("PATCH", "/api/v1/projects/"+projectID, map[string]string{"gitPushPolicy": value})
		expect(t, status, 200, body)
	}
	policy("branch_only")

	call := func(method, suffix, encoding string, data io.Reader, want int, upstreamWrite bool) {
		t.Helper()
		r, err := http.NewRequestWithContext(t.Context(), method, controller.URL+runtimeGitProxyPrefix+suffix, data)
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Authorization", "Bearer "+sessionToken)
		if method == http.MethodPost {
			r.Header.Set("Content-Type", "application/x-git-receive-pack-request")
		}
		if encoding != "" {
			r.Header.Set("Content-Encoding", encoding)
		}
		before := writes.Load()
		res, err := controller.Client().Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		dataReturned, _ := io.ReadAll(res.Body)
		if res.StatusCode != want || (writes.Load() != before) != upstreamWrite || bytes.Contains(dataReturned, []byte(secret)) {
			t.Fatalf("unexpected Git proxy outcome for %s: HTTP %d, upstream write %v", suffix, res.StatusCode, writes.Load() != before)
		}
	}
	zero := strings.Repeat("0", len(initial))
	packet := func(line string) string { return fmt.Sprintf("%04x%s", len(line)+4, line) }
	compressed := func(data string) *bytes.Buffer {
		var buf bytes.Buffer
		writer := gzip.NewWriter(&buf)
		_, _ = io.WriteString(writer, data)
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		return &buf
	}
	receive := "git.example.test/repo.git/git-receive-pack"
	call("POST", receive+"?operation=fetch", "", strings.NewReader("0000"), 403, false)
	call("GET", "git.example.test/other.git/info/refs?service=git-upload-pack", "", nil, 403, false)
	call("GET", "git.example.test:8443/repo.git/info/refs?service=git-upload-pack", "", nil, 403, false)
	call("POST", receive, "gzip", compressed(packet(zero+" "+initial+" "+branch+"\x00report-status")+packet(initial+" "+zero+" refs/heads/main")+"0000"), 403, false)
	call("POST", receive, "", strings.NewReader(packet(initial+" "+zero+" "+branch)+packet(initial+" "+zero+" "+branch)+"0000"), 403, false)
	if testing.Short() {
		// Exercise the receive-pack HTTP contract and trusted ref update
		// directly, without invoking a Git push command.
		m3Git(t, bare, "update-ref", branch, initial)
		policy("approve")
		approval := map[string]any{"sessionId": session, "remoteUrl": remote, "oldOid": initial, "newOid": zero, "ref": branch}
		status, body = owner.request("POST", "/api/v1/git-push-approvals", approval)
		expect(t, status, 201, body)
		update := packet(initial+" "+zero+" "+branch+"\x00report-status") + "0000"
		call("POST", receive, "gzip", compressed(update), 200, true)
		call("POST", receive, "", strings.NewReader(update), 403, false)
		if got := m3Git(t, bare, "for-each-ref", "--format=%(refname)", branch); strings.TrimSpace(got) != "" {
			t.Fatal("the approved exact ref update did not reach the temporary repository")
		}
		return
	}
	gitOK(checkout, "push", "origin", "HEAD:"+branch)
	gitOK(checkout, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.test", "commit", "--allow-empty", "-m", "change")
	next := gitOK(checkout, "rev-parse", "HEAD")
	for _, ref := range []string{"main", "master", "release", "other", "ws/other"} {
		deniedGit(checkout, "push", "origin", "HEAD:refs/heads/"+ref)
	}
	deniedGit(checkout, "push", "origin", "HEAD:"+branch, "HEAD:refs/heads/main")
	deniedGit(checkout, "push", "origin", ":refs/heads/main")

	// A changed upstream HEAD is protected even if it was assigned before the change.
	gitOK(bare, "symbolic-ref", "HEAD", branch)
	deniedGit(checkout, "push", "origin", "HEAD:"+branch)
	gitOK(bare, "symbolic-ref", "HEAD", "refs/heads/main")

	// Gzip gets the same policy enforcement and can stream a valid deletion of the assigned ref.
	call("POST", receive, "gzip", compressed(packet(initial+" "+zero+" "+branch+"\x00report-status")+"0000"), 200, true)
	if out, err := exec.Command(git, "-C", bare, "show-ref", "--verify", branch).CombinedOutput(); err == nil {
		t.Fatalf("gzip deletion did not reach Git backend: %s", out)
	}
	gitOK(checkout, "push", "origin", initial+":"+branch)

	policy("approve")
	deniedGit(checkout, "push", "origin", "HEAD:"+branch)
	approval := map[string]any{"sessionId": session, "remoteUrl": remote, "ref": branch, "oldOid": initial, "newOid": next}
	status, body = f.request("POST", "/api/v1/git-push-approvals", sessionToken, f.key(), approval)
	if status < 400 {
		t.Fatal("a session token minted its own approval")
	}
	status, body = owner.request("POST", "/api/v1/git-push-approvals", approval)
	expect(t, status, 201, body)
	deniedGit(checkout, "push", "origin", "HEAD:refs/heads/other")
	deniedGit(checkout, "push", "origin", ":refs/heads/ws/fixture")
	gitOK(checkout, "push", "origin", "HEAD:"+branch)
	call("POST", receive, "", strings.NewReader(packet(initial+" "+next+" "+branch)+"0000"), 403, false)
	if gitOK(bare, "rev-parse", branch) != next {
		t.Fatal("approved update did not reach the assigned ref")
	}
	for _, protected := range []string{"main", "master", "release"} {
		if gitOK(bare, "rev-parse", "refs/heads/"+protected) != initial {
			t.Fatalf("policy changed protected ref %s", protected)
		}
	}
	policy("allow")
	gitOK(checkout, "push", "origin", "HEAD:refs/heads/allowed-by-policy")
	if gitOK(bare, "rev-parse", "refs/heads/allowed-by-policy") != next {
		t.Fatal("allow did not forward an otherwise legal push")
	}
	t.Logf("real TLS Git backend accepted %d authenticated reads and %d authorized receive-pack RPCs", reads.Load(), writes.Load())
}

func TestWorkspaceGitProxyRequiresUnambiguousUpstreamHEAD(t *testing.T) {
	for _, tc := range []struct {
		name, advertisedRef, capabilities string
		allow                             bool
	}{
		{"default branch disclosed", "HEAD", "symref=HEAD:refs/heads/main", true},
		{"assigned branch is default", "HEAD", "symref=HEAD:refs/heads/ws/fixture", false},
		{"unrelated ref", "refs/heads/main", "symref=HEAD:refs/heads/main", false},
		{"unreported default", "HEAD", "multi_ack", false},
		{"ambiguous HEAD", "HEAD", "symref=HEAD:refs/heads/main symref=HEAD:refs/heads/ws/fixture", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pkt := func(line string) string { return fmt.Sprintf("%04x%s", len(line)+4, line) }
			advertisement := pkt("# service=git-upload-pack\n") + "0000" +
				pkt(strings.Repeat("a", 40)+" "+tc.advertisedRef+"\x00"+tc.capabilities+"\n") + "0000"
			s := &Server{gitUpstreamTransport: gitRoundTripFunc(func(r *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: http.StatusOK,
					Header: http.Header{"Content-Type": {"application/x-git-upload-pack-advertisement"}},
					Body:   io.NopCloser(strings.NewReader(advertisement))}, nil
			})}
			err := s.checkUpstreamDefault(t.Context(), gitProxyTarget{host: "git.example.test", repo: "repo.git"}, "ws/fixture", "", "")
			if (err == nil) != tc.allow {
				t.Fatalf("checkUpstreamDefault error = %v, allow = %t", err, tc.allow)
			}
		})
	}
}

func TestWorkspaceGitProxyEgressAddressPolicy(t *testing.T) {
	for _, candidate := range []string{"127.0.0.1", "::1", "::ffff:127.0.0.1", "169.254.1.1", "100.64.1.1", "192.0.2.1", "198.51.100.1", "2001:db8::1", "64:ff9b::7f00:1"} {
		if publicGitAddress(netip.MustParseAddr(candidate)) {
			t.Errorf("non-public fixture IP admitted: %s", candidate)
		}
	}
}
