package controlhttp

import (
	"context"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/ai-builder/controller/internal/api"
	"github.com/ai-builder/controller/internal/control/remote"
	"github.com/ai-builder/controller/internal/pgutil"
)

type RemoteProfile struct {
	Type, Name, Endpoint, Username, Namespace, Context string
	DeviceVersion, CredentialVersion                   int
	CredentialID, CredentialType, Secret               string
}

type RemoteInventory func(context.Context, string, string, bool) (RemoteProfile, error)

type RemoteTransport struct {
	Repository *remote.Repository
	Broker     *remote.Broker
	Inventory  RemoteInventory
	mu         sync.Mutex
	peers      map[string]*relayPeer
	streams    map[string]*remoteStream
	tickets    map[string]attachTicket
}

func NewRemote(repo *remote.Repository, broker *remote.Broker) *RemoteTransport {
	return &RemoteTransport{Repository: repo, Broker: broker, peers: make(map[string]*relayPeer), streams: make(map[string]*remoteStream), tickets: make(map[string]attachTicket)}
}

func remoteTransport(r *http.Request) error {
	if r.TLS != nil {
		return nil
	}
	peer, _, err := net.SplitHostPort(r.RemoteAddr)
	host := r.Host
	if parsed, _, err := net.SplitHostPort(host); err == nil {
		host = parsed
	}
	if err == nil && net.ParseIP(peer).IsLoopback() && (strings.EqualFold(host, "localhost") || net.ParseIP(strings.Trim(host, "[]")).IsLoopback()) {
		return nil
	}
	return problem(400, "HTTPS_REQUIRED", "Remote-resource credentials and streams require HTTPS/WSS outside loopback.")
}

func (h *Handler) remoteAccount(r api.Registrar, pattern string, write bool, fn Endpoint) {
	h.account(r, pattern, Account, write, func(req *http.Request, a Actor, raw []byte) (int, any, error) {
		if err := remoteTransport(req); err != nil {
			return 0, nil, err
		}
		if write && req.Header.Get("X-AIBuilder-Request") != "1" {
			return 0, nil, problem(403, "BROWSER_HEADER_REQUIRED", "Send X-AIBuilder-Request: 1.")
		}
		return fn(req, a, raw)
	})
}

func (h *Handler) registerRemote(r api.Registrar) {
	repo := h.Remote.Repository
	h.remoteAccount(r, "GET /api/v1/device-resources/{id}/remote-settings", false, func(req *http.Request, a Actor, _ []byte) (int, any, error) {
		id, user := req.PathValue("id"), a.Principal.UserID
		if _, err := h.Remote.Inventory(req.Context(), user, id, false); err != nil {
			return 0, nil, err
		}
		value, err := repo.Settings(req.Context(), user, id)
		return 200, map[string]any{"settings": value}, err
	})
	h.remoteAccount(r, "POST /api/v1/device-resources/{id}/remote-settings", true, func(req *http.Request, a Actor, raw []byte) (int, any, error) {
		var in struct {
			ExpectedVersion   int64  `json:"expectedVersion"`
			ExecutorMachineID string `json:"executorMachineId"`
		}
		if err := decode(raw, &in); err != nil {
			return 0, nil, err
		}
		ctx, id, user := req.Context(), req.PathValue("id"), a.Principal.UserID
		if _, err := h.Remote.Inventory(ctx, user, id, false); err != nil {
			return 0, nil, err
		}
		settings, err := repo.Settings(ctx, user, id)
		if err != nil {
			return 0, nil, err
		}
		settings.ExecutorMachineID, settings.Version = in.ExecutorMachineID, in.ExpectedVersion
		value, err := repo.UpdateSettings(ctx, user, settings)
		return 200, map[string]any{"settings": value}, err
	})
	h.remoteAccount(r, "GET /api/v1/remote-sessions", false, func(req *http.Request, a Actor, _ []byte) (int, any, error) {
		list, err := repo.Sessions(req.Context(), a.Principal.UserID, req.URL.Query().Get("deviceId"), h.now())
		return 200, map[string]any{"sessions": list}, err
	})
	h.remoteAccount(r, "GET /api/v1/remote-sessions/{id}", false, func(req *http.Request, a Actor, _ []byte) (int, any, error) {
		value, err := repo.Session(req.Context(), a.Principal.UserID, req.PathValue("id"), h.now())
		return 200, map[string]any{"session": value}, err
	})
	h.remoteAccount(r, "GET /api/v1/remote-operations/{id}", false, func(req *http.Request, a Actor, _ []byte) (int, any, error) {
		value, err := repo.Operation(req.Context(), a.Principal.UserID, req.PathValue("id"), h.now())
		return 200, map[string]any{"operation": value}, err
	})
	h.remoteAccount(r, "POST /api/v1/remote-sessions/{id}/delete", true, func(req *http.Request, a Actor, raw []byte) (int, any, error) {
		epoch, err := remoteExpectedEpoch(raw)
		if err != nil {
			return 0, nil, err
		}
		id := req.PathValue("id")
		value, err := repo.Session(req.Context(), a.Principal.UserID, id, h.now())
		if err != nil {
			return 0, nil, err
		}
		if epoch != value.Epoch {
			return 0, nil, problem(409, "EPOCH_CHANGED", "Reload the current remote session.")
		}
		deletion, err := repo.DeleteSession(req.Context(), a.Principal.UserID, id, epoch, h.now())
		if err == nil {
			pgutil.AfterCommit(req.Context(), func() { h.Remote.discard(id) })
		}
		return 200, map[string]any{"deleted": deletion}, err
	})
	h.remoteAccount(r, "POST /api/v1/device-resources/{id}/ssh-trust", true, h.acceptRemoteHostKey)
	h.remoteAccount(r, "POST /api/v1/device-resources/{id}/remote-sessions", true, h.openRemoteSession)
	h.remoteAccount(r, "POST /api/v1/device-resources/{id}/kubernetes/query", true, h.remoteOperation(false))
	h.remoteAccount(r, "POST /api/v1/device-resources/{id}/kubernetes/actions", true, h.remoteOperation(true))
	h.remoteAccount(r, "POST /api/v1/remote-sessions/{id}/attach", true, h.remoteTicket)
	h.remoteAccount(r, "POST /api/v1/remote-sessions/{id}/close", true, h.closeRemoteSession)
	r.HandleHTTP("GET /api/v1/machines/{id}/remote-relay", h.serveRelay)
	r.HandleHTTP("GET /api/v1/remote-sessions/{id}/stream", h.serveRemoteBrowser)
}

func (h *Handler) openRemoteSession(r *http.Request, a Actor, raw []byte) (int, any, error) {
	var in struct {
		ExpectedDeviceVersion   int    `json:"expectedDeviceVersion"`
		ExpectedSettingsVersion *int64 `json:"expectedSettingsVersion"`
		ExecutorMachineID       string `json:"executorMachineId"`
		ExpectedInstanceID      string `json:"expectedInstanceId"`
		remoteOpen
	}
	if err := decode(raw, &in); err != nil {
		return 0, nil, err
	}
	if err := validateRemoteOpen(&in.remoteOpen); err != nil {
		return 0, nil, err
	}
	ctx, user, id := r.Context(), a.Principal.UserID, r.PathValue("id")
	if in.remoteOpen.remoteGrant != (remoteGrant{}) || in.remoteOpen.Namespace != "" {
		return 0, nil, invalid("Connection settings are taken from the device profile.")
	}
	p, err := h.Remote.Inventory(ctx, user, id, true)
	if err != nil {
		return 0, nil, err
	}
	settings, err := h.Remote.Repository.Settings(ctx, user, id)
	if err != nil {
		return 0, nil, err
	}
	if in.ExpectedDeviceVersion != p.DeviceVersion || in.ExpectedSettingsVersion == nil || *in.ExpectedSettingsVersion != settings.Version {
		return 0, nil, problem(409, "RESOURCE_CHANGED", "Reload the connection profile and relay settings.")
	}
	if in.Kind == "ssh" && p.Type != "ssh" || in.Kind != "ssh" && p.Type != "kubernetes" {
		return 0, nil, invalid("Session kind must match the connection profile.")
	}
	if in.Target != nil && p.Namespace != "" && in.Target.Namespace != p.Namespace {
		return 0, nil, problem(403, "FORBIDDEN", "The profile is restricted to another namespace.")
	}
	peer := h.Remote.peer(in.ExecutorMachineID)
	if peer == nil || peer.relay.InstanceID != in.ExpectedInstanceID || peer.owner != user {
		return 0, nil, problem(409, "RELAY_OFFLINE", "The authorized executor relay is offline.")
	}
	in.remoteOpen.remoteGrant = remoteGrant{Endpoint: p.Endpoint, Username: p.Username, Context: p.Context, Credential: remoteCredential{Type: p.CredentialType, Secret: p.Secret}, SSHHostKeyFingerprint: settings.SSHHostKeyFingerprint}
	in.remoteOpen.Namespace = p.Namespace
	now := h.now()
	s, err := h.Remote.Broker.OpenSession(ctx, newID("remote_"), remote.Snapshot{SettingsVersion: settings.Version, OwnerID: user, DeviceID: id, DeviceVersion: p.DeviceVersion, CredentialID: p.CredentialID, CredentialVersion: p.CredentialVersion, MachineID: peer.relay.MachineID, InstanceID: peer.relay.InstanceID, RelayGeneration: peer.relay.Generation}, settings.Version, remote.SessionDetails{DeviceName: p.Name, Title: p.Name, Kind: in.Kind, Target: in.Target}, now, now.Add(8*time.Hour))
	if err != nil {
		return 0, nil, err
	}
	pgutil.AfterCommit(ctx, func() {
		h.Remote.addStream(s.ID)
		if !peer.send(relayFrame{Type: "start_session", SessionID: s.ID, Epoch: s.Epoch, Open: &in.remoteOpen}) {
			h.Remote.discard(s.ID)
		}
	})
	return 202, map[string]any{"session": s}, nil
}

func (h *Handler) closeRemoteSession(r *http.Request, a Actor, raw []byte) (int, any, error) {
	epoch, err := remoteExpectedEpoch(raw)
	if err != nil {
		return 0, nil, err
	}
	s, err := h.Remote.Repository.Session(r.Context(), a.Principal.UserID, r.PathValue("id"), h.now())
	if err != nil {
		return 0, nil, err
	}
	if epoch != s.Epoch {
		return 0, nil, problem(409, "EPOCH_CHANGED", "Reload the current remote session.")
	}
	if s.Status != "active" && s.Status != "connecting" {
		return 200, map[string]any{"session": s}, nil
	}
	peer := h.Remote.peer(s.ExecutorMachineID)
	if peer == nil || peer.relay.Generation != s.Snapshot.RelayGeneration {
		return 0, nil, problem(409, "RELAY_OFFLINE", "The executor relay is offline.")
	}
	pgutil.AfterCommit(r.Context(), func() { peer.send(relayFrame{Type: "close_session", SessionID: s.ID, Epoch: s.Epoch}) })
	return 200, map[string]any{"session": s}, nil
}

func isRemotePath(path string) bool {
	return strings.HasPrefix(path, "/api/v1/remote-sessions") || strings.HasPrefix(path, "/api/v1/remote-operations") ||
		strings.HasPrefix(path, "/api/v1/device-resources/") && (strings.Contains(path, "/remote-") || strings.Contains(path, "/kubernetes/") || strings.HasSuffix(path, "/ssh-trust"))
}

func remoteExpectedEpoch(raw []byte) (int64, error) {
	var in struct {
		Epoch int64 `json:"expectedEpoch"`
	}
	if err := decode(raw, &in); err != nil {
		return 0, err
	}
	if in.Epoch < 1 || in.Epoch > 1<<53-1 {
		return 0, invalid("expectedEpoch must be a positive JavaScript-safe integer.")
	}
	return in.Epoch, nil
}

func (h *Handler) acceptRemoteHostKey(r *http.Request, a Actor, raw []byte) (int, any, error) {
	var input struct {
		ChallengeID     string `json:"challengeId"`
		SettingsVersion *int64 `json:"expectedSettingsVersion"`
		DeviceVersion   int    `json:"expectedDeviceVersion"`
	}
	if err := decode(raw, &input); err != nil {
		return 0, nil, err
	}
	ctx, user, device := r.Context(), a.Principal.UserID, r.PathValue("id")
	repo := h.Remote.Repository
	s, err := repo.Challenge(ctx, user, device, input.ChallengeID, h.now())
	if err != nil {
		return 0, nil, err
	}
	challenge := s.HostKeyChallenge
	peer := h.Remote.peer(s.ExecutorMachineID)
	if input.SettingsVersion == nil || *input.SettingsVersion != s.Snapshot.SettingsVersion ||
		input.DeviceVersion != s.Snapshot.DeviceVersion || peer == nil || peer.relay.Generation != s.Snapshot.RelayGeneration ||
		!h.now().Before(challenge.ExpiresAt) {
		return 0, nil, problem(409, "CHALLENGE_EXPIRED", "Refresh the connection and approve its current observed host key.")
	}
	if err := h.remoteFresh(ctx, s); err != nil {
		return 0, nil, err
	}
	settings, err := repo.Settings(ctx, user, device)
	if err != nil {
		return 0, nil, err
	}
	if settings.Version != *input.SettingsVersion {
		return 0, nil, problem(409, "CHALLENGE_EXPIRED", "Remote settings changed.")
	}
	settings.SSHHostKeyFingerprint = challenge.Fingerprint
	settings, err = repo.UpdateSettings(ctx, user, settings)
	return 200, map[string]any{"settings": settings}, err
}
