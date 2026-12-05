package agentplatform

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
)

type remotePeer struct {
	conn                             *websocket.Conn
	ctx                              context.Context
	cancel                           context.CancelFunc
	machineID, instanceID, tokenHash string
	generation                       string
	out                              chan []byte
	mu                               sync.Mutex
	queued                           int
}

func (peer *remotePeer) send(value any) bool {
	raw, err := json.Marshal(value)
	if err != nil || len(raw) > remoteMessageLimit {
		return false
	}
	peer.mu.Lock()
	defer peer.mu.Unlock()
	if peer.ctx.Err() != nil || peer.queued+len(raw) > 8<<20 {
		return false
	}
	select {
	case peer.out <- raw:
		peer.queued += len(raw)
		return true
	default:
		return false
	}
}
func (peer *remotePeer) writeLoop() {
	for {
		select {
		case <-peer.ctx.Done():
			return
		case raw := <-peer.out:
			if raw == nil {
				_ = peer.conn.Close(websocket.StatusNormalClosure, "Remote session ended")
				peer.cancel()
				return
			}
			ctx, cancel := context.WithTimeout(peer.ctx, 10*time.Second)
			err := peer.conn.Write(ctx, websocket.MessageText, raw)
			cancel()
			peer.mu.Lock()
			peer.queued -= len(raw)
			peer.mu.Unlock()
			if err != nil {
				peer.cancel()
				return
			}
		}
	}
}
func (peer *remotePeer) finish() {
	select {
	case peer.out <- nil:
	default:
		peer.cancel()
		_ = peer.conn.CloseNow()
	}
}

type remoteBrowser struct {
	peer                *remotePeer
	ownerID, cookieHash string
	sessionID           string
	epoch               int64
}
type remoteBuffer struct {
	finishedAt   time.Time
	exit         *RemoteEnvelope
	frames       []RemoteEnvelope
	bytes        int
	sequence     int64
	clients      map[*remoteBrowser]bool
	lastActivity time.Time
}

func (broker *remoteBroker) attachAllowedLocked(rec *remoteSessionRecord) bool {
	if rec == nil || rec.DeletedAt != nil {
		return false
	}
	if remoteLive(rec.Session.Status) {
		return broker.s.remoteSnapshotFreshLocked(rec.Snapshot) && broker.connected(rec.Snapshot.MachineID, rec.Snapshot.InstanceID)
	}
	if rec.Session.Kind != "kubernetes_logs" || rec.Session.Status != "closed" || !broker.s.remoteSnapshotAuthorizedLocked(rec.Snapshot) {
		return false
	}
	broker.mu.Lock()
	defer broker.mu.Unlock()
	buffer := broker.buffers[rec.Session.ID]
	return buffer != nil && !buffer.finishedAt.IsZero() && broker.s.now().Sub(buffer.finishedAt) < 5*time.Minute
}

type remoteTicket struct {
	ownerID, cookieHash, sessionID string
	epoch                          int64
	expires                        time.Time
}
type remoteChallenge struct {
	value                  RemoteHostKeyChallenge
	snapshot               remoteSnapshot
	sessionID, operationID string
	settingsVersion        int64
	settingsExecutor       string
}
type remoteCachedResult struct {
	owner   string
	data    json.RawMessage
	expires time.Time
}
type remoteBroker struct {
	s                 *Server
	mu                sync.Mutex
	peers             map[string]*remotePeer
	buffers           map[string]*remoteBuffer
	tickets           map[string]remoteTicket
	challenges        map[string]remoteChallenge
	results           map[string]remoteCachedResult
	runtimeOperations map[string]runtimeRemoteOperation
	resultBytes       int
	ctx               context.Context
	cancel            context.CancelFunc
	wake              chan struct{}
	wg                sync.WaitGroup
}

func (s *Server) initRemote() error {
	ctx, cancel := context.WithCancel(context.Background())
	s.remote = &remoteBroker{s: s, peers: map[string]*remotePeer{}, buffers: map[string]*remoteBuffer{}, tickets: map[string]remoteTicket{}, challenges: map[string]remoteChallenge{}, results: map[string]remoteCachedResult{}, ctx: ctx, cancel: cancel, wake: make(chan struct{}, 1)}
	hasDevicePermissions := false
	for _, record := range s.store.state.Sessions {
		for id := range record.PendingPermissions {
			if strings.HasPrefix(id, "devperm_") {
				hasDevicePermissions = true
			}
		}
	}
	if s.store.state.Remote != nil || hasDevicePermissions {
		if err := s.remoteCommitLocked(func(next *state) error {
			// HTTP waiters do not survive a Controller restart; never leave their
			// old inline approvals pending or replay the associated operation.
			for _, record := range next.Sessions {
				if err := s.denyDevicePermissions(next, record); err != nil {
					return err
				}
			}
			now := s.now().UTC()
			for _, rec := range next.Remote.Sessions {
				if remoteLive(rec.Session.Status) {
					rec.Session.Status = "lost"
					rec.Session.ErrorCode = "CONTROLLER_RESTARTED"
					rec.Session.Error = "Controller 已重启，请新建远程会话。"
					rec.Session.UpdatedAt = now
				}
			}
			for _, rec := range next.Remote.Operations {
				if !remoteMutation(rec.Operation.Kind) && rec.Operation.Status == "succeeded" {
					rec.Operation.Status = "expired"
					rec.Operation.ErrorCode = "RESULT_EXPIRED"
					rec.Operation.Error = "查询结果仅保存在内存中，请重新查询。"
					rec.Operation.UpdatedAt = now
				}
				if rec.Operation.Status == "pending" {
					rec.Operation.Status = "expired"
					if remoteMutation(rec.Operation.Kind) {
						rec.Operation.Status = "unknown"
					}
					rec.Operation.ErrorCode = "UNKNOWN_OUTCOME"
					rec.Operation.Error = remoteErrorMessage("UNKNOWN_OUTCOME")
					rec.Operation.UpdatedAt = now
				}
			}
			return nil
		}); err != nil {
			cancel()
			return err
		}
	}
	s.remote.wg.Add(1)
	go func() {
		defer s.remote.wg.Done()
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				s.remote.reconcile()
			case <-s.remote.wake:
				s.remote.reconcile()
			}
		}
	}()
	return nil
}
func (broker *remoteBroker) close() {
	if broker == nil {
		return
	}
	broker.cancel()
	broker.mu.Lock()
	for _, peer := range broker.peers {
		peer.cancel()
		_ = peer.conn.CloseNow()
	}
	for _, buffer := range broker.buffers {
		for client := range buffer.clients {
			client.peer.cancel()
			_ = client.peer.conn.CloseNow()
		}
	}
	broker.mu.Unlock()
	broker.wg.Wait()
}
func (broker *remoteBroker) invalidate() {
	select {
	case broker.wake <- struct{}{}:
	default:
	}
}
func (broker *remoteBroker) connected(machineID, instance string) bool {
	broker.mu.Lock()
	defer broker.mu.Unlock()
	peer := broker.peers[machineID]
	return peer != nil && peer.instanceID == instance && peer.ctx.Err() == nil
}
func (broker *remoteBroker) peer(machineID, instance string) *remotePeer {
	broker.mu.Lock()
	defer broker.mu.Unlock()
	peer := broker.peers[machineID]
	if peer == nil || peer.instanceID != instance || peer.ctx.Err() != nil {
		return nil
	}
	return peer
}
func (broker *remoteBroker) generation(machineID, instance string) string {
	if peer := broker.peer(machineID, instance); peer != nil {
		return peer.generation
	}
	return ""
}
func (broker *remoteBroker) issueTicket(p principal, session RemoteSession) (string, time.Time, error) {
	broker.mu.Lock()
	defer broker.mu.Unlock()
	now := broker.s.now().UTC()
	for key, value := range broker.tickets {
		if !now.Before(value.expires) {
			delete(broker.tickets, key)
		}
	}
	if len(broker.tickets) >= 1024 {
		return "", time.Time{}, problem(429, "ATTACH_LIMIT", "Wait for existing attach tickets to expire.")
	}
	ticket, err := newID("attach_")
	if err != nil {
		return "", time.Time{}, err
	}
	expires := now.Add(30 * time.Second)
	broker.tickets[digest([]byte(ticket))] = remoteTicket{ownerID: p.UserID, cookieHash: digest([]byte(p.CookieToken)), sessionID: session.ID, epoch: session.Epoch, expires: expires}
	return ticket, expires, nil
}
func (broker *remoteBroker) challenge(id string) (remoteChallenge, bool) {
	broker.mu.Lock()
	defer broker.mu.Unlock()
	value, ok := broker.challenges[id]
	return value, ok
}
func (broker *remoteBroker) removeChallenge(id string) {
	broker.mu.Lock()
	delete(broker.challenges, id)
	broker.mu.Unlock()
}
func (broker *remoteBroker) publicSession(value RemoteSession) RemoteSession {
	broker.mu.Lock()
	defer broker.mu.Unlock()
	for _, challenge := range broker.challenges {
		if challenge.sessionID == value.ID && broker.s.now().Before(challenge.value.ExpiresAt) {
			copy := challenge.value
			value.HostKeyChallenge = &copy
			break
		}
	}
	return value
}
func (broker *remoteBroker) publicOperation(value RemoteOperation) RemoteOperation {
	broker.mu.Lock()
	defer broker.mu.Unlock()
	if !remoteMutation(value.Kind) && value.Status == "succeeded" {
		if result, ok := broker.results[value.ID]; ok && broker.s.now().Before(result.expires) {
			value.Result = result.data
		} else {
			value.Status = "expired"
			value.ErrorCode = "RESULT_EXPIRED"
			value.Error = "内存中的查询结果已过期，请重新查询。"
		}
	}
	for _, challenge := range broker.challenges {
		if challenge.operationID == value.ID && broker.s.now().Before(challenge.value.ExpiresAt) {
			copy := challenge.value
			value.HostKeyChallenge = &copy
			break
		}
	}
	return value
}
func (broker *remoteBroker) canCacheLocked(owner string, size int) bool {
	broker.mu.Lock()
	defer broker.mu.Unlock()
	now := broker.s.now()
	ownerBytes := 0
	for id, result := range broker.results {
		if !now.Before(result.expires) {
			broker.resultBytes -= len(result.data)
			delete(broker.results, id)
		} else if result.owner == owner {
			ownerBytes += len(result.data)
		}
	}
	return broker.resultBytes+size <= 128<<20 && ownerBytes+size <= 32<<20
}
func (broker *remoteBroker) cacheLocked(id, owner string, raw json.RawMessage) {
	broker.mu.Lock()
	defer broker.mu.Unlock()
	broker.results[id] = remoteCachedResult{owner: owner, data: append(json.RawMessage(nil), raw...), expires: broker.s.now().Add(5 * time.Minute)}
	broker.resultBytes += len(raw)
}
func (broker *remoteBroker) broadcast(session RemoteSession) {
	value := broker.publicSession(session)
	broker.mu.Lock()
	defer broker.mu.Unlock()
	buffer := broker.buffers[session.ID]
	if buffer == nil {
		return
	}
	for client := range buffer.clients {
		if !client.peer.send(map[string]any{"type": "state", "session": value}) {
			client.peer.cancel()
		}
	}
}
func (broker *remoteBroker) endSession(id string, snapshot remoteSnapshot, epoch int64, status string) {
	if peer := broker.peer(snapshot.MachineID, snapshot.InstanceID); peer != nil {
		if !peer.send(RemoteEnvelope{Type: "close_session", SessionID: id, Epoch: epoch}) {
			peer.cancel()
		}
	}
	broker.s.store.mu.Lock()
	if broker.s.store.state.Remote != nil {
		if rec := broker.s.store.state.Remote.Sessions[id]; rec != nil {
			broker.broadcast(rec.Session)
		}
	}
	broker.s.store.mu.Unlock()
	broker.mu.Lock()
	if buffer := broker.buffers[id]; buffer != nil {
		buffer.frames = nil
		buffer.bytes = 0
		for client := range buffer.clients {
			client.peer.finish()
		}
		delete(broker.buffers, id)
	}
	for key, ticket := range broker.tickets {
		if ticket.sessionID == id {
			delete(broker.tickets, key)
		}
	}
	broker.mu.Unlock()
}
func (broker *remoteBroker) startSession(session RemoteSession, snapshot remoteSnapshot, open *RemoteOpen) {
	broker.s.store.mu.Lock()
	broker.s.resources.mu.Lock()
	rec := broker.s.store.state.Remote.Sessions[session.ID]
	fresh := rec != nil && rec.DeletedAt == nil && rec.Session.Status == "connecting" && rec.Session.Epoch == session.Epoch && broker.s.remoteSnapshotFreshLocked(snapshot)
	peer := broker.peer(snapshot.MachineID, snapshot.InstanceID)
	if fresh && peer != nil {
		broker.mu.Lock()
		broker.buffers[session.ID] = &remoteBuffer{clients: map[*remoteBrowser]bool{}, lastActivity: broker.s.now()}
		broker.mu.Unlock()
		fresh = peer.send(RemoteEnvelope{Type: "start_session", SessionID: session.ID, Epoch: session.Epoch, Open: open})
	} else {
		fresh = false
	}
	broker.s.resources.mu.Unlock()
	broker.s.store.mu.Unlock()
	if !fresh {
		broker.invalidate()
	}
}

// Deletion discards only retained browser data; it must never close a Node
// process. The HTTP transaction already required a terminal session state.
func (broker *remoteBroker) discardDeletedSession(id string) {
	broker.mu.Lock()
	defer broker.mu.Unlock()
	if buffer := broker.buffers[id]; buffer != nil {
		for client := range buffer.clients {
			client.peer.cancel()
		}
		delete(broker.buffers, id)
	}
	for key, ticket := range broker.tickets {
		if ticket.sessionID == id {
			delete(broker.tickets, key)
		}
	}
	for key, challenge := range broker.challenges {
		if challenge.sessionID == id {
			delete(broker.challenges, key)
		}
	}
}

func remoteSessionRetainedAt(rec *remoteSessionRecord) time.Time {
	if rec.DeletedAt != nil {
		return *rec.DeletedAt
	}
	return rec.Session.UpdatedAt
}
func (broker *remoteBroker) runOperation(operation RemoteOperation, snapshot remoteSnapshot, request *RemoteRequest) {
	broker.s.store.mu.Lock()
	broker.s.resources.mu.Lock()
	peer := broker.peer(snapshot.MachineID, snapshot.InstanceID)
	sent := broker.s.remoteSnapshotFreshLocked(snapshot) && peer != nil
	if sent {
		sent = peer.send(RemoteEnvelope{Type: "run_operation", OperationID: operation.ID, Request: request})
	}
	if !sent {
		if err := broker.s.remoteCommitLocked(func(next *state) error {
			if rec := next.Remote.Operations[operation.ID]; rec != nil && rec.Operation.Status == "pending" {
				rec.Operation.Status = "failed"
				rec.Operation.ErrorCode = "RELAY_OFFLINE"
				rec.Operation.Error = remoteErrorMessage("RELAY_OFFLINE")
				rec.Operation.UpdatedAt = broker.s.now().UTC()
			}
			return nil
		}); err != nil {
			slog.Error("persist remote operation delivery failure")
		}
	}
	broker.s.resources.mu.Unlock()
	broker.s.store.mu.Unlock()
}
func remotePublicCode(code string) string {
	switch code {
	case "RESULT_TOO_LARGE":
		return "RESULT_LIMIT"
	case "SSH_HOST_KEY_UNKNOWN":
		return "HOST_KEY_UNKNOWN"
	case "SSH_HOST_KEY_CHANGED":
		return "HOST_KEY_CHANGED"
	case "SSH_AUTH_FAILED":
		return "AUTH_FAILED"
	case "MUTATION_UNKNOWN":
		return "UNKNOWN_OUTCOME"
	case "KUBERNETES_FORBIDDEN":
		return "RBAC_FORBIDDEN"
	case "UNAUTHORIZED", "KUBERNETES_UNAUTHORIZED":
		return "AUTH_FAILED"
	case "KUBERNETES_CONFLICT":
		return "CONFLICT"
	}
	switch code {
	case "RESULT_LIMIT", "LIMIT", "HOST_KEY_UNKNOWN", "HOST_KEY_CHANGED", "HOST_KEY_UNAVAILABLE", "HOST_KEY_REJECTED", "SSH_UNREACHABLE", "SSH_SESSION_FAILED", "SSH_PTY_REJECTED", "SSH_SHELL_REJECTED", "SSH_CONNECTION_LOST", "REMOTE_EXIT", "FORBIDDEN", "RBAC_FORBIDDEN", "CONFLICT", "NOT_FOUND", "TARGET_REPLACED", "INVALID_CREDENTIAL", "AUTH_FAILED", "RELAY_OFFLINE", "PROFILE_CHANGED", "TIMEOUT", "EXPIRED", "UNKNOWN_OUTCOME", "UNSUPPORTED", "INVALID_TARGET", "CONNECTION_FAILED", "PROTOCOL_ERROR":
		return code
	}
	return "CONNECTION_FAILED"
}
func (broker *remoteBroker) acceptChallengeLocked(snapshot remoteSnapshot, sessionID, operationID string, value *RemoteHostKeyChallenge) bool {
	if value == nil {
		return true
	}
	device := broker.s.resources.state.Records[snapshot.DeviceID]
	if device.Connection == nil || device.Connection.Type != "ssh" || !safeID(value.ID) || !validRemoteFingerprint(value.Fingerprint) || value.PreviousFingerprint != "" && !validRemoteFingerprint(value.PreviousFingerprint) {
		return false
	}
	endpoint, err := url.Parse(device.Connection.Endpoint)
	if err != nil {
		return false
	}
	port := 22
	if endpoint.Port() != "" {
		port, _ = strconv.Atoi(endpoint.Port())
	}
	now := broker.s.now()
	if value.Host != endpoint.Hostname() || value.Port != port || !now.Before(value.ExpiresAt) || value.ExpiresAt.After(now.Add(2*time.Minute)) {
		return false
	}
	broker.mu.Lock()
	defer broker.mu.Unlock()
	if len(broker.challenges) >= 512 {
		return false
	}
	if previous, exists := broker.challenges[value.ID]; exists && (previous.snapshot != snapshot || previous.sessionID != sessionID || previous.operationID != operationID) {
		return false
	}
	settings := remoteSettingsFor(&broker.s.store.state, snapshot.DeviceID)
	if settings.SSHHostKeyFingerprint != "" && value.PreviousFingerprint != "" && value.PreviousFingerprint != settings.SSHHostKeyFingerprint {
		return false
	}
	if settings.ExecutorMachineID != "" && settings.ExecutorMachineID != snapshot.MachineID {
		return false
	}
	broker.challenges[value.ID] = remoteChallenge{value: *value, snapshot: snapshot, sessionID: sessionID, operationID: operationID, settingsVersion: settings.Version, settingsExecutor: settings.ExecutorMachineID}
	return true
}
func (broker *remoteBroker) reconcile() {
	s := broker.s
	s.store.mu.Lock()
	s.resources.mu.Lock()
	defer s.store.mu.Unlock()
	defer s.resources.mu.Unlock()
	now := s.now().UTC()
	var end []*remoteSessionRecord
	var cancelOps []*remoteOperationRecord
	prune := false
	broker.mu.Lock()
	for id, result := range broker.results {
		if !now.Before(result.expires) {
			broker.resultBytes -= len(result.data)
			delete(broker.results, id)
		}
	}
	for key, ticket := range broker.tickets {
		if !now.Before(ticket.expires) {
			delete(broker.tickets, key)
		}
	}
	for key, value := range broker.challenges {
		if !now.Before(value.value.ExpiresAt) {
			delete(broker.challenges, key)
		}
	}
	for _, buffer := range broker.buffers {
		for client := range buffer.clients {
			session, ok := s.store.state.AccountSessions[client.cookieHash]
			if !ok || session.UserID != client.ownerID || !now.Before(session.ExpiresAt) {
				client.peer.cancel()
			}
		}
	}
	if s.store.state.Remote != nil {
		for id, buffer := range broker.buffers {
			rec := s.store.state.Remote.Sessions[id]
			keepLog := rec != nil && rec.DeletedAt == nil && rec.Session.Kind == "kubernetes_logs" && rec.Session.Status == "closed" && s.remoteSnapshotAuthorizedLocked(rec.Snapshot) && !buffer.finishedAt.IsZero() && now.Sub(buffer.finishedAt) < 5*time.Minute
			if rec == nil || !remoteLive(rec.Session.Status) && !keepLog {
				for client := range buffer.clients {
					client.peer.finish()
				}
				delete(broker.buffers, id)
			}
		}
	}
	for id, peer := range broker.peers {
		machine := s.store.state.Machines[id]
		if machine == nil || machine.Machine.Revoked || machine.Machine.InstanceID != peer.instanceID || machine.TokenHash != peer.tokenHash {
			peer.cancel()
		}
	}
	broker.mu.Unlock()
	if s.store.state.Remote == nil {
		return
	}
	for id := range s.store.state.Remote.Settings {
		if s.resources.state.Records[id].Kind != "device_resource" {
			prune = true
			break
		}
	}
	for _, rec := range s.store.state.Remote.Sessions {
		if !remoteLive(rec.Session.Status) {
			if now.Sub(remoteSessionRetainedAt(rec)) > 7*24*time.Hour {
				prune = true
			}
			continue
		}
		invalid := !s.remoteSnapshotFreshLocked(rec.Snapshot) || !broker.connected(rec.Snapshot.MachineID, rec.Snapshot.InstanceID)
		broker.mu.Lock()
		buffer := broker.buffers[rec.Session.ID]
		idle := buffer != nil && (len(buffer.clients) == 0 && now.Sub(buffer.lastActivity) > 5*time.Minute || now.Sub(buffer.lastActivity) > 2*time.Hour) || now.Sub(rec.Session.CreatedAt) > 8*time.Hour
		broker.mu.Unlock()
		if invalid || idle {
			end = append(end, rec)
		}
	}
	for _, rec := range s.store.state.Remote.Operations {
		retention := 5 * time.Minute
		if remoteMutation(rec.Operation.Kind) {
			retention = 7 * 24 * time.Hour
		}
		if rec.Operation.Status != "pending" && now.Sub(rec.Operation.UpdatedAt) > retention {
			prune = true
		}
		if rec.Operation.Status == "pending" && (!s.remoteSnapshotFreshLocked(rec.Snapshot) || !broker.connected(rec.Snapshot.MachineID, rec.Snapshot.InstanceID) || !now.Before(rec.ExpiresAt)) {
			cancelOps = append(cancelOps, rec)
		}
	}
	if len(end) == 0 && len(cancelOps) == 0 && !prune {
		return
	}
	err := s.remoteCommitLocked(func(next *state) error {
		if prune {
			for id := range next.Remote.Settings {
				if s.resources.state.Records[id].Kind != "device_resource" {
					delete(next.Remote.Settings, id)
				}
			}
			for id, rec := range next.Remote.Sessions {
				if !remoteLive(rec.Session.Status) && now.Sub(remoteSessionRetainedAt(rec)) > 7*24*time.Hour {
					if rec.DeletedAt == nil {
						delete(next.Replays, rec.ReplayKey)
					}
					delete(next.Remote.Sessions, id)
				}
			}
			for id, rec := range next.Remote.Operations {
				retention := 5 * time.Minute
				if remoteMutation(rec.Operation.Kind) {
					retention = 7 * 24 * time.Hour
				}
				if rec.Operation.Status != "pending" && now.Sub(rec.Operation.UpdatedAt) > retention {
					delete(next.Replays, rec.ReplayKey)
					delete(next.Remote.Operations, id)
				}
			}
		}
		for _, rec := range end {
			value := next.Remote.Sessions[rec.Session.ID]
			value.Session.Status = "lost"
			value.Session.ErrorCode = "RELAY_OFFLINE"
			if !s.remoteSnapshotFreshLocked(value.Snapshot) {
				value.Session.ErrorCode = "PROFILE_CHANGED"
			}
			value.Session.Error = remoteErrorMessage(value.Session.ErrorCode)
			value.Session.UpdatedAt = now
		}
		for _, rec := range cancelOps {
			value := next.Remote.Operations[rec.Operation.ID]
			value.Operation.Status = "expired"
			value.Operation.ErrorCode = "EXPIRED"
			if remoteMutation(value.Operation.Kind) {
				value.Operation.Status = "unknown"
				value.Operation.ErrorCode = "UNKNOWN_OUTCOME"
			}
			value.Operation.Error = remoteErrorMessage(value.Operation.ErrorCode)
			value.Operation.UpdatedAt = now
		}
		return nil
	})
	if err != nil {
		slog.Error("persist remote resource lifecycle")
		return
	}
	for _, rec := range end {
		value := s.store.state.Remote.Sessions[rec.Session.ID]
		broker.broadcast(value.Session)
		if peer := broker.peer(rec.Snapshot.MachineID, rec.Snapshot.InstanceID); peer != nil {
			if !peer.send(RemoteEnvelope{Type: "close_session", SessionID: rec.Session.ID, Epoch: rec.Session.Epoch}) {
				peer.cancel()
			}
		}
		broker.mu.Lock()
		if buffer := broker.buffers[rec.Session.ID]; buffer != nil {
			for client := range buffer.clients {
				client.peer.finish()
			}
			delete(broker.buffers, rec.Session.ID)
		}
		broker.mu.Unlock()
	}
	for _, rec := range cancelOps {
		if peer := broker.peer(rec.Snapshot.MachineID, rec.Snapshot.InstanceID); peer != nil {
			if !peer.send(RemoteEnvelope{Type: "cancel_operation", OperationID: rec.Operation.ID}) {
				peer.cancel()
			}
		}
	}
}
func (broker *remoteBroker) nodeFrame(peer *remotePeer, frame RemoteEnvelope) error {
	if frame.ErrorCode != "" {
		frame.ErrorCode = remotePublicCode(frame.ErrorCode)
	}
	s := broker.s
	s.store.mu.Lock()
	s.resources.mu.Lock()
	defer s.store.mu.Unlock()
	defer s.resources.mu.Unlock()
	machine := s.store.state.Machines[peer.machineID]
	if machine == nil || machine.Machine.Revoked || machine.Machine.InstanceID != peer.instanceID || machine.TokenHash != peer.tokenHash || broker.peer(peer.machineID, peer.instanceID) != peer {
		return errors.New("relay identity changed")
	}
	if frame.Open != nil || frame.Request != nil || frame.ProtocolVersion != 0 || frame.InstanceID != "" || frame.Cols != 0 || frame.Rows != 0 {
		return errors.New("invalid inbound relay fields")
	}
	if frame.ExitCode != nil && (*frame.ExitCode < -1 || *frame.ExitCode > 65535) {
		return errors.New("invalid remote exit code")
	}
	if frame.Type == "operation_result" && strings.HasPrefix(frame.OperationID, "devop_") {
		return broker.runtimeResultLocked(peer, frame)
	}
	if s.store.state.Remote == nil {
		return errors.New("unknown remote identity")
	}
	if frame.Type == "operation_result" {
		rec := s.store.state.Remote.Operations[frame.OperationID]
		if rec == nil || rec.Snapshot.MachineID != peer.machineID || rec.Snapshot.InstanceID != peer.instanceID || frame.SessionID != "" || frame.Session != nil || frame.Data != "" || frame.Epoch != 0 || frame.Sequence != 0 || frame.ExitCode != nil {
			return errors.New("foreign operation result")
		}
		if rec.Operation.Status != "pending" {
			return nil
		}
		if !s.remoteSnapshotFreshLocked(rec.Snapshot) || !s.now().Before(rec.ExpiresAt) {
			broker.invalidate()
			return nil
		}
		code := remotePublicCode(frame.ErrorCode)
		success := frame.ErrorCode == ""
		if success {
			var err error
			if remoteMutation(rec.Operation.Kind) {
				err = validateRemoteActionResult(frame.Result, rec.Target)
				if err == nil && rec.Operation.Kind == "scale" {
					var result RemoteActionResult
					_ = json.Unmarshal(frame.Result, &result)
					if rec.Replicas == nil || result.Replicas == nil || *rec.Replicas != *result.Replicas {
						err = errors.New("scale receipt does not match requested replicas")
					}
				}
			} else {
				err = validateRemoteQueryResult(frame.Result)
				if err == nil {
					var result RemoteQueryResult
					_ = json.Unmarshal(frame.Result, &result)
					if !remoteResultScope(rec.Operation.Kind, rec.Namespace, result) {
						err = errors.New("query result exceeds its requested scope")
					}
				}
			}
			if err != nil {
				return err
			}
		} else if len(frame.Result) != 0 {
			return errors.New("failed operation cannot carry a result")
		}
		if frame.HostKeyChallenge != nil {
			return errors.New("Kubernetes operation cannot carry an SSH challenge")
		}
		cache := success && !remoteMutation(rec.Operation.Kind)
		cacheAvailable := !cache || broker.canCacheLocked(rec.Snapshot.OwnerID, len(frame.Result))
		err := s.remoteCommitLocked(func(next *state) error {
			value := next.Remote.Operations[frame.OperationID]
			value.Operation.Status = "succeeded"
			value.Operation.UpdatedAt = s.now().UTC()
			if success {
				if remoteMutation(value.Operation.Kind) {
					value.Operation.Result = frame.Result
				} else if !cacheAvailable {
					value.Operation.Status = "expired"
					value.Operation.ErrorCode = "RESULT_LIMIT"
					value.Operation.Error = "查询结果缓存已满，请等待缓存过期后重试。"
				}
			} else {
				value.Operation.Status = "failed"
				value.Operation.ErrorCode = code
				value.Operation.Error = remoteErrorMessage(code)
				if remoteMutation(value.Operation.Kind) && code == "UNKNOWN_OUTCOME" {
					value.Operation.Status = "unknown"
				}
			}
			return nil
		})
		if err == nil && cache && cacheAvailable {
			broker.cacheLocked(rec.Operation.ID, rec.Snapshot.OwnerID, frame.Result)
		}
		return err
	}
	rec := s.store.state.Remote.Sessions[frame.SessionID]
	if rec == nil || rec.Snapshot.MachineID != peer.machineID || rec.Snapshot.InstanceID != peer.instanceID || rec.Session.Epoch != frame.Epoch || frame.OperationID != "" || len(frame.Result) != 0 {
		return errors.New("foreign session frame")
	}
	if rec.DeletedAt != nil {
		return nil
	}
	if !remoteLive(rec.Session.Status) {
		if rec.Session.Kind == "kubernetes_logs" && rec.Session.Status == "closed" && frame.Type == "exit" && frame.Data == "" && frame.Session == nil && frame.HostKeyChallenge == nil {
			broker.mu.Lock()
			if buffer := broker.buffers[rec.Session.ID]; buffer != nil {
				copy := frame
				buffer.exit = &copy
				for client := range buffer.clients {
					if !client.peer.send(frame) {
						client.peer.cancel()
					}
					client.peer.finish()
				}
			}
			broker.mu.Unlock()
		}
		return nil
	}
	if !s.remoteSnapshotFreshLocked(rec.Snapshot) {
		broker.invalidate()
		return nil
	}
	switch frame.Type {
	case "output":
		if frame.Session != nil || frame.HostKeyChallenge != nil || frame.ErrorCode != "" || frame.Message != "" || frame.ExitCode != nil {
			return errors.New("invalid output fields")
		}
		return broker.outputLocked(rec, frame)
	case "session_state", "exit":
		if frame.Data != "" || frame.Sequence != 0 {
			return errors.New("invalid state fields")
		}
		status := "closed"
		if frame.Type == "exit" && frame.ErrorCode != "" {
			status = "failed"
		}
		if frame.Type == "session_state" {
			if frame.Session == nil || !remoteSessionStatus(frame.Session.Status) || frame.ExitCode != nil {
				return errors.New("invalid session state")
			}
			status = frame.Session.Status
		} else if frame.Session != nil || frame.HostKeyChallenge != nil {
			return errors.New("invalid exit fields")
		}
		if status == "connecting" && rec.Session.Status == "active" {
			return errors.New("remote state cannot return to connecting")
		}
		if frame.ErrorCode != "" && status != "failed" && status != "lost" {
			return errors.New("errors require a failed or lost session")
		}
		if frame.HostKeyChallenge != nil && (frame.ErrorCode != "HOST_KEY_UNKNOWN" && frame.ErrorCode != "HOST_KEY_CHANGED" || !broker.acceptChallengeLocked(rec.Snapshot, rec.Session.ID, "", frame.HostKeyChallenge)) {
			return errors.New("invalid SSH host-key challenge")
		}
		err := s.remoteCommitLocked(func(next *state) error {
			value := next.Remote.Sessions[frame.SessionID]
			value.Session.Status = status
			value.Session.UpdatedAt = s.now().UTC()
			if frame.ErrorCode != "" {
				value.Session.ErrorCode = remotePublicCode(frame.ErrorCode)
				value.Session.Error = remoteErrorMessage(value.Session.ErrorCode)
			}
			return nil
		})
		if err != nil {
			return err
		}
		updated := s.store.state.Remote.Sessions[frame.SessionID].Session
		if updated.Kind == "kubernetes_logs" && updated.Status == "closed" {
			broker.mu.Lock()
			if buffer := broker.buffers[frame.SessionID]; buffer != nil {
				buffer.finishedAt = s.now()
				exit := RemoteEnvelope{Type: "exit", SessionID: frame.SessionID, Epoch: frame.Epoch, ExitCode: frame.ExitCode}
				buffer.exit = &exit
			}
			broker.mu.Unlock()
		}
		broker.broadcast(updated)
		if frame.Type == "exit" || updated.Kind == "kubernetes_logs" && updated.Status == "closed" {
			broker.mu.Lock()
			if buffer := broker.buffers[frame.SessionID]; buffer != nil {
				for client := range buffer.clients {
					if !client.peer.send(RemoteEnvelope{Type: "exit", SessionID: frame.SessionID, Epoch: frame.Epoch, ExitCode: frame.ExitCode}) {
						client.peer.cancel()
					}
					if updated.Kind == "kubernetes_logs" && updated.Status == "closed" {
						client.peer.finish()
					}
				}
			}
			broker.mu.Unlock()
		}
		return nil
	default:
		return errors.New("unsupported relay frame")
	}
}
