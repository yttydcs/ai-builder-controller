package controlhttp

import (
	"context"
	"encoding/json"
	"time"

	"github.com/ai-builder/controller/internal/control/remote"
)

// RunKubernetesTask sends a reconciler-owned task through a current relay.
func (h *Handler) RunKubernetesTask(ctx context.Context, owner, deviceID, exclude, kind string, pod *RemoteClusterPodSpec, node *RemoteClusterNodeSpec) (json.RawMessage, error) {
	peer, settings, err := h.deviceRelay(ctx, owner, deviceID, "", exclude)
	if err != nil {
		return nil, err
	}
	profile, err := h.Remote.Inventory(ctx, owner, deviceID, true)
	if err != nil {
		return nil, err
	}
	if profile.Type != "kubernetes" || profile.Namespace != "" && (pod != nil && pod.Namespace != profile.Namespace || node != nil && node.Namespace != profile.Namespace) {
		return nil, problem(403, "FORBIDDEN", "The task is outside the connection profile.")
	}
	request := remoteRequest{Kind: kind, ClusterPod: pod, ClusterNode: node}
	return h.runRelayOperation(ctx, owner, deviceID, peer, settings, profile, request, nil)
}

func (h *Handler) deviceRelay(ctx context.Context, owner, deviceID, preferred, avoid string) (*relayPeer, remote.Settings, error) {
	transport := h.Remote
	settings, err := transport.Repository.Settings(ctx, owner, deviceID)
	if err != nil {
		return nil, settings, err
	}
	machines, err := h.Control.Fleet.List(ctx, owner, h.now())
	if err != nil {
		return nil, settings, err
	}
	var peer *relayPeer
	for _, m := range machines {
		if m.OwnerID != owner || !m.Online || m.Kind == "kubernetes_cluster" || settings.ExecutorMachineID != "" && m.ID != settings.ExecutorMachineID {
			continue
		}
		next := transport.peer(m.ID)
		if next == nil || next.relay.InstanceID != m.InstanceID || next.owner != owner {
			continue
		}
		if peer == nil || peer.relay.MachineID == avoid {
			peer = next
		}
		if m.ID == preferred {
			return next, settings, nil
		}
	}
	if peer == nil {
		return nil, settings, problem(409, "RELAY_OFFLINE", "The authorized executor relay is offline.")
	}
	return peer, settings, nil
}

func (h *Handler) runRelayOperation(ctx context.Context, owner, deviceID string, peer *relayPeer, settings remote.Settings, profile RemoteProfile, request remoteRequest, verify func() error) (json.RawMessage, error) {
	transport := h.Remote
	now := h.now()
	snapshot := remote.Snapshot{OwnerID: owner, DeviceID: deviceID, DeviceVersion: profile.DeviceVersion, CredentialID: profile.CredentialID,
		CredentialVersion: profile.CredentialVersion, MachineID: peer.relay.MachineID, InstanceID: peer.relay.InstanceID, RelayGeneration: peer.relay.Generation}
	op, err := transport.Broker.OpenOperation(ctx, newID("remoteop_"), snapshot, settings.Version, remote.OperationInput{Kind: request.Kind}, now, now.Add(65*time.Second))
	if err != nil {
		return nil, err
	}
	request.remoteGrant = remoteGrant{Endpoint: profile.Endpoint, Username: profile.Username, Context: profile.Context,
		Credential: remoteCredential{Type: profile.CredentialType, Secret: profile.Secret}, SSHHostKeyFingerprint: settings.SSHHostKeyFingerprint}
	if verify != nil {
		if err := verify(); err != nil {
			return nil, err
		}
	}
	if !peer.send(relayFrame{Type: "run_operation", OperationID: op.ID, Request: &request}) {
		return nil, problem(409, "RELAY_OFFLINE", "The authorized executor relay disconnected.")
	}
	defer peer.send(relayFrame{Type: "cancel_operation", OperationID: op.ID})
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		value, err := transport.Repository.Operation(ctx, owner, op.ID, h.now())
		if err != nil {
			return nil, err
		}
		if verify != nil {
			if err := verify(); err != nil {
				return nil, err
			}
		}
		switch value.Status {
		case "succeeded":
			return value.Result, nil
		case "failed", "unknown":
			return nil, problem(422, "REMOTE_OPERATION_FAILED", "The relay could not finish the operation.")
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-peer.ctx.Done():
			return nil, problem(409, "RELAY_OFFLINE", "The authorized executor relay disconnected.")
		case <-tick.C:
		}
	}
}
