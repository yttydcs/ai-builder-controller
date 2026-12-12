package controlhttp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/ai-builder/controller/internal/api"
	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/control/fleet"
	"github.com/jackc/pgx/v5"
)

func (h *Handler) registerClusters(r api.Registrar) {
	for _, route := range []struct {
		pattern     string
		node, patch bool
	}{
		{"POST /api/v1/machines/clusters", false, false},
		{"PATCH /api/v1/machines/{id}/cluster-config", false, true},
		{"POST /api/v1/machines/k8s-nodes", true, false},
		{"PATCH /api/v1/machines/{id}/k8s-node", true, true},
	} {
		h.account(r, route.pattern, Account, true, h.managedMachine(route.node, route.patch))
	}
	h.account(r, "POST /api/v1/machines/{id}/reconcile", MachineOwner, true, func(req *http.Request, a Actor, _ []byte) (int, any, error) {
		ctx, id := req.Context(), req.PathValue("id")
		m, err := h.Control.Fleet.Machine(ctx, a.Principal.UserID, id, h.now())
		if err != nil {
			return 0, nil, err
		}
		if m.ClusterConfig == nil && m.K8sNodeConfig == nil {
			return 0, nil, missing()
		}
		return 200, map[string]any{"ok": true, "machine": m}, h.Control.Fleet.WakeReconciliation(ctx, id, h.now())
	})
	h.account(r, "POST /api/v1/machines/{id}/k8s-node/delete", MachineOwner, true, func(req *http.Request, a Actor, raw []byte) (int, any, error) {
		var in struct {
			DeleteStorage bool `json:"deleteStorage"`
		}
		if err := decode(raw, &in); err != nil {
			return 0, nil, err
		}
		ctx, id := req.Context(), req.PathValue("id")
		m, err := h.Control.Fleet.Machine(ctx, a.Principal.UserID, id, h.now())
		if err != nil {
			return 0, nil, err
		}
		if m.K8sNodeConfig == nil {
			return 0, nil, missing()
		}
		if err := h.Control.Fleet.SetNodeRemoval(ctx, a.Principal.UserID, id, in.DeleteStorage); err != nil {
			return 0, nil, err
		}
		if _, err := h.Control.RevokeMachine(ctx, a.Principal.UserID, id, h.now()); err != nil {
			return 0, nil, err
		}
		m.Revoked, m.Online = true, false
		return 200, map[string]any{"ok": true, "machine": m}, nil
	})
}

func authorizeKubernetesDevice(ctx context.Context, tx pgx.Tx, owner, deviceID string) error {
	var id string
	err := tx.QueryRow(ctx, `SELECT id FROM aib_res_records WHERE id=$1 AND record->>'ownerId'=$2 
		AND record->>'kind'='device_resource' AND record#>>'{connection,type}'='kubernetes' FOR SHARE`, deviceID, owner).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return invalid("deviceResourceId must reference an owned Kubernetes device resource.")
	}
	return err
}

func (h *Handler) managedMachine(node, patch bool) Endpoint {
	return func(req *http.Request, a Actor, raw []byte) (int, any, error) {
		var in struct {
			Name            *string         `json:"name"`
			Description     *string         `json:"description"`
			Cluster         json.RawMessage `json:"clusterConfig"`
			Node            json.RawMessage `json:"k8sNodeConfig"`
			Harnesses       []fleet.Harness `json:"harnesses"`
			ExpectedVersion *int64          `json:"expectedVersion"`
		}
		if err := decode(raw, &in); err != nil {
			return 0, nil, err
		}
		ctx, owner := req.Context(), a.Principal.UserID
		m := fleet.ManagedMachine{ID: req.PathValue("id"), Harnesses: in.Harnesses}
		status := 201
		if patch {
			old, err := h.Control.Fleet.Machine(ctx, owner, m.ID, h.now())
			if err != nil {
				return 0, nil, err
			}
			if old.OwnerID != owner || old.Revoked || node && old.K8sNodeConfig == nil || !node && old.ClusterConfig == nil {
				return 0, nil, missing()
			}
			m.Name, m.Description, m.ExpectedVersion, m.Cluster, m.Node = old.Name, old.Description, old.MetadataVersion, old.ClusterConfig, old.K8sNodeConfig
			status = 200
		}
		if in.Name != nil {
			m.Name = *in.Name
		}
		if in.Description != nil {
			m.Description = *in.Description
		}
		if in.ExpectedVersion != nil {
			m.ExpectedVersion = *in.ExpectedVersion
		}
		settings, err := h.Control.Identity.Settings(ctx)
		if err != nil {
			return 0, nil, err
		}
		image := settings.NodeUpdate.DefaultWorkerImage
		if image == "" {
			image = "ai-builder-agent-worker:latest"
		}
		if node {
			if !patch {
				m.Node = &fleet.K8sNodeConfig{Namespace: "ai-builder-agents", Image: image, ImagePullPolicy: "IfNotPresent", Capacity: 6, StorageSizeGiB: 20}
			}
			if len(in.Node) != 0 {
				if err := decode(in.Node, m.Node); err != nil {
					return 0, nil, err
				}
			} else if !patch {
				return 0, nil, invalid("k8sNodeConfig is required.")
			}
		} else {
			if !patch {
				m.Cluster = &fleet.ClusterConfig{Namespace: "ai-builder-agents", Image: image, ImagePullPolicy: "IfNotPresent", IdleTTLSeconds: 600, WorkspaceStorage: "platform"}
			}
			if len(in.Cluster) != 0 {
				if err := decode(in.Cluster, m.Cluster); err != nil {
					return 0, nil, err
				}
			} else if !patch {
				return 0, nil, invalid("clusterConfig is required.")
			}
			if m.Cluster.WorkspaceStorage == "pvc" {
				if m.Cluster.WorkspaceStorageAccessMode == "" {
					m.Cluster.WorkspaceStorageAccessMode = "rwo"
				}
				if m.Cluster.StorageSizeGiB == 0 {
					m.Cluster.StorageSizeGiB = 20
				}
			}
		}
		value, changes, err := h.Control.Fleet.PutManagedMachine(ctx, owner, m, authorizeKubernetesDevice, h.now())
		if err == nil {
			h.changes(req, changes)
		}
		return status, map[string]any{"machine": value}, err
	}
}

func (h *Handler) clusterView(ctx context.Context, m *fleet.Machine) error {
	if m.ClusterConfig == nil || m.Revoked {
		return nil
	}
	now := h.now()
	workers, err := h.Control.Fleet.ClusterWorkers(ctx, m.ID, now)
	if err != nil {
		return err
	}
	status := map[string]any{}
	if len(m.ClusterStatus) > 0 {
		if err := json.Unmarshal(m.ClusterStatus, &status); err != nil {
			return err
		}
	}
	ready := 0
	for _, w := range workers {
		if (w.Phase == "ready" || w.Phase == "busy") && w.Online {
			ready++
		}
	}
	_, _, err = h.deviceRelay(ctx, m.OwnerID, m.ClusterConfig.DeviceResourceID, "", "")
	var unavailable *contract.Problem
	if err != nil && (!errors.As(err, &unavailable) || unavailable.Status >= 500) {
		return err
	}
	m.Online = ready > 0 || err == nil
	status["workers"], status["readyReplicas"], status["relayConnected"] = workers, ready, err == nil
	m.ClusterStatus, err = json.Marshal(status)
	return err
}
