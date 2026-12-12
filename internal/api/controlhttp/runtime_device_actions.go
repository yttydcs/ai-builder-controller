package controlhttp

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ai-builder/controller/internal/api"
	"github.com/ai-builder/controller/internal/control"
	"github.com/ai-builder/controller/internal/control/remote"
	"github.com/ai-builder/controller/internal/control/sessions"
)

type runtimeDeviceInput struct {
	Kind           string                 `json:"kind,omitempty"`
	Namespace      string                 `json:"namespace,omitempty"`
	Limit          int                    `json:"limit,omitempty"`
	PodName        string                 `json:"podName,omitempty"`
	Container      string                 `json:"container,omitempty"`
	TailLines      *int64                 `json:"tailLines,omitempty"`
	Command        string                 `json:"command,omitempty"`
	Argv           []string               `json:"argv,omitempty"`
	TimeoutSeconds int                    `json:"timeoutSeconds,omitempty"`
	Action         string                 `json:"action,omitempty"`
	Target         *remote.WorkloadTarget `json:"target,omitempty"`
	Replicas       *int32                 `json:"replicas,omitempty"`
	Method         string                 `json:"method,omitempty"`
	Path           string                 `json:"path,omitempty"`
	Body           string                 `json:"body,omitempty"`
}

func deviceRequest(view RuntimeDevice, action string, in runtimeDeviceInput) (*remoteRequest, bool, string, error) {
	q := &remoteRequest{TimeoutSeconds: in.TimeoutSeconds, Namespace: in.Namespace}
	if view.Namespace != "" && q.Namespace != "" && q.Namespace != view.Namespace {
		return nil, false, "", problem(403, "FORBIDDEN", "The device only permits its configured namespace.")
	}
	if q.Namespace == "" {
		q.Namespace = view.Namespace
	}
	if q.TimeoutSeconds == 0 {
		q.TimeoutSeconds = 30
	}
	if q.TimeoutSeconds < 1 || q.TimeoutSeconds > 60 {
		return nil, false, "", invalid("timeoutSeconds must be between 1 and 60.")
	}
	gated := action == "exec" || action == "logs" && view.Type == "ssh"
	if view.Mode == "read_only" && gated {
		return nil, false, "", problem(403, "DEVICE_READ_ONLY", "This device binding only permits read-only queries and Kubernetes logs.")
	}
	tail := int64(200)
	if in.TailLines != nil {
		tail = *in.TailLines
	}
	if action == "logs" && (tail < 1 || tail > 2000) {
		return nil, false, "", invalid("tailLines must be between 1 and 2000.")
	}
	summary := action
	switch view.Type {
	case "ssh":
		q.Kind, q.Command = "ssh_exec", in.Command
		if action == "logs" {
			if !strings.HasPrefix(in.Path, "/") || strings.ContainsAny(in.Path, "\x00\r\n") || len(in.Path) > 4096 {
				return nil, false, "", invalid("SSH logs require an absolute file path.")
			}
			q.Command = "tail -n " + strconv.FormatInt(tail, 10) + " -- '" + strings.ReplaceAll(in.Path, "'", "'\\''") + "'"
		}
		if strings.TrimSpace(q.Command) == "" || len(q.Command) > 32768 || strings.ContainsRune(q.Command, 0) {
			return nil, false, "", invalid("SSH exec requires a command of at most 32 KiB without NUL.")
		}
		summary = q.Command
	case "http":
		q.Kind, q.Method, q.Path, q.Body = "http_request", strings.ToUpper(in.Method), in.Path, in.Body
		if action == "logs" {
			return nil, false, "", invalid("HTTP devices support query and exec.")
		}
		if q.Method == "" && action == "query" {
			q.Method = "GET"
		}
		if action == "query" && q.Method != "GET" && q.Method != "HEAD" || action == "exec" && q.Method != "POST" && q.Method != "PUT" && q.Method != "PATCH" && q.Method != "DELETE" {
			return nil, false, "", invalid("Use GET/HEAD for query or POST/PUT/PATCH/DELETE for exec.")
		}
		if q.Path != "" && (!strings.HasPrefix(q.Path, "/") || strings.HasPrefix(q.Path, "//")) || strings.ContainsAny(q.Path, "\x00\r\n\\#") || len(q.Path) > 4096 || len(q.Body) > 128<<10 || action == "query" && q.Body != "" {
			return nil, false, "", invalid("Use a device-relative HTTP path and body of at most 128 KiB.")
		}
		if q.TimeoutSeconds > 30 {
			q.TimeoutSeconds = 30
		}
		summary = q.Method + " " + q.Path
	case "kubernetes":
		switch action {
		case "query":
			q.Kind, q.Limit = in.Kind, in.Limit
			if q.Kind == "" {
				q.Kind = "namespaces"
			}
			switch q.Kind {
			case "namespaces", "workloads", "pods", "services", "nodes":
			default:
				return nil, false, "", invalid("Unsupported Kubernetes query kind.")
			}
			if q.Limit < 0 || q.Limit > 200 {
				return nil, false, "", invalid("limit must be between 1 and 200, or omitted.")
			}
		case "logs", "exec":
			if in.Action != "" {
				if action != "exec" || in.Target == nil || in.Action != "restart" && in.Action != "scale" || in.Action == "scale" && (in.Replicas == nil || *in.Replicas < 0 || *in.Replicas > 1000) {
					return nil, false, "", invalid("Kubernetes actions require restart/scale, a target and valid replicas for scale.")
				}
				q.Kind, q.Action, q.Target, q.Replicas = "kubernetes_action", in.Action, in.Target, in.Replicas
				if q.Target.Namespace == "" {
					target := *q.Target
					target.Namespace = q.Namespace
					q.Target = &target
				}
				if q.Target.UID == "" || q.Target.ResourceVersion == "" || !remoteDNS(q.Target.Name, 253) || !remoteDNS(q.Target.Namespace, 63) ||
					view.Namespace != "" && q.Target.Namespace != view.Namespace {
					return nil, false, "", invalid("Choose an exact workload UID and resource version within the device namespace.")
				}
				q.ConfirmScaleToZero = true
				summary = in.Action + " " + q.Target.Kind + "/" + q.Target.Namespace + "/" + q.Target.Name
				if in.Replicas != nil {
					summary += " replicas=" + strconv.Itoa(int(*in.Replicas))
				}
			} else {
				if in.PodName == "" || action == "exec" && len(in.Argv) == 0 {
					return nil, false, "", invalid("Kubernetes logs/exec require podName; exec also requires argv.")
				}
				q.Kind, q.Argv = "kubernetes_"+action, in.Argv
				q.Pod = &remote.PodTarget{Namespace: q.Namespace, PodName: in.PodName, Container: in.Container}
				q.Logs = &remoteLogOptions{TailLines: &tail}
				summary = action + " " + q.Namespace + "/" + in.PodName + " " + strings.Join(in.Argv, " ")
			}
		}
	}
	return q, gated, summary, nil
}

func (h *Handler) runtimeDeviceAccess(r *http.Request, id string) (runtimeActor, RuntimeDevice, error) {
	a, err := h.runtimeActor(r)
	if err != nil {
		return runtimeActor{}, RuntimeDevice{}, err
	}
	user := a.account.Principal.UserID
	var source *sessions.Session
	if a.secret != "" {
		source = &a.source
		user = a.source.OwnerID
	}
	devices, err := h.RuntimeDevices(r.Context(), user, source)
	if err != nil {
		return a, RuntimeDevice{}, err
	}
	i := slices.IndexFunc(devices, func(d RuntimeDevice) bool { return d.ID == id })
	if i < 0 {
		return a, RuntimeDevice{}, missing()
	}
	return a, devices[i], nil
}

func (h *Handler) runtimeDeviceAction(action string) func(http.ResponseWriter, *http.Request, []byte) {
	return func(w http.ResponseWriter, r *http.Request, raw []byte) {
		if err := remoteTransport(r); err != nil {
			api.WriteError(w, err)
			return
		}
		var in runtimeDeviceInput
		if err := decode(raw, &in); err != nil {
			api.WriteError(w, err)
			return
		}
		id := r.PathValue("id")
		actor, device, err := h.runtimeDeviceAccess(r, id)
		if err != nil {
			api.WriteError(w, err)
			return
		}
		ctx := r.Context()
		owner := device.OwnerID
		if action == "query" && device.Type == "ssh" {
			settings, err := h.Remote.Repository.Settings(ctx, owner, id)
			respond(w, 200, map[string]any{"device": device, "hostKeyReady": settings.SSHHostKeyFingerprint != ""}, err)
			return
		}
		request, gated, summary, err := deviceRequest(device, action, in)
		if err != nil {
			api.WriteError(w, err)
			return
		}
		verify := func() error {
			latest, current, err := h.runtimeDeviceAccess(r, id)
			if err != nil {
				return err
			}
			if latest.source.ID != actor.source.ID || current.Version != device.Version || current.Mode != device.Mode || current.OwnerID != device.OwnerID {
				return problem(409, "RESOURCE_CHANGED", "The device grant changed while the operation was pending.")
			}
			if gated && latest.source.ProjectID != "" {
				role, err := h.Control.Identity.Role(ctx, latest.source.OwnerID, latest.source.ProjectID)
				if err != nil {
					return err
				}
				if role == "" || role == "viewer" {
					return problem(403, "PROJECT_READ_ONLY", "This project role cannot execute device commands.")
				}
			}
			return nil
		}
		if err := verify(); err != nil {
			api.WriteError(w, err)
			return
		}
		preferred := actor.source.Target().MachineID
		peer, settings, err := h.deviceRelay(ctx, owner, id, preferred, "")
		if err != nil {
			api.WriteError(w, err)
			return
		}
		profile, err := h.Remote.Inventory(ctx, owner, id, true)
		if err != nil {
			api.WriteError(w, err)
			return
		}
		if device.Version != profile.DeviceVersion {
			api.WriteError(w, problem(409, "RESOURCE_CHANGED", "Reload the device profile."))
			return
		}
		if device.Type == "ssh" && settings.SSHHostKeyFingerprint == "" {
			api.WriteError(w, problem(409, "HOST_KEY_UNKNOWN", "Confirm this device's SSH host key first."))
			return
		}
		if gated && device.Mode == "ask" && actor.secret != "" {
			_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(160 * time.Second))
			if profile.Secret != "" {
				summary = strings.ReplaceAll(summary, profile.Secret, "[redacted]")
			}
			if err := h.awaitDeviceApproval(r, actor, device, summary, verify); err != nil {
				api.WriteError(w, err)
				return
			}
			current, err := h.Remote.Inventory(ctx, owner, id, false)
			if err != nil {
				api.WriteError(w, err)
				return
			}
			if current.DeviceVersion != profile.DeviceVersion || current.CredentialID != profile.CredentialID || current.CredentialVersion != profile.CredentialVersion {
				api.WriteError(w, problem(409, "RESOURCE_CHANGED", "The approved connection profile changed."))
				return
			}
		}
		ctx, cancel := context.WithTimeout(ctx, 65*time.Second)
		defer cancel()
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(66 * time.Second))
		result, err := h.runRelayOperation(ctx, owner, id, peer, settings, profile, *request, verify)
		if errors.Is(err, context.DeadlineExceeded) {
			err = problem(504, "TIMEOUT", "The device did not confirm the operation. Verify its outcome before retrying.")
		}
		respond(w, 200, result, err)
	}
}

func (h *Handler) awaitDeviceApproval(r *http.Request, a runtimeActor, d RuntimeDevice, summary string, verify func() error) error {
	repo := h.Control.Sessions
	now := h.now()
	const approvalTime = 90 * time.Second
	label := []rune(summary)
	title := "设备 " + d.Name + ": " + string(label[:min(len(label), 512)])
	id, changes, err := repo.RequestDeviceApproval(r.Context(), a.secret, title, map[string]any{
		"deviceId": d.ID, "deviceName": d.Name, "deviceType": d.Type, "commandSummary": summary,
	}, now.Add(approvalTime), now)
	if err != nil {
		return err
	}
	h.Control.Publish(changes)
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		changes, err := repo.ResolveDeviceApproval(ctx, a.source.OwnerID, a.source.ID, id, "deny", true, h.now())
		if err != nil {
			slog.Warn("close unanswered device approval", "request", id, "error", err)
			return
		}
		h.Control.Publish(changes)
	}()
	ctx, cancel := context.WithTimeout(r.Context(), approvalTime)
	defer cancel()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		wake, release := h.Control.Runtime.Watch(control.WakeKey{Kind: "device_approval", ID: id})
		status, err := repo.DeviceApproval(ctx, a.source.ID, id, h.now())
		if err == nil {
			err = verify()
		}
		if err != nil {
			release()
			return err
		}
		switch status {
		case "allow":
			release()
			return nil
		case "deny":
			release()
			return problem(403, "PERMISSION_DENIED", "The device operation was denied or expired.")
		}
		select {
		case <-ctx.Done():
			release()
			return problem(403, "PERMISSION_DENIED", "The device operation was canceled or expired.")
		case <-wake:
		case <-tick.C:
		}
		release()
	}
}
