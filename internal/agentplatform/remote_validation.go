package agentplatform

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
)

func remoteLive(status string) bool { return status == "connecting" || status == "active" }
func remoteSessionStatus(status string) bool {
	return remoteLive(status) || status == "closed" || status == "failed" || status == "lost"
}
func remoteMutation(kind string) bool { return kind == "restart" || kind == "scale" }
func remoteQueryKind(kind string) bool {
	switch kind {
	case "overview", "namespaces", "workloads", "pods", "services", "nodes":
		return true
	}
	return false
}
func remoteKind(kind string) bool {
	return kind == "ssh" || kind == "kubernetes_exec" || kind == "kubernetes_logs"
}
func remoteDNS(value string, maximum int) bool {
	if len(value) < 1 || len(value) > maximum || value[0] == '-' || value[len(value)-1] == '-' || value[0] == '.' || value[len(value)-1] == '.' {
		return false
	}
	for _, c := range value {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '.') {
			return false
		}
	}
	return true
}
func remoteOpaque(value string, max int) bool {
	return label(value, max) && !strings.ContainsAny(value, " /\\")
}
func remoteWorkloadKind(kind string) bool {
	return kind == "Deployment" || kind == "StatefulSet" || kind == "DaemonSet" || kind == "Job" || kind == "CronJob"
}
func validRemoteTarget(target *RemoteWorkloadTarget, write bool) bool {
	return target != nil && remoteWorkloadKind(target.Kind) && remoteDNS(target.Namespace, 63) && remoteDNS(target.Name, 253) && remoteOpaque(target.UID, 128) && (target.ResourceVersion == "" && !write || remoteOpaque(target.ResourceVersion, 128))
}
func validPodTarget(target *RemotePodTarget) bool {
	return target != nil && remoteDNS(target.Namespace, 63) && remoteDNS(target.PodName, 253) && remoteOpaque(target.PodUID, 128) && remoteDNS(target.Container, 253)
}
func validRemoteDimensions(cols, rows int) bool {
	return cols >= 2 && cols <= 500 && rows >= 1 && rows <= 300
}
func validRemoteFingerprint(value string) bool {
	if !strings.HasPrefix(value, "SHA256:") {
		return false
	}
	decoded, err := base64.RawStdEncoding.DecodeString(strings.TrimPrefix(value, "SHA256:"))
	return err == nil && len(decoded) == 32
}
func validateRemoteOpen(open *RemoteOpen) error {
	if !remoteKind(open.Kind) {
		return invalid("Use ssh, kubernetes_exec or kubernetes_logs.")
	}
	if open.Kind == "ssh" {
		if open.Target != nil || len(open.Command) != 0 || open.Logs != nil {
			return invalid("SSH opens the native shell and does not accept container or command fields.")
		}
	} else if !validPodTarget(open.Target) {
		return invalid("Select a namespace, exact Pod UID and container.")
	}
	if open.Kind == "kubernetes_logs" {
		if len(open.Command) != 0 || open.Cols != 0 || open.Rows != 0 {
			return invalid("Logs do not accept terminal dimensions or commands.")
		}
		if open.Logs == nil {
			open.Logs = &RemoteLogOptions{}
		}
		if open.Logs.TailLines == nil {
			value := int64(500)
			open.Logs.TailLines = &value
		}
		if *open.Logs.TailLines < 1 || *open.Logs.TailLines > 10000 {
			return invalid("tailLines must be between 1 and 10000.")
		}
		return nil
	}
	if open.Logs != nil {
		return invalid("Log options require kubernetes_logs.")
	}
	if open.Cols == 0 {
		open.Cols = 80
	}
	if open.Rows == 0 {
		open.Rows = 24
	}
	if !validRemoteDimensions(open.Cols, open.Rows) {
		return invalid("Terminal dimensions require cols 2..500 and rows 1..300.")
	}
	if open.Kind == "kubernetes_exec" {
		if len(open.Command) < 1 || len(open.Command) > 64 {
			return invalid("Exec requires an explicit command array of 1..64 arguments.")
		}
		bytes := 0
		for _, arg := range open.Command {
			if !bounded(arg, 4096) {
				return invalid("Exec arguments must be bounded UTF-8 without NUL.")
			}
			bytes += len(arg)
		}
		if open.Command[0] == "" || bytes > 16384 {
			return invalid("Exec command must be nonempty and at most 16KiB.")
		}
	}
	return nil
}
func validateRemoteRequest(request *RemoteRequest) error {
	if request.Kind == "action" {
		if !remoteMutation(request.Action) || !validRemoteTarget(request.Target, true) {
			return invalid("Select an exact workload UID/resourceVersion and restart or scale.")
		}
		if request.Target.Kind != "Deployment" && request.Target.Kind != "StatefulSet" && request.Target.Kind != "DaemonSet" {
			return invalid("Only Deployment/StatefulSet or DaemonSet restart is supported.")
		}
		if request.Action == "scale" {
			if request.Target.Kind == "DaemonSet" || request.Replicas == nil || *request.Replicas < 0 || *request.Replicas > 1000 || *request.Replicas == 0 && !request.ConfirmScaleToZero {
				return invalid("Scale requires replicas 0..1000; scaling to zero requires explicit confirmation.")
			}
		} else if request.Replicas != nil || request.ConfirmScaleToZero {
			return invalid("Restart does not accept replicas.")
		}
		if request.Namespace != "" || request.Limit != 0 || request.ContinueToken != "" {
			return invalid("Actions do not accept query options.")
		}
		return nil
	}
	if !remoteQueryKind(request.Kind) || request.Action != "" || request.Replicas != nil || request.ConfirmScaleToZero {
		return invalid("Use a supported typed Kubernetes query.")
	}
	if request.Namespace != "" && !remoteDNS(request.Namespace, 63) || !bounded(request.ContinueToken, 8192) {
		return invalid("Invalid namespace or continuation token.")
	}
	if request.Target != nil && (request.Kind != "pods" || !validRemoteTarget(request.Target, false) || request.Namespace != "" && request.Namespace != request.Target.Namespace) {
		return invalid("A workload target applies only to a matching namespace Pod query.")
	}
	if (request.Kind == "nodes" || request.Kind == "namespaces") && request.Namespace != "" {
		return invalid("This query is cluster scoped.")
	}
	if request.Limit == 0 {
		request.Limit = 100
	}
	if request.Limit < 1 || request.Limit > 200 {
		return invalid("limit must be 1..200.")
	}
	return nil
}
func validRemoteObject(object RemoteObject, namespace bool) bool {
	return remoteDNS(object.Name, 253) && remoteOpaque(object.UID, 128) && remoteOpaque(object.ResourceVersion, 128) && (namespace && remoteDNS(object.Namespace, 63) || !namespace && object.Namespace == "")
}
func validateRemoteQueryResult(raw json.RawMessage) error {
	if len(raw) == 0 || len(raw) > remoteResultLimit {
		return errors.New("remote query result is missing or too large")
	}
	var result RemoteQueryResult
	if strictDecode(raw, &result) != nil || result.SampledAt.IsZero() || !bounded(result.NextContinue, 8192) {
		return errors.New("invalid remote query result")
	}
	if !remoteRequiredResultFields(raw) {
		return errors.New("remote result omits required measured fields")
	}
	count := len(result.Namespaces) + len(result.Workloads) + len(result.Pods) + len(result.Services) + len(result.Nodes)
	if count > 1000 || len(result.Namespaces) > 200 || len(result.Workloads) > 200 || len(result.Pods) > 200 || len(result.Services) > 200 || len(result.Nodes) > 200 {
		return errors.New("remote query contains too many entries")
	}
	for _, item := range result.Namespaces {
		if !validRemoteObject(item, false) {
			return errors.New("invalid namespace metadata")
		}
	}
	for _, item := range result.Workloads {
		if !validRemoteObject(item.RemoteObject, true) || !remoteWorkloadKind(item.Kind) || item.DesiredReplicas < 0 || item.ReadyReplicas < 0 || item.AvailableReplicas < 0 {
			return errors.New("invalid workload metadata")
		}
	}
	for _, item := range result.Pods {
		if !validRemoteObject(item.RemoteObject, true) || !optionalInventoryLabel(item.Phase, 64) || len(item.Containers) > 256 || len(item.Owners) > 16 || item.ReadyContainers < 0 || item.TotalContainers < 0 || item.ReadyContainers > item.TotalContainers || item.RestartCount < 0 {
			return errors.New("invalid Pod metadata")
		}
		for _, owner := range item.Owners {
			if !label(owner.Kind, 128) || !remoteDNS(owner.Name, 253) || !remoteOpaque(owner.UID, 128) {
				return errors.New("invalid Pod owner")
			}
		}
		for _, container := range item.Containers {
			if !remoteDNS(container.Name, 253) || !optionalInventoryLabel(container.Image, 2048) || !optionalInventoryLabel(container.Reason, 256) || container.RestartCount < 0 || container.State != "running" && container.State != "waiting" && container.State != "terminated" && container.State != "unknown" {
				return errors.New("invalid container metadata")
			}
		}
	}
	for _, item := range result.Services {
		if !validRemoteObject(item.RemoteObject, true) || !label(item.Type, 64) || !optionalInventoryLabel(item.ClusterIP, 128) || len(item.Ports) > 100 {
			return errors.New("invalid service metadata")
		}
		for _, port := range item.Ports {
			if !optionalInventoryLabel(port.Name, 63) || port.Port < 1 || port.Port > 65535 || port.Protocol != "TCP" && port.Protocol != "UDP" && port.Protocol != "SCTP" || !optionalInventoryLabel(port.TargetPort, 128) {
				return errors.New("invalid service port")
			}
		}
	}
	for _, item := range result.Nodes {
		if !validRemoteObject(item.RemoteObject, false) || len(item.Roles) > 32 || !optionalInventoryLabel(item.KubeletVersion, 128) || !optionalInventoryLabel(item.OSImage, 256) {
			return errors.New("invalid node metadata")
		}
		for _, role := range item.Roles {
			if !label(role, 128) {
				return errors.New("invalid node role")
			}
		}
	}
	if result.Counts != nil {
		c := result.Counts
		if result.Partial || result.NextContinue != "" || c.Pods < 0 || c.Workloads < 0 || c.TotalContainers < 0 || c.RunningContainers < 0 || c.ReadyContainers < 0 || c.RunningContainers > c.TotalContainers || c.ReadyContainers > c.TotalContainers || c.Pods > 1000000 || c.Workloads > 1000000 || c.TotalContainers > 1000000 {
			return errors.New("partial results cannot advertise global counts")
		}
	}
	return nil
}
func remoteRequiredResultFields(raw json.RawMessage) bool {
	var top map[string]json.RawMessage
	if json.Unmarshal(raw, &top) != nil {
		return false
	}
	present := func(object map[string]json.RawMessage, keys ...string) bool {
		for _, key := range keys {
			value, ok := object[key]
			if !ok || string(value) == "null" {
				return false
			}
		}
		return true
	}
	if !present(top, "sampledAt", "partial") {
		return false
	}
	for _, group := range []string{"namespaces", "workloads", "pods", "services", "nodes"} {
		if len(top[group]) == 0 {
			continue
		}
		if string(top[group]) == "null" {
			return false
		}
		var items []map[string]json.RawMessage
		if json.Unmarshal(top[group], &items) != nil {
			return false
		}
		for _, item := range items {
			if !present(item, "name", "uid", "resourceVersion") {
				return false
			}
			if group == "workloads" && !present(item, "namespace", "kind", "desiredReplicas", "readyReplicas", "availableReplicas") {
				return false
			}
			if group == "pods" {
				if !present(item, "namespace", "phase", "readyContainers", "totalContainers", "restartCount", "containers") {
					return false
				}
				var containers []map[string]json.RawMessage
				if json.Unmarshal(item["containers"], &containers) != nil {
					return false
				}
				for _, container := range containers {
					if !present(container, "name", "ready", "state", "restartCount") {
						return false
					}
				}
			}
			if group == "services" && !present(item, "namespace", "type") {
				return false
			}
		}
	}
	if len(top["counts"]) > 0 {
		var counts map[string]json.RawMessage
		if json.Unmarshal(top["counts"], &counts) != nil || !present(counts, "pods", "workloads", "totalContainers", "runningContainers", "readyContainers") {
			return false
		}
	}
	return true
}
func validateRemoteState(st state) error {
	if st.Remote == nil {
		return nil
	}
	data := st.Remote
	if data.Settings == nil || data.Sessions == nil || data.Operations == nil || len(data.Sessions) > 2048 || len(data.Operations) > 512 || len(data.Settings) > 10000 {
		return errors.New("invalid remote resource state")
	}
	for id, settings := range data.Settings {
		if !safeID(id) || settings.DeviceID != id || settings.Version < 1 || settings.Version > maximumMachineMetadataVersion || settings.ExecutorMachineID != "" && !safeID(settings.ExecutorMachineID) || settings.SSHHostKeyFingerprint != "" && !validRemoteFingerprint(settings.SSHHostKeyFingerprint) {
			return errors.New("invalid remote settings")
		}
	}
	validSnapshot := func(value remoteSnapshot) bool {
		return safeID(value.RelayGeneration) && safeID(value.OwnerID) && safeID(value.DeviceID) && value.DeviceVersion > 0 && safeID(value.CredentialID) && value.CredentialVersion > 0 && safeID(value.MachineID) && safeID(value.InstanceID)
	}
	for id, rec := range data.Sessions {
		if rec == nil || rec.Session.ID != id || !safeID(id) || !remoteKind(rec.Session.Kind) || !remoteSessionStatus(rec.Session.Status) || rec.Session.Epoch < 1 || rec.Session.Epoch > maximumMachineMetadataVersion || !validSnapshot(rec.Snapshot) || rec.Session.DeviceID != rec.Snapshot.DeviceID || rec.Session.ExecutorMachineID != rec.Snapshot.MachineID || rec.Session.InstanceID != rec.Snapshot.InstanceID || !label(rec.Session.DeviceName, 128) || !label(rec.Session.Title, 256) || rec.Session.CreatedAt.IsZero() || rec.Session.UpdatedAt.Before(rec.Session.CreatedAt) || rec.Session.HostKeyChallenge != nil || !bounded(rec.Session.Error, 512) || !optionalInventoryLabel(rec.Session.ErrorCode, 128) || rec.Session.Target != nil && !validPodTarget(rec.Session.Target) {
			return errors.New("invalid remote session metadata")
		}
		if rec.DeletedAt != nil && (rec.DeletedAt.IsZero() || rec.DeletedAt.Before(rec.Session.UpdatedAt) || remoteLive(rec.Session.Status)) {
			return errors.New("invalid remote session deletion metadata")
		}
	}
	for id, rec := range data.Operations {
		if rec == nil || rec.Operation.ID != id || !safeID(id) || !validSnapshot(rec.Snapshot) || rec.Operation.DeviceID != rec.Snapshot.DeviceID || !remoteQueryKind(rec.Operation.Kind) && !remoteMutation(rec.Operation.Kind) || rec.Operation.CreatedAt.IsZero() || rec.Operation.UpdatedAt.Before(rec.Operation.CreatedAt) || rec.ExpiresAt.IsZero() || rec.Operation.HostKeyChallenge != nil || !bounded(rec.Operation.Error, 512) || !optionalInventoryLabel(rec.Operation.ErrorCode, 128) {
			return errors.New("invalid remote operation metadata")
		}
		switch rec.Operation.Status {
		case "pending", "succeeded", "failed", "unknown", "expired":
		default:
			return errors.New("invalid remote operation status")
		}
		if len(rec.Operation.Result) > 0 {
			if remoteMutation(rec.Operation.Kind) {
				if validateRemoteActionResult(rec.Operation.Result, rec.Target) != nil {
					return errors.New("invalid persisted remote action result")
				}
			} else {
				return errors.New("remote query results must remain in memory")
			}
		}
	}
	return nil
}
func validateRemoteActionResult(raw json.RawMessage, target *RemoteWorkloadTarget) error {
	var result RemoteActionResult
	if len(raw) == 0 || len(raw) > 8192 || strictDecode(raw, &result) != nil || !result.Accepted || !validRemoteTarget(&result.Target, true) || target == nil || result.Target.Kind != target.Kind || result.Target.Namespace != target.Namespace || result.Target.Name != target.Name || result.Target.UID != target.UID || result.Replicas != nil && (*result.Replicas < 0 || *result.Replicas > 1000) {
		return errors.New("invalid action receipt")
	}
	return nil
}
func remoteResultScope(kind, namespace string, result RemoteQueryResult) bool {
	if kind != "overview" && result.Counts != nil {
		return false
	}
	if kind != "overview" && (kind != "namespaces" && len(result.Namespaces) > 0 || kind != "workloads" && len(result.Workloads) > 0 || kind != "pods" && len(result.Pods) > 0 || kind != "services" && len(result.Services) > 0 || kind != "nodes" && len(result.Nodes) > 0) {
		return false
	}
	if namespace != "" {
		for _, item := range result.Workloads {
			if item.Namespace != namespace {
				return false
			}
		}
		for _, item := range result.Pods {
			if item.Namespace != namespace {
				return false
			}
		}
		for _, item := range result.Services {
			if item.Namespace != namespace {
				return false
			}
		}
	}
	return true
}
func remoteErrorMessage(code string) string {
	switch code {
	case "RESULT_LIMIT":
		return "结果过大，缩小分页后重读。"
	case "LIMIT":
		return "节点中继请求队列已满，请重连中继后再试。"
	case "REMOTE_EXIT":
		return "远程进程以非零状态退出。"
	case "SSH_UNREACHABLE":
		return "无法连接到目标 SSH 主机（连接在握手完成前中断或目标不可达，请检查网络、代理规则或端口）。"
	case "SSH_CONNECTION_LOST":
		return "SSH 连接已断开。"
	case "HOST_KEY_UNKNOWN":
		return "首次连接请先核对并信任目标 SSH 主机指纹。"
	case "HOST_KEY_CHANGED":
		return "目标 SSH 主机指纹已变更，请核实后明确确认新指纹。"
	case "FORBIDDEN", "RBAC_FORBIDDEN":
		return "当前远程凭据无权执行该 Kubernetes 操作。"
	case "CONFLICT":
		return "远程对象已变更，请刷新后重试。"
	case "NOT_FOUND", "TARGET_REPLACED":
		return "所选远程对象不存在或已被替换。"
	case "INVALID_CREDENTIAL", "AUTH_FAILED":
		return "所选连接凭据认证失败，请检查用户名、密码或密钥。"
	case "RELAY_OFFLINE":
		return "所选执行节点当前不在线。"
	case "PROFILE_CHANGED":
		return "连接配置或凭据已变更，请新建远程会话。"
	case "TIMEOUT", "EXPIRED":
		return "远程连接或操作超时。"
	case "UNKNOWN_OUTCOME":
		return "操作结果未确认，请先刷新查看远程对象状态后再重试。"
	default:
		return "远程连接未能完成此次操作。"
	}
}
