package controlhttp

import (
	"github.com/ai-builder/controller/internal/control/remote"
	"strings"
	"unicode/utf8"
)

type remoteCredential struct {
	Type   string `json:"type"`
	Secret string `json:"secret"`
}

type remoteGrant struct {
	Endpoint              string           `json:"endpoint"`
	Username              string           `json:"username,omitempty"`
	Context               string           `json:"context,omitempty"`
	Credential            remoteCredential `json:"credential"`
	SSHHostKeyFingerprint string           `json:"sshHostKeyFingerprint,omitempty"`
}

type remoteLogOptions struct {
	TailLines  *int64 `json:"tailLines,omitempty"`
	Follow     bool   `json:"follow,omitempty"`
	Timestamps bool   `json:"timestamps,omitempty"`
}

type remoteOpen struct {
	remoteGrant
	Namespace string            `json:"namespace,omitempty"`
	Kind      string            `json:"kind"`
	Cols      int               `json:"cols,omitempty"`
	Rows      int               `json:"rows,omitempty"`
	Target    *remote.PodTarget `json:"target,omitempty"`
	Command   []string          `json:"command,omitempty"`
	Logs      *remoteLogOptions `json:"logs,omitempty"`
}

func remoteDNS(value string, maximum int) bool {
	if len(value) < 1 || len(value) > maximum || strings.ContainsAny(string(value[0])+string(value[len(value)-1]), "-.") {
		return false
	}
	for _, c := range value {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '.') {
			return false
		}
	}
	return true
}

func remoteDimensions(cols, rows int) bool {
	return cols >= 2 && cols <= 500 && rows >= 1 && rows <= 300
}

func validateRemoteOpen(open *remoteOpen) error {
	switch open.Kind {
	case "ssh":
		if open.Target != nil || len(open.Command) != 0 || open.Logs != nil {
			return invalid("SSH opens the native shell without container or command fields.")
		}
	case "kubernetes_exec", "kubernetes_logs":
		t := open.Target
		if t == nil || !remoteDNS(t.Namespace, 63) || !remoteDNS(t.PodName, 253) || !remoteDNS(t.Container, 253) || len(t.PodUID) == 0 || len(t.PodUID) > 128 || strings.ContainsAny(t.PodUID, " /\\\r\n\x00") {
			return invalid("Select a namespace, exact Pod UID and container.")
		}
	default:
		return invalid("Use ssh, kubernetes_exec or kubernetes_logs.")
	}
	if open.Kind == "kubernetes_logs" {
		if len(open.Command) != 0 || open.Cols != 0 || open.Rows != 0 {
			return invalid("Logs do not accept terminal dimensions or commands.")
		}
		if open.Logs == nil {
			open.Logs = &remoteLogOptions{}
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
	if !remoteDimensions(open.Cols, open.Rows) {
		return invalid("Terminal dimensions require cols 2..500 and rows 1..300.")
	}
	if open.Kind == "kubernetes_exec" {
		if len(open.Command) < 1 || len(open.Command) > 64 || open.Command[0] == "" {
			return invalid("Exec requires an explicit command array of 1..64 arguments.")
		}
		size := 0
		for _, arg := range open.Command {
			if len(arg) > 4096 || !utf8.ValidString(arg) || strings.ContainsRune(arg, 0) {
				return invalid("Exec arguments must be bounded UTF-8 without NUL.")
			}
			size += len(arg)
		}
		if size > 16384 {
			return invalid("Exec command exceeds 16 KiB.")
		}
	}
	return nil
}
