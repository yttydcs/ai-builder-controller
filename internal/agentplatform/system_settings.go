package agentplatform

import (
	"net/http"
	"net/url"
	"strings"
	"time"
)

const defaultNodeReleaseSource = "https://api.github.com/repos/yttydcs/ai-builder-node/releases"

type SystemSettings struct {
	Version    int64              `json:"version"`
	UpdatedAt  time.Time          `json:"updatedAt"`
	NodeUpdate NodeUpdateSettings `json:"nodeUpdate"`
}

type NodeUpdateSettings struct {
	Channel            string `json:"channel"`
	TargetVersion      string `json:"targetVersion"`
	ReleaseSourceURL   string `json:"releaseSourceUrl"`
	RolloutMode        string `json:"rolloutMode"`
	RequireIdle        bool   `json:"requireIdle"`
	DefaultWorkerImage string `json:"defaultWorkerImage"`
}

func (st *state) systemSettings() SystemSettings {
	if st.SystemSettings != nil {
		return *st.SystemSettings
	}
	return SystemSettings{Version: 1, NodeUpdate: NodeUpdateSettings{
		Channel: "stable", ReleaseSourceURL: defaultNodeReleaseSource, RolloutMode: "manual", RequireIdle: true,
	}}
}

func validNodeChannel(channel string) bool {
	return channel == "stable" || channel == "dev" || channel == "pinned"
}

func releaseURL(raw string) (*url.URL, bool) {
	u, err := url.Parse(raw)
	return u, err == nil && len(raw) <= 2048 && (u.Scheme == "http" || u.Scheme == "https") &&
		u.Hostname() != "" && u.User == nil && u.Fragment == ""
}

func validateNodeUpdateSettings(settings NodeUpdateSettings) error {
	if !validNodeChannel(settings.Channel) {
		return invalid("channel must be stable, dev or pinned.")
	}
	if settings.TargetVersion != "" && !validNodeReleaseVersion(settings.TargetVersion) {
		return invalid("targetVersion must be a safe release version.")
	}
	if settings.ReleaseSourceURL != "" {
		if _, ok := releaseURL(settings.ReleaseSourceURL); !ok {
			return invalid("releaseSourceUrl must be an absolute HTTP or HTTPS URL without credentials or a fragment.")
		}
	}
	if settings.RolloutMode != "manual" && settings.RolloutMode != "auto_when_idle" {
		return invalid("rolloutMode must be manual or auto_when_idle.")
	}
	if settings.DefaultWorkerImage != "" && (!label(settings.DefaultWorkerImage, 512) || strings.Contains(settings.DefaultWorkerImage, " ")) {
		return invalid("defaultWorkerImage must be a valid image reference.")
	}
	return nil
}

func (s *Server) getSystemSettings(st *state, r *http.Request, _ []byte) (int, any, error) {
	return http.StatusOK, map[string]any{"settings": st.systemSettings()}, nil
}

func (s *Server) putSystemSettings(st *state, r *http.Request, raw []byte) (int, any, error) {
	var input struct {
		ExpectedVersion int64 `json:"expectedVersion"`
		NodeUpdate      struct {
			Channel            string `json:"channel"`
			TargetVersion      string `json:"targetVersion"`
			ReleaseSourceURL   string `json:"releaseSourceUrl"`
			RolloutMode        string `json:"rolloutMode"`
			RequireIdle        *bool  `json:"requireIdle"`
			DefaultWorkerImage string `json:"defaultWorkerImage"`
		} `json:"nodeUpdate"`
	}
	if err := decodeBody(raw, &input); err != nil {
		return 0, nil, err
	}
	if input.ExpectedVersion < 1 || input.NodeUpdate.RequireIdle == nil {
		return 0, nil, invalid("expectedVersion and a boolean nodeUpdate.requireIdle are required.")
	}
	update := input.NodeUpdate
	settings := NodeUpdateSettings{Channel: update.Channel, TargetVersion: update.TargetVersion, ReleaseSourceURL: update.ReleaseSourceURL,
		RolloutMode: update.RolloutMode, RequireIdle: *update.RequireIdle, DefaultWorkerImage: update.DefaultWorkerImage}
	if err := validateNodeUpdateSettings(settings); err != nil {
		return 0, nil, err
	}
	current := st.systemSettings()
	if input.ExpectedVersion != current.Version {
		return 0, nil, conflict("System settings changed. Reload them before saving again.")
	}
	next := SystemSettings{Version: current.Version + 1, UpdatedAt: s.now().UTC(), NodeUpdate: settings}
	st.SystemSettings = &next
	return http.StatusOK, map[string]any{"settings": next}, nil
}
