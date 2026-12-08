package agentplatform

import (
	"net/http"
	"net/url"
	"strings"
	"time"
)

const defaultNodeReleaseSource = "https://api.github.com/repos/yttydcs/ai-builder-node/releases"
const defaultNodeCheckIntervalMinutes = 30

type SystemSettings struct {
	Version    int64              `json:"version"`
	UpdatedAt  time.Time          `json:"updatedAt"`
	NodeUpdate NodeUpdateSettings `json:"nodeUpdate"`
}

type NodeUpdateSettings struct {
	Channel                string     `json:"channel"`
	TargetVersion          string     `json:"targetVersion"`
	ReleaseSourceURL       string     `json:"releaseSourceUrl"`
	RolloutMode            string     `json:"rolloutMode"`
	RequireIdle            bool       `json:"requireIdle"`
	DefaultWorkerImage     string     `json:"defaultWorkerImage"`
	AutoCheck              bool       `json:"autoCheck"`
	CheckIntervalMinutes   int        `json:"checkIntervalMinutes"`
	AutoSetTarget          bool       `json:"autoSetTarget"`
	LastCheckedAt          *time.Time `json:"lastCheckedAt,omitempty"`
	LastCheckError         string     `json:"lastCheckError,omitempty"`
	LatestAvailableVersion string     `json:"latestAvailableVersion,omitempty"`
}

func (st *state) systemSettings() SystemSettings {
	settings := SystemSettings{Version: 1, NodeUpdate: NodeUpdateSettings{
		Channel: "stable", ReleaseSourceURL: defaultNodeReleaseSource, RolloutMode: "manual", RequireIdle: true,
	}}
	if st.SystemSettings != nil {
		settings = *st.SystemSettings
	}
	settings.NodeUpdate.CheckIntervalMinutes = nodeCheckIntervalMinutes(settings.NodeUpdate.CheckIntervalMinutes)
	return settings
}

func nodeCheckIntervalMinutes(minutes int) int {
	if minutes == 0 {
		return defaultNodeCheckIntervalMinutes
	}
	return minutes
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
	if minutes := nodeCheckIntervalMinutes(settings.CheckIntervalMinutes); minutes < 5 || minutes > 1440 {
		return invalid("checkIntervalMinutes must be between 5 and 1440, or 0 for the default.")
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
			NodeUpdateSettings
			RequireIdle          *bool `json:"requireIdle"`
			AutoCheck            *bool `json:"autoCheck"`
			CheckIntervalMinutes *int  `json:"checkIntervalMinutes"`
			AutoSetTarget        *bool `json:"autoSetTarget"`
		} `json:"nodeUpdate"`
	}
	if err := decodeBody(raw, &input); err != nil {
		return 0, nil, err
	}
	if input.ExpectedVersion < 1 || input.NodeUpdate.RequireIdle == nil {
		return 0, nil, invalid("expectedVersion and a boolean nodeUpdate.requireIdle are required.")
	}
	current := st.systemSettings()
	if input.ExpectedVersion != current.Version {
		return 0, nil, conflict("System settings changed. Reload them before saving again.")
	}
	update := input.NodeUpdate
	settings := current.NodeUpdate
	if settings.Channel != update.Channel || settings.ReleaseSourceURL != update.ReleaseSourceURL {
		settings.LastCheckError = ""
	}
	settings.Channel, settings.TargetVersion, settings.ReleaseSourceURL = update.Channel, update.TargetVersion, update.ReleaseSourceURL
	settings.RolloutMode, settings.RequireIdle, settings.DefaultWorkerImage = update.RolloutMode, *update.RequireIdle, update.DefaultWorkerImage
	if update.AutoCheck != nil {
		settings.AutoCheck = *update.AutoCheck
	}
	if update.CheckIntervalMinutes != nil {
		settings.CheckIntervalMinutes = nodeCheckIntervalMinutes(*update.CheckIntervalMinutes)
	}
	if update.AutoSetTarget != nil {
		settings.AutoSetTarget = *update.AutoSetTarget
	}
	if err := validateNodeUpdateSettings(settings); err != nil {
		return 0, nil, err
	}
	next := SystemSettings{Version: current.Version + 1, UpdatedAt: s.now().UTC(), NodeUpdate: settings}
	st.SystemSettings = &next
	return http.StatusOK, map[string]any{"settings": next}, nil
}
