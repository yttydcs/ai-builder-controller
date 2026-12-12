package app

import (
	"context"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ai-builder/controller/internal/control/fleet"
	"github.com/ai-builder/controller/internal/control/identity"
	"github.com/ai-builder/controller/internal/netpolicy"
	"github.com/jackc/pgx/v5"
)

const releaseTimeout = 10 * time.Minute

func (a *App) syncNodeRelease(ctx context.Context, c Config, input fleet.ReleaseSource, settings identity.NodeUpdateSettings, authorize func(context.Context, pgx.Tx) error) (fleet.Release, error) {
	ctx, cancel := context.WithTimeout(ctx, releaseTimeout)
	defer cancel()
	source, _ := url.Parse(input.URL)
	var explicitAddress string
	if source != nil {
		port := source.Port()
		if port == "" {
			port = "80"
			if source.Scheme == "https" {
				port = "443"
			}
		}
		explicitAddress = net.JoinHostPort(source.Hostname(), port)
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		// An administrator can select a private mirror. Its links and redirects do
		// not inherit private access to other hosts or ports.
		return netpolicy.Dial(ctx, network, address, strings.EqualFold(address, explicitAddress), 15*time.Second, "release source resolved to a private address")
	}
	defer transport.CloseIdleConnections()
	release, changes, err := a.control.Fleet.SyncRelease(ctx, fleet.Upstream{Client: &http.Client{Transport: transport}, GitHubToken: c.GitHubToken}, input, settings.TargetVersion, authorize)
	if err == nil {
		a.control.Publish(changes)
	}
	return release, err
}

func (a *App) checkNodeReleases(ctx context.Context, c Config) error {
	settings, err := a.control.Identity.Settings(ctx)
	if err != nil {
		return err
	}
	update := settings.NodeUpdate
	now := c.Now()
	interval := update.CheckIntervalMinutes
	if interval == 0 {
		interval = 30
	}
	if !update.AutoCheck || update.ReleaseSourceURL == "" || update.LastCheckedAt != nil && now.Sub(*update.LastCheckedAt) < time.Duration(interval)*time.Minute {
		return nil
	}
	input := fleet.ReleaseSource{URL: update.ReleaseSourceURL, Channel: update.Channel, Cached: true}
	release, checkErr := a.syncNodeRelease(ctx, c, input, update, nil)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return a.control.Identity.FinishReleaseCheck(ctx, settings.Version, release.Version, checkErr, c.Now())
}
