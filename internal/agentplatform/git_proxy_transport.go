package agentplatform

import (
	"context"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"time"
)

func (s *Server) gitRoundTrip(ctx context.Context, target gitProxyTarget, method, protocol, username, password, encoding string, body io.Reader, size int64) (*http.Response, error) {
	u := url.URL{Scheme: "https", Host: target.host, Path: "/" + target.repo + "/" + target.service}
	kind := "result"
	if target.discovery {
		u.Path = "/" + target.repo + "/info/refs"
		u.RawQuery = "service=" + target.service
		kind = "advertisement"
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return nil, invalid("Invalid Git proxy request.")
	}
	if body != nil {
		req.ContentLength = size
		req.Header.Set("Content-Type", "application/x-"+target.service+"-request")
		if encoding != "" {
			req.Header.Set("Content-Encoding", encoding)
		}
	}
	if protocol == "version=1" || protocol == "version=2" {
		req.Header.Set("Git-Protocol", protocol)
	}
	if password != "" {
		req.SetBasicAuth(username, password)
	}
	transport := s.gitUpstreamTransport
	if transport == nil {
		transport = publicGitTransport
	}
	res, err := transport.RoundTrip(req)
	if err != nil {
		return nil, problem(502, "GIT_UPSTREAM_UNAVAILABLE", "The configured Git host is unreachable or its TLS certificate could not be verified.")
	}
	media, _, _ := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if res.StatusCode != http.StatusOK || media != "application/x-"+target.service+"-"+kind {
		res.Body.Close()
		if res.StatusCode == 401 || res.StatusCode == 403 {
			return nil, problem(403, "GIT_UPSTREAM_DENIED", "The Git server rejected access to this repository.")
		}
		return nil, problem(502, "GIT_UPSTREAM_RESPONSE", "The Git server did not return a Smart HTTP response. Configure the repository's canonical HTTPS URL.")
	}
	return res, nil
}

var publicGitTransport = &http.Transport{
	DialContext:           dialPublicGit,
	ForceAttemptHTTP2:     true,
	IdleConnTimeout:       30 * time.Second,
	TLSHandshakeTimeout:   10 * time.Second,
	ResponseHeaderTimeout: 90 * time.Second,
	MaxIdleConns:          64,
	MaxConnsPerHost:       16,
}

var nonPublicGitRanges = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"), netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("2001::/23"), netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"), netip.MustParsePrefix("3fff::/20"),
}

var publicGitIPv6 = netip.MustParsePrefix("2000::/3")

func publicGitAddress(addr netip.Addr) bool {
	addr = addr.Unmap()
	return addr.Zone() == "" && addr.IsGlobalUnicast() && !addr.IsPrivate() && (addr.Is4() || publicGitIPv6.Contains(addr)) && !slices.ContainsFunc(nonPublicGitRanges, func(r netip.Prefix) bool {
		return r.Contains(addr)
	})
}

func dialPublicGit(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	lookup, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupNetIP(lookup, "ip", host)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 || slices.ContainsFunc(ips, func(ip netip.Addr) bool { return !publicGitAddress(ip) }) {
		return nil, errors.New("Git host does not resolve exclusively to public addresses")
	}
	dialer := net.Dialer{Timeout: 5 * time.Second}
	for _, ip := range ips {
		conn, dialErr := dialer.DialContext(lookup, network, net.JoinHostPort(ip.String(), port))
		if dialErr == nil {
			return conn, nil
		}
		err = dialErr
	}
	return nil, err
}
