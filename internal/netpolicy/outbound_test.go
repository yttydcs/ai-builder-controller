package netpolicy

import (
	"net/netip"
	"testing"
)

func TestPublicOutboundIPClassification(t *testing.T) {
	blocked := []string{
		"127.0.0.1",
		"127.255.255.254",
		"::1",
		"0.0.0.0",
		"0.0.0.1",
		"::",
		"10.0.0.1",
		"172.16.0.1",
		"192.168.1.10",
		"169.254.169.254",
		"fe80::1",
		"fc00::1",
		"fd12:3456:789a::1",
		"100.64.0.1",
		"192.0.0.1",
		"198.18.0.1",
		"240.0.0.1",
		"255.255.255.255",
		"::ffff:127.0.0.1",
		"::ffff:169.254.169.254",
		"::ffff:10.0.0.5",
		"64:ff9b::10.0.0.1",
		"2001::1",
		"2002::1",
	}
	for _, raw := range blocked {
		ip := netip.MustParseAddr(raw)
		if PublicIP(ip) {
			t.Errorf("expected %s to be blocked as non-public", raw)
		}
	}
	allowed := []string{
		"1.1.1.1",
		"8.8.8.8",
		"93.184.216.34",
		"2606:4700:4700::1111",
	}
	for _, raw := range allowed {
		ip := netip.MustParseAddr(raw)
		if !PublicIP(ip) {
			t.Errorf("expected %s to be allowed as public", raw)
		}
	}
}
