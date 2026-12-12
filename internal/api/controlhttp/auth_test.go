package controlhttp

import (
	"net/http/httptest"
	"testing"
)

func TestBrowserOriginAndTransport(t *testing.T) {
	h := New(Config{PublicOrigin: "https://dashboard.example.test", Origins: []string{"https://client.example.test"}})
	r := httptest.NewRequest("GET", "https://dashboard.example.test/api/v1/auth/me", nil)
	for _, origin := range []string{"https://dashboard.example.test", "https://client.example.test"} {
		if !h.AllowsOrigin(r, origin) {
			t.Fatalf("denied %s", origin)
		}
	}
	for _, origin := range []string{"", "null", "https://dashboard.example.test/", "http://dashboard.example.test", "https://dashboard.example.test@evil.test"} {
		if h.AllowsOrigin(r, origin) {
			t.Fatalf("accepted %q", origin)
		}
	}
	r = httptest.NewRequest("GET", "http://127.0.0.1:24000/api/v1/remote-sessions", nil)
	r.RemoteAddr = "127.0.0.1:5555"
	if err := remoteTransport(r); err != nil {
		t.Fatal(err)
	}
	r.RemoteAddr = "203.0.113.5:5555"
	if err := remoteTransport(r); err == nil {
		t.Fatal("allowed remote relay over cleartext beyond loopback")
	}
}
