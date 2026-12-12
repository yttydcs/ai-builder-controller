package resources

import "testing"

func TestDeviceResourceEndpointValidation(t *testing.T) {
	for _, value := range []struct {
		kind, endpoint string
		valid          bool
	}{
		{"ssh", "ssh://build.example.test:2222", true}, {"ssh", "ssh://[::1]:22", true},
		{"kubernetes", "https://cluster.example.test:6443", true}, {"http", "https://service.example.test/api", true},
		{"docker", "unix:///var/run/docker.sock", true}, {"docker", "npipe:////./pipe/docker_engine", true}, {"docker", "tcp://localhost:2375", true},
		{"other", "https://example.test/resource", true},
		{"ssh", "ssh://user:password@host:22", false}, {"ssh", "ssh://user@host:22", false}, {"ssh", "ssh://host:0", false}, {"ssh", "ssh://host:65536", false},
		{"ssh", "ssh://host/$(id)", false}, {"http", "https://host?token=secret", false}, {"http", "https://host#secret", false},
		{"http", "https://host?", false}, {"http", "javascript:alert(1)", false}, {"http", "https://host\r\n", false},
		{"kubernetes", "file:///etc/config", false}, {"docker", "unix:///var/run/../secret", false}, {"unknown", "https://host", false},
	} {
		t.Run(value.kind+"/"+value.endpoint, func(t *testing.T) {
			if got := validDeviceEndpoint(value.kind, value.endpoint); got != value.valid {
				t.Fatalf("valid=%v want=%v", got, value.valid)
			}
		})
	}
}
