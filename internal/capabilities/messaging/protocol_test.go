package messaging

import (
	"strings"
	"testing"
)

func TestProtocolRouteMatchAndKey(t *testing.T) {
	const raw = `{"id":"r","scope":"personal","name":"Alerts","enabled":true,"sources":[{"sourceKind":"event_source","sourceRef":"src","eventTypes":["alert"],"severities":["critical"]}],"targets":[{"enabled":true,"targetKind":"protocol","targetId":"review/v1","targetConfig":{"activeKey":{"fields":["sourceId","subjectId"]},"coalesceSeconds":1,"cooldownSeconds":60}}]}`
	r, e := ParseProtocolRoute([]byte(raw))
	if e != nil {
		t.Fatal(e)
	}
	if !r.Matches("src", "alert", "critical") || r.Matches("src", "alert", "warning") || r.Matches("other", "alert", "critical") || r.Matches("src", "info", "critical") {
		t.Fatal("source filter mismatch")
	}
	r.Enabled = false
	if r.Matches("src", "alert", "critical") {
		t.Fatal("disabled route matched")
	}
	c := r.Targets[0].Config
	if c.Key("a", "alert", "", "") != "" || c.Key("a", "alert", "bc", "") != c.Key("a", "", "bc", "other") || c.Key("a", "", "bc", "") == c.Key("ab", "", "c", "") {
		t.Fatal("key field boundary or missing field")
	}
	for _, bad := range []string{"sourceId", "payload", "unknown"} {
		if _, e := ParseProtocolRoute([]byte(strings.Replace(raw, "subjectId", bad, 1))); e == nil {
			t.Fatal("accepted field", bad)
		}
	}
}
