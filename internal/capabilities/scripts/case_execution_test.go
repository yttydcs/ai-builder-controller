package scripts

import "testing"

func TestCaseMetrics(t *testing.T) {
	names := []string{"healthy"}
	for _, v := range []string{`{"healthy":null}`, `{"healthy":1,"healthy":0}`, `{"healthy":1,"extra":1}`, `{"healthy":1e16}`, `{"healthy":1} log`, `{}`} {
		if _, err := parseMetrics(v, names); err == nil {
			t.Fatal(v)
		}
	}
	if values, err := parseMetrics(`{"healthy":1}`, names); err != nil || values["healthy"] != 1 {
		t.Fatal(values, err)
	}
}
