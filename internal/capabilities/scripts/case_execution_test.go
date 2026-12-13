package scripts

import "testing"

func TestCaseMetrics(t *testing.T) {
	names := []string{"healthy"}
	for _, v := range []string{
		`{"healthy":null}`, `{"healthy":true}`, `{"healthy":"1"}`, `{"healthy":1,"healthy":0}`,
		`{"healthy":1e16}`, `{"healthy":1e999}`, `{"healthy":NaN}`, `{"healthy":1} log`, `{}`,
		`{"healthy":1,"extra":{}}`, `{"healthy":1,"extra":[]}`, `{"healthy":1,"os":1,"os":2}`,
		"{\"healthy\":1}\ninvalid", "{\"healthy\":1}\n{\"os\":\"Linux\"}",
	} {
		if values, err := parseMetrics(v, names); err == nil || values != nil {
			t.Fatal(v)
		}
	}
	for _, v := range []string{
		`{"healthy":1}`, "{\n  \"healthy\":1\n}",
		"probing...\r\n" + `{"healthy":1,"os":"Linux","extra":42,"debug":true}` + "\r\n\n",
	} {
		if values, err := parseMetrics(v, names); err != nil || len(values) != 1 || values["healthy"] != 1 {
			t.Fatal(values, err)
		}
	}
	if values, err := parseMetrics(`{"healthy":1,"os":"Linux"}`, []string{"healthy", "uptime"}); err == nil || values != nil {
		t.Fatal("missing declared metric must reject the entire result")
	}
}
