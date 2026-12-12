package app

import "testing"

func TestConfigCapabilities(t *testing.T) {
	env := map[string]string{"AI_BUILDER_ADMIN_TOKEN": appAdmin}
	get := func(key string) string { return env[key] }
	if _, err := readEnvironment(get); err == nil {
		t.Fatal("accepted empty DSN")
	}
	env["AI_BUILDER_POSTGRES_DSN"] = "postgres://test@localhost/db"
	c, err := readEnvironment(get)
	require(t, err)
	if !c.DisableTables || c.DisableMessaging || c.DisableKnowledge || c.DisableStorage {
		t.Fatalf("unexpected defaults %+v", c)
	}
	env["AI_BUILDER_CAP_TABLES"] = "true"
	if _, err := readEnvironment(get); err == nil {
		t.Fatal("enabled Tables without Elasticsearch")
	}
	env["AI_BUILDER_ELASTICSEARCH_URL"] = "http://localhost:9200"
	env["AI_BUILDER_CAP_KNOWLEDGE"] = "false"
	env["AI_BUILDER_ALLOW_PRIVATE_STORAGE_ENDPOINTS"] = "true"
	c, err = readEnvironment(get)
	require(t, err)
	if c.DisableTables || !c.DisableKnowledge || !c.AllowPrivateStorageEndpoints {
		t.Fatalf("unexpected flags %+v", c)
	}
}
