package pgutil

import (
	"bytes"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

func TestEncodeDecodeTextKeyRoundTrip(t *testing.T) {
	cases := []string{
		"plain-key",
		"mach_1\x00codex",
		"mach_1\x00%00%25\x00end",
		TextKeyEscapePrefix + "already-prefixed",
		"",
	}
	for _, in := range cases {
		enc := EncodeTextKey(in)
		if strings.ContainsRune(enc, 0) {
			t.Fatalf("encoded %q still contains NUL: %q", in, enc)
		}
		if got := DecodeTextKey(enc); got != in {
			t.Fatalf("roundtrip %q -> %q -> %q", in, enc, got)
		}
	}
	if got := EncodeTextKey("ordinary"); got != "ordinary" {
		t.Fatalf("ordinary key should remain verbatim, got %q", got)
	}
}

func TestSanitizeJSONBPreservesEscapedLiteral(t *testing.T) {
	in := []byte(`{"bad":"a\u0000b","literal":"\\u0000","triple":"\\\u0000"}`)
	want := []byte(`{"bad":"a\ufffdb","literal":"\\u0000","triple":"\\\ufffd"}`)
	if got := SanitizeJSONB(in); !bytes.Equal(got, want) {
		t.Fatalf("SanitizeJSONB:\n got: %s\nwant: %s", got, want)
	}
}

func TestAdvisoryLockKeysNonNegative(t *testing.T) {
	for _, schema := range []string{"public", "tenant_a", "aib_test_12345"} {
		c, o := AdvisoryLockKeys(schema)
		if c < 0 || o < 0 {
			t.Fatalf("schema %q produced negative lock keys (%d, %d)", schema, c, o)
		}
	}
}

func TestDefaultDisableJIT(t *testing.T) {
	cfg, err := pgxpool.ParseConfig("postgres://user:pass@localhost:5432/db")
	if err != nil {
		t.Fatal(err)
	}
	DefaultDisableJIT(cfg)
	if cfg.ConnConfig.RuntimeParams["jit"] != "off" {
		t.Fatalf("expected jit=off, got %q", cfg.ConnConfig.RuntimeParams["jit"])
	}

	cfgExplicit, err := pgxpool.ParseConfig("postgres://user:pass@localhost:5432/db?jit=on")
	if err != nil {
		t.Fatal(err)
	}
	DefaultDisableJIT(cfgExplicit)
	if cfgExplicit.ConnConfig.RuntimeParams["jit"] != "on" {
		t.Fatalf("expected explicit jit=on preserved, got %q", cfgExplicit.ConnConfig.RuntimeParams["jit"])
	}
}
