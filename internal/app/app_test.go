package app

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestOpenRejectsInvalidStorageBeforeDatabase(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "storage")
	require(t, os.WriteFile(dir, nil, 0o600))

	err := new(App).open(t.Context(), Config{StorageDirectory: dir, PostgresDSN: "invalid"})
	var pathErr *os.PathError
	if !errors.As(err, &pathErr) || pathErr.Path != dir {
		t.Fatalf("expected storage path error before DSN parsing, got %v", err)
	}
}
