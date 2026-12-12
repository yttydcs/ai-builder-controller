package app

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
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

func TestOpenRejectsUnwritableStorageBeforeDatabase(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("requires Unix permissions and a non-root user")
	}
	dir := t.TempDir()
	require(t, os.Chmod(dir, 0o500))
	t.Cleanup(func() { require(t, os.Chmod(dir, 0o700)) })

	err := new(App).open(t.Context(), Config{StorageDirectory: dir, PostgresDSN: "invalid"})
	if !errors.Is(err, os.ErrPermission) {
		t.Fatalf("expected storage permission error before DSN parsing, got %v", err)
	}
}

func TestOpenRemovesStorageProbe(t *testing.T) {
	dir := t.TempDir()
	err := new(App).open(t.Context(), Config{StorageDirectory: dir, PostgresDSN: "invalid"})
	if err == nil || errors.As(err, new(*os.PathError)) {
		t.Fatalf("expected DSN error after storage check, got %v", err)
	}
	entries, err := os.ReadDir(dir)
	require(t, err)
	if len(entries) != 0 {
		t.Fatalf("unexpected files after storage check: %v", entries)
	}
}
