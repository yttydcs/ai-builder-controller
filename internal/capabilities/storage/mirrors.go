package storage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"time"
)

type mirrorHashKey struct {
	volume, path string
	size         int64
	mtime        time.Time
	etag         string
}

func StorageStatus(err error) int {
	if err == nil {
		return 200
	}
	var p *apiError
	if errors.As(err, &p) {
		return p.Status
	}
	return 500
}

func (s *Store) MirrorChecksum(ctx context.Context, v StorageVolume, info StorageEntry) (string, error) {
	key := mirrorHashKey{v.ID, info.Path, info.Size, info.Mtime, info.ETag}
	s.Mu.Lock()
	hash := s.mirrorHashes[key]
	s.Mu.Unlock()
	if hash == "" {
		rc, _, _, err := s.Open(ctx, v, info.Path, 0, -1)
		if err != nil {
			return "", err
		}
		h := sha256.New()
		count, err := io.Copy(h, rc)
		if err := errors.Join(err, rc.Close()); err != nil {
			return "", err
		}
		if count != info.Size {
			return "", conflict("The file changed while computing its checksum.")
		}
		hash = hex.EncodeToString(h.Sum(nil))
		s.Mu.Lock()
		if len(s.mirrorHashes) >= 4096 {
			clear(s.mirrorHashes)
		}
		s.mirrorHashes[key] = hash
		s.Mu.Unlock()
	}
	return hash, nil
}

func (s *Store) MirrorCatalog() (map[string]StorageMirror, map[string]StorageVolume) {
	s.Mu.Lock()
	defer s.Mu.Unlock()
	return s.Registry.Mirrors, s.Registry.Volumes
}
