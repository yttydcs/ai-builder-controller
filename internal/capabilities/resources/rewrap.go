package resources

import (
	"fmt"

	aibcrypto "github.com/ai-builder/controller/internal/crypto"
)

func (s *Store) RewrapCiphertexts() (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	seen := map[string]struct{}{}
	blobIDs := make([]string, 0, len(s.state.Records)+len(s.state.ConfigVariables))
	addBlob := func(id string) {
		if id == "" {
			return
		}
		if _, ok := seen[id]; ok {
			return
		}
		seen[id] = struct{}{}
		blobIDs = append(blobIDs, id)
	}
	for _, rec := range s.state.Records {
		addBlob(rec.BlobID)
	}
	for _, set := range s.state.ConfigVariables {
		addBlob(set.SecretBlobID)
	}

	rewrapped := 0
	rawByID, err := s.readBlobsPG(blobIDs)
	if err != nil {
		return 0, err
	}
	for _, id := range blobIDs {
		raw := rawByID[id]
		if len(raw) == 0 {
			continue
		}
		out, changed, err := aibcrypto.RewrapLegacyCiphertext(s.cipher, raw, []byte(id))
		if err != nil {
			return 0, fmt.Errorf("resource blob %s: %w", id, err)
		}
		if changed {
			if err := s.writeBlobPG(id, out); err != nil {
				return 0, err
			}
			rewrapped++
		}
	}
	return rewrapped, nil
}
