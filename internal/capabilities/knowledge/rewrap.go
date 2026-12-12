package knowledge

import (
	"fmt"

	aibcrypto "github.com/ai-builder/controller/internal/crypto"
)

func (s *Service) RewrapCiphertexts() (int, error) {
	s.memories.mu.Lock()
	defer s.memories.mu.Unlock()

	seen := map[string]struct{}{}
	blobIDs := make([]string, 0, len(s.memories.state.Items))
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
	for _, item := range s.memories.state.Items {
		addBlob(item.BlobID)
		for _, rev := range item.History {
			addBlob(rev.BlobID)
		}
	}

	rewrapped := 0
	rawByID, err := s.memories.readBlobsPG(blobIDs)
	if err != nil {
		return 0, err
	}
	for _, id := range blobIDs {
		raw := rawByID[id]
		if len(raw) == 0 {
			continue
		}
		out, changed, err := aibcrypto.RewrapLegacyCiphertext(s.memories.cipher, raw, []byte(id))
		if err != nil {
			return 0, fmt.Errorf("memory blob %s: %w", id, err)
		}
		if changed {
			if err := s.memories.writeBlobPG(id, out); err != nil {
				return 0, err
			}
			rewrapped++
		}
	}

	return rewrapped, nil
}
