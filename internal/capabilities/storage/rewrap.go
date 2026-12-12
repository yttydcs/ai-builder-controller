package storage

import (
	"fmt"
	aibcrypto "github.com/ai-builder/controller/internal/crypto"
)

func (s *Store) RewrapCiphertexts() (int, error) {
	if s == nil {
		return 0, nil
	}
	s.Mu.Lock()
	defer s.Mu.Unlock()

	next := s.Registry.Clone()
	rewrapped := 0
	for id, dev := range next.Devices {
		if len(dev.SecretCipher) == 0 {
			continue
		}
		out, changed, err := aibcrypto.RewrapLegacyCiphertext(s.Cipher, dev.SecretCipher, []byte(id))
		if err != nil {
			return 0, fmt.Errorf("storage device %s secret: %w", id, err)
		}
		if changed {
			dev.SecretCipher = out
			next.Devices[id] = dev
			rewrapped++
		}
	}
	if rewrapped > 0 {
		if err := s.SaveRegistry(next); err != nil {
			return 0, err
		}
	}
	return rewrapped, nil
}
