package agentplatform

import (
	"context"
	"crypto/cipher"
	"time"

	aibcrypto "github.com/ai-builder/controller/internal/crypto"
	"github.com/jackc/pgx/v5/pgxpool"
)

type masterKeyring = aibcrypto.MasterKeyring

func openMasterKeyring(ctx context.Context, pg *pgxpool.Pool, statePath, adminToken, previousAdminToken string, now time.Time) (*masterKeyring, error) {
	return aibcrypto.OpenMasterKeyring(ctx, pg, statePath, adminToken, previousAdminToken, now)
}

func legacyDomainAEAD(domainPrefix, token string) (cipher.AEAD, error) {
	return aibcrypto.LegacyDomainAEAD(domainPrefix, token)
}

func resolveDomainAEAD(cfg Config, domainPrefix string) (cipher.AEAD, error) {
	if cfg.keyring != nil {
		return cfg.keyring.DomainAEAD(domainPrefix)
	}
	primary, err := aibcrypto.LegacyDomainAEAD(domainPrefix, cfg.AdminToken)
	if err != nil {
		return nil, err
	}
	if cfg.PreviousAdminToken == "" || cfg.PreviousAdminToken == cfg.AdminToken {
		return primary, nil
	}
	fb, err := aibcrypto.LegacyDomainAEAD(domainPrefix, cfg.PreviousAdminToken)
	if err != nil {
		return nil, err
	}
	return &fallbackAEAD{primary: primary, fallback: fb}, nil
}

type fallbackAEAD struct {
	primary  cipher.AEAD
	fallback cipher.AEAD
}

func (f *fallbackAEAD) NonceSize() int { return f.primary.NonceSize() }
func (f *fallbackAEAD) Overhead() int  { return f.primary.Overhead() }
func (f *fallbackAEAD) Seal(dst, nonce, plaintext, additionalData []byte) []byte {
	return f.primary.Seal(dst, nonce, plaintext, additionalData)
}
func (f *fallbackAEAD) Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error) {
	if plain, err := f.primary.Open(dst, nonce, ciphertext, additionalData); err == nil {
		return plain, nil
	}
	return f.fallback.Open(dst, nonce, ciphertext, additionalData)
}
