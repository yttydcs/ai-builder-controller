package crypto

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	masterKeyID       = "master-v1"
	masterKeyBytes    = 32
	masterKeySaltSize = 32
	kekHKDFInfo       = "ai-builder-master-kek-v1"
)

type wrappedMasterKey struct {
	Version    int       `json:"version"`
	KeyID      string    `json:"keyId"`
	Salt       string    `json:"salt"`
	WrappedDEK string    `json:"wrappedDek"`
	CreatedAt  time.Time `json:"createdAt"`
	RotatedAt  time.Time `json:"rotatedAt"`
}

// MasterKeyring holds a randomly generated Master DEK wrapped with a KEK derived
// from AI_BUILDER_ADMIN_TOKEN via HKDF-SHA256. Each subsystem derives its own
// domain-separated AES-256-GCM key while preserving transparent decryption of
// legacy SHA-256(domain + adminToken) ciphertexts and zero-downtime token rotation.
type MasterKeyring struct {
	masterDEK          []byte
	adminToken         string
	previousAdminToken string
}

// EnvelopeAEAD implements cipher.AEAD with exact AES-256-GCM nonce/tag sizes so
// existing blob-length invariants remain unchanged while supporting Master DEK
// sealing and legacy ciphertext fallback during open.
type EnvelopeAEAD struct {
	primary   cipher.AEAD
	fallbacks []cipher.AEAD
}

func (e *EnvelopeAEAD) NonceSize() int { return e.primary.NonceSize() }
func (e *EnvelopeAEAD) Overhead() int  { return e.primary.Overhead() }

func (e *EnvelopeAEAD) Seal(dst, nonce, plaintext, additionalData []byte) []byte {
	return e.primary.Seal(dst, nonce, plaintext, additionalData)
}

func (e *EnvelopeAEAD) Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error) {
	plain, err := e.primary.Open(dst, nonce, ciphertext, additionalData)
	if err == nil {
		return plain, nil
	}
	for _, fb := range e.fallbacks {
		if plain, fbErr := fb.Open(dst, nonce, ciphertext, additionalData); fbErr == nil {
			return plain, nil
		}
	}
	return nil, err
}

// RewrapIfLegacy inspects a nonce-prefixed ciphertext. If it already opens
// under the primary Master DEK, it returns (nil, false, nil) with no re-seal.
// If it only opens under a legacy fallback key, it re-encrypts the plaintext
// under the primary Master DEK with a fresh random nonce.
func (e *EnvelopeAEAD) RewrapIfLegacy(sealed, additionalData []byte) ([]byte, bool, error) {
	n := e.primary.NonceSize()
	if len(sealed) < n+e.primary.Overhead() {
		return nil, false, errors.New("truncated ciphertext")
	}
	if _, err := e.primary.Open(nil, sealed[:n], sealed[n:], additionalData); err == nil {
		return nil, false, nil
	}
	for _, fb := range e.fallbacks {
		plain, err := fb.Open(nil, sealed[:n], sealed[n:], additionalData)
		if err != nil {
			continue
		}
		nonce := make([]byte, n)
		if _, err := rand.Read(nonce); err != nil {
			return nil, false, err
		}
		return e.primary.Seal(nonce, nonce, plain, additionalData), true, nil
	}
	return nil, false, errors.New("ciphertext cannot be opened by primary or fallback keys")
}

// RewrapLegacyCiphertext rewraps nonce-prefixed ciphertexts via EnvelopeAEAD
// when supported, or returns (nil, false, nil) for non-envelope AEADs.
func RewrapLegacyCiphertext(aead cipher.AEAD, sealed, additionalData []byte) ([]byte, bool, error) {
	env, ok := aead.(*EnvelopeAEAD)
	if !ok || len(sealed) == 0 {
		return nil, false, nil
	}
	return env.RewrapIfLegacy(sealed, additionalData)
}

func deriveKEKAEAD(token string, salt []byte) (cipher.AEAD, error) {
	key, err := hkdf.Key(sha256.New, []byte(token), salt, kekHKDFInfo, masterKeyBytes)
	if err != nil {
		return nil, fmt.Errorf("derive KEK: %w", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func wrapMasterDEK(dek []byte, token string, createdAt, now time.Time) (wrappedMasterKey, error) {
	salt := make([]byte, masterKeySaltSize)
	if _, err := rand.Read(salt); err != nil {
		return wrappedMasterKey{}, err
	}
	aead, err := deriveKEKAEAD(token, salt)
	if err != nil {
		return wrappedMasterKey{}, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return wrappedMasterKey{}, err
	}
	sealed := aead.Seal(nonce, nonce, dek, []byte(masterKeyID))
	if createdAt.IsZero() {
		createdAt = now
	}
	return wrappedMasterKey{
		Version:    1,
		KeyID:      masterKeyID,
		Salt:       base64.StdEncoding.EncodeToString(salt),
		WrappedDEK: base64.StdEncoding.EncodeToString(sealed),
		CreatedAt:  createdAt.UTC(),
		RotatedAt:  now.UTC(),
	}, nil
}

func unwrapMasterDEK(rec wrappedMasterKey, token string) ([]byte, error) {
	salt, err := base64.StdEncoding.DecodeString(rec.Salt)
	if err != nil || len(salt) < 16 {
		return nil, errors.New("invalid keyring salt")
	}
	sealed, err := base64.StdEncoding.DecodeString(rec.WrappedDEK)
	if err != nil {
		return nil, errors.New("invalid wrapped master key")
	}
	aead, err := deriveKEKAEAD(token, salt)
	if err != nil {
		return nil, err
	}
	n := aead.NonceSize()
	if len(sealed) < n+aead.Overhead() {
		return nil, errors.New("truncated wrapped master key")
	}
	dek, err := aead.Open(nil, sealed[:n], sealed[n:], []byte(masterKeyID))
	if err != nil || len(dek) != masterKeyBytes {
		return nil, errors.New("unable to unwrap master key with configured admin token")
	}
	return dek, nil
}

func keyringFilePath(statePath string) string {
	return statePath + ".keyring.json"
}

func loadKeyringFromFile(path string) (wrappedMasterKey, bool, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return wrappedMasterKey{}, false, nil
	}
	if err != nil {
		return wrappedMasterKey{}, false, fmt.Errorf("read keyring file: %w", err)
	}
	var rec wrappedMasterKey
	if err := json.Unmarshal(raw, &rec); err != nil {
		return wrappedMasterKey{}, false, fmt.Errorf("decode keyring file: %w", err)
	}
	if rec.Version != 1 || rec.KeyID != masterKeyID {
		return wrappedMasterKey{}, false, errors.New("unsupported keyring version")
	}
	return rec, true, nil
}

func saveKeyringToFile(path string, rec wrappedMasterKey) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	encoded, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".agent-keyring-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if err := tmp.Chmod(0600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(encoded); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	if runtime.GOOS != "windows" {
		if dir, err := os.Open(filepath.Dir(path)); err == nil {
			_ = dir.Sync()
			_ = dir.Close()
		}
	}
	return nil
}

func loadKeyringFromPG(ctx context.Context, pg *pgxpool.Pool) (wrappedMasterKey, bool, error) {
	var rec wrappedMasterKey
	err := pg.QueryRow(ctx,
		`SELECT version, key_id, salt, wrapped_dek, created_at, rotated_at FROM aib_cp_crypto_keys WHERE key_id = $1`,
		masterKeyID,
	).Scan(&rec.Version, &rec.KeyID, &rec.Salt, &rec.WrappedDEK, &rec.CreatedAt, &rec.RotatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return wrappedMasterKey{}, false, nil
	}
	if err != nil {
		return wrappedMasterKey{}, false, fmt.Errorf("load master key from postgres: %w", err)
	}
	return rec, true, nil
}

func saveKeyringToPG(ctx context.Context, pg *pgxpool.Pool, rec wrappedMasterKey) error {
	_, err := pg.Exec(ctx,
		`INSERT INTO aib_cp_crypto_keys (key_id, version, salt, wrapped_dek, created_at, rotated_at)
		 VALUES ($1, $2, $3, $4, $5, $6)
		 ON CONFLICT (key_id) DO UPDATE SET
		   version = EXCLUDED.version,
		   salt = EXCLUDED.salt,
		   wrapped_dek = EXCLUDED.wrapped_dek,
		   rotated_at = EXCLUDED.rotated_at`,
		rec.KeyID, rec.Version, rec.Salt, rec.WrappedDEK, rec.CreatedAt, rec.RotatedAt,
	)
	if err != nil {
		return fmt.Errorf("save master key to postgres: %w", err)
	}
	return nil
}

// OpenMasterKeyring opens or initializes the Master DEK keyring backed by
// PostgreSQL when pg is non-nil (migrating from file if present) or a private
// file otherwise. Supplying previousAdminToken transparently re-wraps the DEK.
func OpenMasterKeyring(ctx context.Context, pg *pgxpool.Pool, statePath, adminToken, previousAdminToken string, now time.Time) (*MasterKeyring, error) {
	var rec wrappedMasterKey
	var found bool
	var fromFileOnly bool
	var err error

	if pg != nil {
		rec, found, err = loadKeyringFromPG(ctx, pg)
		if err != nil {
			return nil, err
		}
	}
	if !found && statePath != "" {
		rec, found, err = loadKeyringFromFile(keyringFilePath(statePath))
		if err != nil {
			return nil, err
		}
		if found && pg != nil {
			fromFileOnly = true
		}
	}

	var dek []byte
	var needsSave bool
	if !found {
		dek = make([]byte, masterKeyBytes)
		if _, err := rand.Read(dek); err != nil {
			return nil, err
		}
		rec, err = wrapMasterDEK(dek, adminToken, now, now)
		if err != nil {
			return nil, err
		}
		needsSave = true
	} else {
		dek, err = unwrapMasterDEK(rec, adminToken)
		if err != nil {
			if previousAdminToken == "" || previousAdminToken == adminToken {
				return nil, err
			}
			dek, err = unwrapMasterDEK(rec, previousAdminToken)
			if err != nil {
				return nil, fmt.Errorf("unwrap master key with current or previous admin token: %w", err)
			}
			rec, err = wrapMasterDEK(dek, adminToken, rec.CreatedAt, now)
			if err != nil {
				return nil, err
			}
			needsSave = true
		}
	}

	if needsSave || fromFileOnly {
		if pg != nil {
			if err := saveKeyringToPG(ctx, pg, rec); err != nil {
				return nil, err
			}
		} else if statePath != "" {
			if err := saveKeyringToFile(keyringFilePath(statePath), rec); err != nil {
				return nil, err
			}
		}
	}

	return &MasterKeyring{
		masterDEK:          dek,
		adminToken:         adminToken,
		previousAdminToken: previousAdminToken,
	}, nil
}

// LegacyDomainAEAD constructs the historical SHA-256(domainPrefix + token)
// AES-256-GCM cipher used before envelope encryption was introduced.
func LegacyDomainAEAD(domainPrefix, token string) (cipher.AEAD, error) {
	key := sha256.Sum256([]byte(domainPrefix + token))
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// DomainAEAD derives a domain-separated AES-256-GCM AEAD from the Master DEK
// with automatic legacy ciphertext fallback.
func (k *MasterKeyring) DomainAEAD(domainPrefix string) (cipher.AEAD, error) {
	if k == nil {
		return nil, errors.New("master keyring is not initialized")
	}
	derived, err := hkdf.Key(sha256.New, k.masterDEK, nil, "ai-builder-domain-v1:"+domainPrefix, masterKeyBytes)
	if err != nil {
		return nil, fmt.Errorf("derive domain key: %w", err)
	}
	block, err := aes.NewCipher(derived)
	if err != nil {
		return nil, err
	}
	primary, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	fallbacks := make([]cipher.AEAD, 0, 2)
	if fb, err := LegacyDomainAEAD(domainPrefix, k.adminToken); err == nil {
		fallbacks = append(fallbacks, fb)
	}
	if k.previousAdminToken != "" && k.previousAdminToken != k.adminToken {
		if fb, err := LegacyDomainAEAD(domainPrefix, k.previousAdminToken); err == nil {
			fallbacks = append(fallbacks, fb)
		}
	}
	return &EnvelopeAEAD{primary: primary, fallbacks: fallbacks}, nil
}
