package tables

import (
	"context"
	"crypto/cipher"
	"encoding/base64"
	"fmt"
	aibcrypto "github.com/ai-builder/controller/internal/crypto"
)

func (d *Store) RewrapShareTokens(ctx context.Context, ciphertext cipher.AEAD) (int, error) {
	rewrapped := 0
	rows, err := d.Pg.Query(ctx, `SELECT id, sealed_token FROM aib_table_shares WHERE sealed_token <> '' AND revoked_at IS NULL`)
	if err != nil {
		return 0, fmt.Errorf("query table shares for legacy secret rewrap: %w", err)
	}
	type sharePatch struct {
		id     string
		sealed string
	}
	var patches []sharePatch
	for rows.Next() {
		var id, encoded string
		if err := rows.Scan(&id, &encoded); err != nil {
			rows.Close()
			return 0, err
		}
		raw, err := base64.RawStdEncoding.DecodeString(encoded)
		if err != nil {
			rows.Close()
			return 0, fmt.Errorf("decode table share %s sealed_token: %w", id, err)
		}
		out, changed, err := aibcrypto.RewrapLegacyCiphertext(ciphertext, raw, nil)
		if err != nil {
			rows.Close()
			return 0, fmt.Errorf("table share %s sealed_token: %w", id, err)
		}
		if changed {
			patches = append(patches, sharePatch{id: id, sealed: base64.RawStdEncoding.EncodeToString(out)})
			rewrapped++
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, err
	}
	rows.Close()
	for _, p := range patches {
		if _, err := d.Pg.Exec(ctx, `UPDATE aib_table_shares SET sealed_token = $1 WHERE id = $2`, p.sealed, p.id); err != nil {
			return 0, fmt.Errorf("update rewrapped table share %s: %w", p.id, err)
		}
	}
	return rewrapped, nil
}
