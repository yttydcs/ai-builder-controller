package agentplatform

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"time"

	aibcrypto "github.com/ai-builder/controller/internal/crypto"
)

// rewrapLegacyCiphertextsOnStartup upgrades any persisted ciphertexts still
// sealed with the pre-envelope SHA-256(domain + adminToken) key to the current
// Master DEK. Already-upgraded ciphertexts are skipped with zero writes, so
// rotating AI_BUILDER_ADMIN_TOKEN with AI_BUILDER_PREVIOUS_ADMIN_TOKEN for a
// single restart safely re-seals all untouched legacy secrets before the
// previous token is removed.
func (s *Server) rewrapLegacyCiphertextsOnStartup() error {
	var cpCount, memCount, resCount, storageCount, pgCount, archiveCount int
	var err error

	if cpCount, err = s.rewrapControlPlaneLegacyCiphertexts(); err != nil {
		return fmt.Errorf("rewrap legacy control-plane ciphertexts: %w", err)
	}
	if memCount, err = s.memories.rewrapLegacyCiphertexts(); err != nil {
		return fmt.Errorf("rewrap legacy memory ciphertexts: %w", err)
	}
	if resCount, err = s.resources.rewrapLegacyCiphertexts(); err != nil {
		return fmt.Errorf("rewrap legacy resource ciphertexts: %w", err)
	}
	if storageCount, err = s.storage.rewrapLegacyCiphertexts(); err != nil {
		return fmt.Errorf("rewrap legacy storage ciphertexts: %w", err)
	}
	if pgCount, err = s.rewrapDataPlaneLegacyCiphertexts(); err != nil {
		return fmt.Errorf("rewrap legacy data-plane ciphertexts: %w", err)
	}
	if archiveCount, err = s.rewrapSessionArchiveLegacyCiphertexts(); err != nil {
		return fmt.Errorf("rewrap legacy session archive ciphertexts: %w", err)
	}

	total := cpCount + memCount + resCount + storageCount + pgCount + archiveCount
	if total > 0 {
		slog.Info("rewrapped legacy ciphertexts under envelope master DEK",
			"total", total,
			"controlPlane", cpCount,
			"memories", memCount,
			"resources", resCount,
			"storage", storageCount,
			"dataPlane", pgCount,
			"sessionArchives", archiveCount,
		)
	}
	return nil
}

func (s *Server) rewrapControlPlaneLegacyCiphertexts() (int, error) {
	s.store.mu.Lock()
	defer s.store.mu.Unlock()

	next, err := cloneState(s.store.state)
	if err != nil {
		return 0, err
	}
	rewrapped := 0
	rewrapBytes := func(field *[]byte) error {
		if len(*field) == 0 {
			return nil
		}
		out, changed, err := aibcrypto.RewrapLegacyCiphertext(s.store.cipher, *field, nil)
		if err != nil {
			// Skip expired/corrupt replay or transient blobs only? No, return error for active secrets,
			// except tolerate unreadable historical replays safely? Return error so rotation failures are never silent.
			return err
		}
		if changed {
			*field = out
			rewrapped++
		}
		return nil
	}

	for _, m := range next.Machines {
		if m == nil {
			continue
		}
		if err := rewrapBytes(&m.K8sNodeTokenCipher); err != nil {
			return 0, fmt.Errorf("machine %s k8s token: %w", m.Machine.ID, err)
		}
		for workerID, prov := range m.ClusterProvisioning {
			if prov == nil {
				continue
			}
			if err := rewrapBytes(&prov.TokenCipher); err != nil {
				return 0, fmt.Errorf("machine %s worker %s token: %w", m.Machine.ID, workerID, err)
			}
		}
	}
	for id, inv := range next.Invitations {
		if inv == nil {
			continue
		}
		if err := rewrapBytes(&inv.TokenCipher); err != nil {
			return 0, fmt.Errorf("invitation %s token: %w", id, err)
		}
	}
	for id, share := range next.SessionShares {
		if share == nil {
			continue
		}
		if err := rewrapBytes(&share.TokenCipher); err != nil {
			return 0, fmt.Errorf("session share %s token: %w", id, err)
		}
	}
	for id, op := range next.Operations {
		if op == nil {
			continue
		}
		if err := rewrapBytes(&op.CursorCipher); err != nil {
			return 0, fmt.Errorf("operation %s cursor: %w", id, err)
		}
	}
	for id, syncRec := range next.ResourceSync {
		if syncRec == nil {
			continue
		}
		if err := rewrapBytes(&syncRec.EncryptedSnapshot); err != nil {
			return 0, fmt.Errorf("resource sync %s snapshot: %w", id, err)
		}
		if err := rewrapBytes(&syncRec.EncryptedResult); err != nil {
			return 0, fmt.Errorf("resource sync %s result: %w", id, err)
		}
	}
	for _, cmd := range next.Commands {
		if cmd == nil {
			continue
		}
		if err := rewrapBytes(&cmd.GitCredentialCipher); err != nil {
			return 0, fmt.Errorf("command %s git credential: %w", cmd.Command.ID, err)
		}
		if err := rewrapBytes(&cmd.GitCredentialsCipher); err != nil {
			return 0, fmt.Errorf("command %s git credentials: %w", cmd.Command.ID, err)
		}
		if err := rewrapBytes(&cmd.RuntimeTokenCipher); err != nil {
			return 0, fmt.Errorf("command %s runtime token: %w", cmd.Command.ID, err)
		}
	}
	for key, rep := range next.Replays {
		if len(rep.Response) == 0 {
			continue
		}
		out, changed, err := aibcrypto.RewrapLegacyCiphertext(s.store.cipher, rep.Response, nil)
		if err != nil {
			// Replays are bounded cache receipts; if an ancient receipt cannot open, leave it alone
			// rather than blocking startup.
			continue
		}
		if changed {
			rep.Response = out
			next.Replays[key] = rep
			rewrapped++
		}
	}

	if rewrapped > 0 {
		if err := s.store.commit(next, false); err != nil {
			return 0, err
		}
	}
	return rewrapped, nil
}

func (s *memoryStore) rewrapLegacyCiphertexts() (int, error) {
	if s == nil {
		return 0, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	seen := map[string]struct{}{}
	blobIDs := make([]string, 0, len(s.state.Items))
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
	for _, item := range s.state.Items {
		addBlob(item.BlobID)
		for _, rev := range item.History {
			addBlob(rev.BlobID)
		}
	}

	rewrapped := 0
	if s.pg != nil {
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
				return 0, fmt.Errorf("memory blob %s: %w", id, err)
			}
			if changed {
				if err := s.writeBlobPG(id, out); err != nil {
					return 0, err
				}
				rewrapped++
			}
		}
	} else {
		blobDir := filepath.Join(s.directory, "blobs")
		for _, id := range blobIDs {
			raw, err := os.ReadFile(s.blobPath(id))
			if err != nil {
				return 0, fmt.Errorf("read memory blob %s: %w", id, err)
			}
			out, changed, err := aibcrypto.RewrapLegacyCiphertext(s.cipher, raw, []byte(id))
			if err != nil {
				return 0, fmt.Errorf("memory blob %s: %w", id, err)
			}
			if changed {
				if err := memoryAtomicWrite(blobDir, s.blobPath(id), out); err != nil {
					return 0, err
				}
				rewrapped++
			}
		}
	}

	replaysChanged := false
	nextState := s.state
	nextState.Replays = maps.Clone(s.state.Replays)
	for key, rep := range nextState.Replays {
		if len(rep.SealedBody) == 0 {
			continue
		}
		out, changed, err := aibcrypto.RewrapLegacyCiphertext(s.cipher, rep.SealedBody, []byte(key))
		if err != nil {
			continue
		}
		if changed {
			rep.SealedBody = out
			nextState.Replays[key] = rep
			replaysChanged = true
			rewrapped++
		}
	}
	if replaysChanged {
		if _, err := s.save(nextState, s.content, true); err != nil {
			return 0, err
		}
	}
	return rewrapped, nil
}

func (s *resourceStore) rewrapLegacyCiphertexts() (int, error) {
	if s == nil {
		return 0, nil
	}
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
	if s.pg != nil {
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
	} else {
		blobDir := filepath.Join(s.directory, "blobs")
		for _, id := range blobIDs {
			raw, err := os.ReadFile(s.blobPath(id))
			if err != nil {
				return 0, fmt.Errorf("read resource blob %s: %w", id, err)
			}
			out, changed, err := aibcrypto.RewrapLegacyCiphertext(s.cipher, raw, []byte(id))
			if err != nil {
				return 0, fmt.Errorf("resource blob %s: %w", id, err)
			}
			if changed {
				if err := resourceAtomicWrite(blobDir, s.blobPath(id), out); err != nil {
					return 0, err
				}
				rewrapped++
			}
		}
	}
	return rewrapped, nil
}

func (s *storageStore) rewrapLegacyCiphertexts() (int, error) {
	if s == nil {
		return 0, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	next := s.registry.clone()
	rewrapped := 0
	for id, dev := range next.Devices {
		if len(dev.SecretCipher) == 0 {
			continue
		}
		out, changed, err := aibcrypto.RewrapLegacyCiphertext(s.cipher, dev.SecretCipher, []byte(id))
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
		if err := s.saveRegistry(next); err != nil {
			return 0, err
		}
	}
	return rewrapped, nil
}

func (s *Server) rewrapDataPlaneLegacyCiphertexts() (int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	rewrapped := 0

	// 1. Scripts secret environment variables (aib_scripts.env_vars)
	if s.scripts != nil && s.scripts.pg != nil {
		rows, err := s.scripts.pg.Query(ctx, `SELECT id, env_vars FROM aib_scripts WHERE env_vars <> '[]'::jsonb`)
		if err != nil {
			return 0, fmt.Errorf("query scripts for legacy secret rewrap: %w", err)
		}
		type scriptPatch struct {
			id      string
			envJSON []byte
		}
		var patches []scriptPatch
		for rows.Next() {
			var id string
			var raw []byte
			if err := rows.Scan(&id, &raw); err != nil {
				rows.Close()
				return 0, err
			}
			var envs []scriptEnv
			if err := json.Unmarshal(raw, &envs); err != nil {
				rows.Close()
				return 0, fmt.Errorf("decode script %s env_vars: %w", id, err)
			}
			changedRow := false
			for i := range envs {
				if len(envs[i].SecretValueSealed) == 0 {
					continue
				}
				out, changed, err := aibcrypto.RewrapLegacyCiphertext(s.store.cipher, envs[i].SecretValueSealed, nil)
				if err != nil {
					rows.Close()
					return 0, fmt.Errorf("script %s env %s secret: %w", id, envs[i].Name, err)
				}
				if changed {
					envs[i].SecretValueSealed = out
					changedRow = true
					rewrapped++
				}
			}
			if changedRow {
				encoded, err := json.Marshal(envs)
				if err != nil {
					rows.Close()
					return 0, err
				}
				patches = append(patches, scriptPatch{id: id, envJSON: encoded})
			}
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return 0, err
		}
		rows.Close()
		for _, p := range patches {
			if _, err := s.scripts.pg.Exec(ctx, `UPDATE aib_scripts SET env_vars = $1 WHERE id = $2`, sanitizeJSONB(p.envJSON), p.id); err != nil {
				return 0, fmt.Errorf("update rewrapped script %s: %w", p.id, err)
			}
		}
	}

	// 2. Message channels sealed config (aib_channels.sealed_config)
	if s.messages != nil && s.messages.pg != nil {
		rows, err := s.messages.pg.Query(ctx, `SELECT id, sealed_config FROM aib_channels WHERE sealed_config IS NOT NULL AND octet_length(sealed_config) > 0`)
		if err != nil {
			return 0, fmt.Errorf("query channels for legacy secret rewrap: %w", err)
		}
		type chanPatch struct {
			id     string
			sealed []byte
		}
		var patches []chanPatch
		for rows.Next() {
			var id string
			var sealed []byte
			if err := rows.Scan(&id, &sealed); err != nil {
				rows.Close()
				return 0, err
			}
			out, changed, err := aibcrypto.RewrapLegacyCiphertext(s.store.cipher, sealed, nil)
			if err != nil {
				rows.Close()
				return 0, fmt.Errorf("channel %s sealed_config: %w", id, err)
			}
			if changed {
				patches = append(patches, chanPatch{id: id, sealed: out})
				rewrapped++
			}
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return 0, err
		}
		rows.Close()
		for _, p := range patches {
			if _, err := s.messages.pg.Exec(ctx, `UPDATE aib_channels SET sealed_config = $1 WHERE id = $2`, p.sealed, p.id); err != nil {
				return 0, fmt.Errorf("update rewrapped channel %s: %w", p.id, err)
			}
		}
	}

	// 3. Table public share sealed tokens (aib_table_shares.sealed_token)
	if s.tables != nil && s.tables.pg != nil {
		rows, err := s.tables.pg.Query(ctx, `SELECT id, sealed_token FROM aib_table_shares WHERE sealed_token <> '' AND revoked_at IS NULL`)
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
			out, changed, err := aibcrypto.RewrapLegacyCiphertext(s.store.cipher, raw, nil)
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
			if _, err := s.tables.pg.Exec(ctx, `UPDATE aib_table_shares SET sealed_token = $1 WHERE id = $2`, p.sealed, p.id); err != nil {
				return 0, fmt.Errorf("update rewrapped table share %s: %w", p.id, err)
			}
		}
	}

	return rewrapped, nil
}

func (s *Server) rewrapSessionArchiveLegacyCiphertexts() (int, error) {
	if s.store == nil || s.store.path == "" {
		return 0, nil
	}
	root := s.store.path + ".sessions"
	entries, err := os.ReadDir(root)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	rewrapped := 0
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		dir := filepath.Join(root, entry.Name())
		archivePath := filepath.Join(dir, "archive.bin")
		info, err := os.Lstat(archivePath)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			continue
		}
		raw, err := os.ReadFile(archivePath)
		if err != nil {
			return 0, err
		}
		out, changed, err := aibcrypto.RewrapLegacyCiphertext(s.store.cipher, raw, nil)
		if err != nil {
			return 0, fmt.Errorf("session archive %s: %w", entry.Name(), err)
		}
		if changed {
			if err := resourceAtomicWrite(dir, archivePath, out); err != nil {
				return 0, err
			}
			rewrapped++
		}
	}
	return rewrapped, nil
}
