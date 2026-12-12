package fleet

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
)

const artifactChunk = 1 << 20
const maxBinary = 128 << 20

var binaryNames = map[string]string{
	"linux/amd64": "linux-amd64", "linux/arm64": "linux-arm64", "windows/amd64": "windows-amd64.exe",
}

type Artifact struct {
	Filename  string `json:"filename"`
	Size      int64  `json:"size"`
	SHA256    string `json:"sha256"`
	Signature string `json:"signature,omitempty"`
}

type Release struct {
	Version   string              `json:"version"`
	Channel   string              `json:"channel"`
	Commit    string              `json:"commit"`
	BuiltAt   string              `json:"builtAt"`
	Source    string              `json:"source"`
	Artifacts map[string]Artifact `json:"artifacts"`
}

type ArtifactInput struct {
	Body              io.Reader
	SHA256, Signature string
}

type stagedArtifact struct {
	Artifact
	file *os.File
}

func releaseVersion(version string) bool {
	return contract.EntityID(version).Valid() && filepath.IsLocal(version) && !strings.HasSuffix(version, ".")
}

func stageArtifact(platform string, input ArtifactInput) (stagedArtifact, error) {
	if binaryNames[platform] == "" || input.Body == nil || input.SHA256 != "" && !validDigest(strings.ToLower(input.SHA256)) ||
		input.Signature != "" && !validSignature(input.Signature) {
		return stagedArtifact{}, invalid("Invalid artifact platform, checksum or optional Ed25519 signature.")
	}
	f, err := os.CreateTemp("", "aib-node-upload-*")
	if err != nil {
		return stagedArtifact{}, err
	}
	hash := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, hash), io.LimitReader(input.Body, maxBinary+1))
	if err == nil {
		switch {
		case n == 0:
			err = invalid("Node binary is empty.")
		case n > maxBinary:
			err = contract.NewProblem(413, "BODY_TOO_LARGE", "Node binary exceeds 128 MiB.")
		}
	}
	sum := hex.EncodeToString(hash.Sum(nil))
	if err == nil && input.SHA256 != "" && !strings.EqualFold(input.SHA256, sum) {
		err = contract.NewProblem(422, "CHECKSUM_MISMATCH", "The Node binary SHA-256 does not match.")
	}
	if err == nil {
		_, err = f.Seek(0, io.SeekStart)
	}
	if err != nil {
		_ = f.Close()
		_ = os.Remove(f.Name())
		return stagedArtifact{}, err
	}
	return stagedArtifact{Artifact{binaryNames[platform], n, sum, input.Signature}, f}, nil
}

func validSignature(sig string) bool {
	if len(sig) != 128 || sig != strings.ToLower(sig) {
		return false
	}
	_, err := hex.DecodeString(sig)
	return err == nil
}

func readRelease(ctx context.Context, db pgutil.DB, version string) (Release, error) {
	var release Release
	err := db.QueryRow(ctx, `SELECT manifest FROM aib_node_releases WHERE version=$1`, version).Scan(&release)
	return release, missingRow(err)
}

func (r *Repository) Releases(ctx context.Context) ([]Release, error) {
	rows, err := r.artifacts.Query(ctx, `SELECT manifest FROM aib_node_releases ORDER BY version`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[Release])
}

func lockRelease(ctx context.Context, tx pgx.Tx, version string) error {
	return pgutil.LockTransactionKey(ctx, tx, "node-release", version)
}

// PublishRelease verifies every upload before opening the publication transaction.
// Individual staging files hold only uncommitted input and are removed on exit.
func (r *Repository) PublishRelease(ctx context.Context, meta Release, inputs map[string]ArtifactInput) (Release, contract.CommittedChanges, error) {
	return r.publishRelease(ctx, meta, inputs, nil)
}

func (r *Repository) publishRelease(ctx context.Context, meta Release, inputs map[string]ArtifactInput, authorize func(context.Context, pgx.Tx) error) (Release, contract.CommittedChanges, error) {
	if !releaseVersion(meta.Version) || len(inputs) == 0 || len(inputs) > len(binaryNames) {
		return Release{}, nil, invalid("Choose a safe release version and at least one supported binary.")
	}
	if meta.Channel == "" {
		meta.Channel = "stable"
		if meta.Version == "dev" || strings.HasPrefix(meta.Version, "dev-") {
			meta.Channel = "dev"
		}
	}
	if meta.Source == "" {
		meta.Source = "upload"
	}
	stage := make(map[string]stagedArtifact, len(inputs))
	for platform, input := range inputs {
		item, err := stageArtifact(platform, input)
		if err != nil {
			return Release{}, nil, err
		}
		defer func() { _ = item.file.Close(); _ = os.Remove(item.file.Name()) }()
		stage[platform] = item
	}
	meta.Artifacts = make(map[string]Artifact, len(inputs))
	modified := false
	err := pgx.BeginFunc(ctx, r.artifacts, func(tx pgx.Tx) error {
		if authorize != nil {
			if err := authorize(ctx, tx); err != nil {
				return err
			}
		}
		if err := lockRelease(ctx, tx, meta.Version); err != nil {
			return err
		}
		var current Release
		err := tx.QueryRow(ctx, `SELECT manifest FROM aib_node_releases WHERE version=$1 FOR UPDATE`, meta.Version).Scan(&current)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		for platform, item := range stage {
			if existing, ok := current.Artifacts[platform]; ok && existing != item.Artifact {
				return conflict("RELEASE_CONFLICT", "This release version and platform already have a different binary.")
			}
			meta.Artifacts[platform] = item.Artifact
		}
		for platform, item := range current.Artifacts {
			meta.Artifacts[platform] = item
		}
		if len(current.Artifacts) > 0 && meta.Source == "upload" {
			meta.Channel, meta.Commit, meta.BuiltAt, meta.Source = current.Channel, current.Commit, current.BuiltAt, current.Source
		}
		modified = meta.Channel != current.Channel || meta.Commit != current.Commit || meta.BuiltAt != current.BuiltAt ||
			meta.Source != current.Source || len(meta.Artifacts) != len(current.Artifacts)
		if !modified {
			return nil
		}
		if _, err := tx.Exec(ctx, `INSERT INTO aib_node_releases(version,manifest) VALUES($1,$2)
            ON CONFLICT(version) DO UPDATE SET manifest=excluded.manifest`, meta.Version, meta); err != nil {
			return err
		}
		buffer := make([]byte, artifactChunk)
		for platform, item := range stage {
			if _, exists := current.Artifacts[platform]; exists {
				continue
			}
			for offset := int64(0); offset < item.Size; {
				n, err := io.ReadFull(item.file, buffer[:min(artifactChunk, item.Size-offset)])
				if err != nil {
					return err
				}
				_, err = tx.Exec(ctx, `INSERT INTO aib_node_artifacts(version,platform,part,content) VALUES($1,$2,$3,$4)`,
					meta.Version, platform, offset/artifactChunk, buffer[:n])
				if err != nil {
					return err
				}
				offset += int64(n)
			}
		}
		return nil
	})
	if err != nil {
		return Release{}, nil, err
	}
	if !modified {
		return meta, nil, nil
	}
	return meta, changes("", "node_release", meta.Version), nil
}

func (r *Repository) DeleteRelease(ctx context.Context, version string) (contract.CommittedChanges, error) {
	if !releaseVersion(version) {
		return nil, invalid("A safe release version is required.")
	}
	err := pgutil.Transact(ctx, r.pool, func(tx pgx.Tx) error {
		if err := lockRelease(ctx, tx, version); err != nil {
			return err
		}
		var target string
		if err := tx.QueryRow(ctx, `SELECT coalesce(node_update->>'targetVersion','') FROM aib_cp_system_settings WHERE id=1 FOR SHARE`).
			Scan(&target); err != nil {
			return err
		}
		if strings.EqualFold(target, version) {
			return conflict("RELEASE_IN_USE", "Select a different target version before deleting this release.")
		}
		var active bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM aib_cp_node_update_jobs WHERE release_version=$1
            AND status IN ('pending','downloading','restarting'))`, version).Scan(&active); err != nil {
			return err
		}
		if active {
			return conflict("RELEASE_IN_USE", "An active Node update still references this release.")
		}
		tag, err := tx.Exec(ctx, `DELETE FROM aib_node_releases WHERE version=$1`, version)
		if err == nil && tag.RowsAffected() == 0 {
			return missing()
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	return contract.CommittedChanges{{Kind: "node_release", ID: contract.EntityID(version), Deleted: true}}, nil
}

// ArtifactReader reads the manifest and all chunks in one read-only snapshot.
// An HTTP adapter can pass it to http.ServeContent for Range and HEAD.
type ArtifactReader struct {
	ctx               context.Context
	tx                pgx.Tx
	version, platform string
	size, position    int64
	part              int64
	content           []byte
}

func (r *Repository) OpenArtifact(ctx context.Context, node Node, version, platform string, now time.Time) (Artifact, *ArtifactReader, error) {
	if !releaseVersion(version) || binaryNames[platform] == "" {
		return Artifact{}, nil, invalid("Invalid release version or platform.")
	}
	if _, err := r.Authenticate(ctx, node, now); err != nil {
		return Artifact{}, nil, err
	}
	tx, err := r.artifacts.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return Artifact{}, nil, err
	}
	release, err := readRelease(ctx, tx, version)
	if err != nil {
		_ = tx.Rollback(context.Background())
		return Artifact{}, nil, err
	}
	meta, ok := release.Artifacts[platform]
	if !ok {
		_ = tx.Rollback(context.Background())
		return Artifact{}, nil, missing()
	}
	return meta, &ArtifactReader{ctx: ctx, tx: tx, version: version, platform: platform, size: meta.Size}, nil
}

func (r *ArtifactReader) Close() error {
	err := r.tx.Rollback(context.Background())
	if errors.Is(err, pgx.ErrTxClosed) {
		return nil
	}
	return err
}

func (r *ArtifactReader) Seek(n int64, whence int) (int64, error) {
	switch whence {
	case io.SeekStart:
	case io.SeekCurrent:
		n += r.position
	case io.SeekEnd:
		n += r.size
	default:
		return 0, errors.New("invalid Node artifact seek origin")
	}
	if n < 0 {
		return 0, errors.New("invalid Node artifact offset")
	}
	r.position = n
	return n, nil
}

func (r *ArtifactReader) Read(out []byte) (int, error) {
	if len(out) == 0 {
		return 0, nil
	}
	if r.position >= r.size {
		return 0, io.EOF
	}
	part := r.position / artifactChunk
	if r.content == nil || part != r.part {
		var chunk []byte
		err := r.tx.QueryRow(r.ctx, `SELECT content FROM aib_node_artifacts WHERE version=$1 AND platform=$2 AND part=$3`,
			r.version, r.platform, part).Scan(&chunk)
		if err != nil {
			return 0, fmt.Errorf("read Node artifact part %d: %w", part, err)
		}
		if int64(len(chunk)) != min(artifactChunk, r.size-part*artifactChunk) {
			return 0, errors.New("hosted Node artifact does not match its manifest")
		}
		r.part, r.content = part, chunk
	}
	n := copy(out, r.content[r.position%artifactChunk:])
	r.position += int64(n)
	return n, nil
}
