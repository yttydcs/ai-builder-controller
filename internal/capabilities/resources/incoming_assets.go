package resources

import (
	"context"
	"maps"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"
)

type IncomingAsset struct {
	ID, Name string
	Content  []byte
}

// SaveIncomingAssets stores a batch while the caller holds the store lock through commit.
func (s *Store) SaveIncomingAssets(ctx context.Context, tx pgx.Tx, owner, project string, assets []IncomingAsset, now time.Time) ([]Record, error) {
	result := make([]Record, 0, len(assets))
	next := s.state
	next.Records = maps.Clone(s.state.Records)
	for _, asset := range assets {
		record, exists := next.Records[asset.ID]
		if !exists {
			blob, err := newID("blob_")
			if err != nil {
				return nil, err
			}
			record = Record{ID: asset.ID, Kind: "asset", OwnerID: owner, ProjectID: project, Name: asset.Name,
				BlobID: blob, Size: int64(len(asset.Content)), Hash: digest(asset.Content), MediaType: http.DetectContentType(asset.Content),
				Version: 1, CreatedAt: now, UpdatedAt: now}
			if err := s.CheckQuota(next, record); err != nil {
				return nil, err
			}
			if err := s.writeBlobTx(ctx, tx, blob, asset.Content, now); err != nil {
				return nil, err
			}
			if err := s.saveResourceRecord(ctx, tx, record, now); err != nil {
				return nil, err
			}
			next.Records[asset.ID] = record
		}
		result = append(result, record)
	}
	return result, nil
}
