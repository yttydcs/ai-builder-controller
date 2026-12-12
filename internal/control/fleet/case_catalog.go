package fleet

import (
	"context"
	"encoding/json"

	"github.com/jackc/pgx/v5"
)

// CaseChoicesTx accepts only native IDs observed in the current catalog.
func (r *Repository) CaseChoicesTx(ctx context.Context, tx pgx.Tx, i Instance, harness, model, effort string) (NativeChoices, int64, error) {
	var choices NativeChoices
	c, err := scanCatalog(tx.QueryRow(ctx, `SELECT `+catalogColumns+` FROM aib_cp_catalog_records WHERE machine_id=$1 AND harness_id=$2 AND NOT invalidated
 AND EXISTS(SELECT 1 FROM aib_cp_machines WHERE id=$1 AND instance_id=$3 AND NOT revoked AND EXISTS(SELECT 1 FROM jsonb_array_elements(record#>'{machine,harnesses}') h WHERE h->>'id'=$2 AND h->>'available'='true')) FOR SHARE`, i.MachineID, harness, i.InstanceID))
	if err == pgx.ErrNoRows {
		return choices, 0, nil
	}
	if err != nil {
		return choices, 0, err
	}
	var catalog catalogSnapshot
	if err = json.Unmarshal(c.Snapshot, &catalog); err != nil {
		return choices, 0, err
	}
	for _, m := range catalog.Models {
		if model == "" || catalogModelID(m) != model {
			continue
		}
		if effort == "" {
			return NativeChoices{ModelID: model}, c.Generation, nil
		}
		var options []struct {
			ID, Category string
			Options      []struct{ Value string }
		}
		if len(m["configOptions"]) == 0 {
			continue
		}
		if err = json.Unmarshal(m["configOptions"], &options); err != nil {
			return choices, 0, err
		}
		for _, o := range options {
			if o.Category != "thought_level" && o.Category != "effort" && o.ID != "reasoning_effort" && o.ID != "thinking_level" && o.ID != "effort" {
				continue
			}
			for _, v := range o.Options {
				if v.Value == effort {
					return NativeChoices{ModelID: model, ConfigOptions: map[string]string{o.ID: effort}}, c.Generation, nil
				}
			}
		}
	}
	return choices, 0, nil
}
