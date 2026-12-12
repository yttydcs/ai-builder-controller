package app

import (
	"context"

	"github.com/ai-builder/controller/internal/kernel"

	"github.com/jackc/pgx/v5"
)

func (p *casePorts) DiscoverTx(ctx context.Context, tx pgx.Tx, a kernel.Actor, in kernel.DiscoverInput) (kernel.Inventory, error) {
	out := kernel.Inventory{Scope: in.Scope, Items: []kernel.InventoryItem{}, DisabledKinds: []string{}}
	for _, v := range []struct {
		name     string
		disabled bool
	}{{"tables", p.cfg.DisableTables}, {"channels", p.cfg.DisableMessaging}, {"knowledge", p.cfg.DisableKnowledge}, {"storage", p.cfg.DisableStorage}} {
		if v.disabled {
			out.DisabledKinds = append(out.DisabledKinds, v.name)
			if v.name == in.Kind {
				return out, nil
			}
		}
	}
	q := ""
	switch in.Kind {
	case "scripts", "tables", "channels":
		table, col := "aib_scripts", "version"
		if in.Kind == "tables" {
			table, col = "aib_data_tables", "schema_version"
		}
		if in.Kind == "channels" {
			table = "aib_channels"
		}
		q = "select id,name," + col + " from " + table + " where scope=$1 and project_id=$2 and ($1<>'personal' or owner_id=$3)"
		if in.Kind == "channels" {
			q += " and deleted_at is null"
		}
	case "knowledge":
		q = `select id,record->>'name',0 from aib_mem_libraries l where ($1='personal' and record->>'ownerId'=$3) or ($1='project' and exists(select from aib_cp_projects p where p.id=$2 and p.record->'memoryLibraryIds' ? l.id))`
	case "storage":
		q = `select v->>'id',v->>'name',0 from aib_storage_registry cross join lateral jsonb_each(registry->'volumes') as volume(k,v) where v->>'scope'=$1 and coalesce(v->>'projectId','')=$2 and ($1<>'personal' or v->>'ownerId'=$3)`
	case "skills", "mcp":
		q = `select id,record->>'name',coalesce((record->>'version')::bigint,1) from aib_res_records where coalesce(record->>'projectId','')=$2 and record->>'ownerId'=$3`
		if in.Kind == "skills" {
			q += " and record->>'kind'='skill'"
		} else {
			q += " and record->>'kind'='json' and record->>'category'='mcp'"
		}
	case "accountPools":
		q = "select id,coalesce(record->>'name',id),0 from aib_res_account_pools where record->>'ownerId'=$3"
	case "projects":
		if a.Runtime {
			return out, messagingDenied()
		}
		q = "select p.id,p.record->>'name',0 from aib_cp_projects p join aib_cp_project_members m on m.project_id=p.id where m.user_id=$3"
	case "", "machines", "harnesses":
		q = `select id,coalesce(record#>>'{machine,name}',id),version from aib_cp_machines where not revoked and (($1='personal' and owner_id=$3) or $1='system' or ($1='project' and exists(select from aib_cp_locations l where l.project_id=$2 and l.machine_id=aib_cp_machines.id)))`
		if in.Kind == "harnesses" {
			q = "select distinct h->>'id',coalesce(h->>'name',h->>'id'),0 from aib_cp_machines m cross join lateral jsonb_array_elements(m.record#>'{machine,harnesses}') h where m.id in (select id from (" + q + ") machines) and h->>'available'='true'"
		}
	default:
		return out, nil
	}
	limit := in.Limit
	if limit < 1 {
		limit = 50
	}
	rows, e := tx.Query(ctx, "select * from ("+q+") items(id,name,version) where id>$4 and $1::text is not null and $2::text is not null order by id limit $5", in.Scope.Scope, projectID(in.Scope), a.UserID, in.Cursor, limit+1)
	if e != nil {
		return out, e
	}
	defer rows.Close()
	for rows.Next() {
		var v kernel.InventoryItem
		if e = rows.Scan(&v.ID, &v.Name, &v.Version); e != nil {
			return out, e
		}
		if len(out.Items) == limit {
			out.NextCursor = out.Items[limit-1].ID
			break
		}
		v.Attributes = map[string]any{}
		out.Items = append(out.Items, v)
	}
	return out, rows.Err()
}
