package app

import (
	"context"
	"slices"
	"strings"

	"github.com/ai-builder/controller/internal/control/fleet"
	"github.com/ai-builder/controller/internal/kernel"

	"github.com/jackc/pgx/v5"
)

func (p *casePorts) DiscoverTx(ctx context.Context, tx pgx.Tx, a kernel.Actor, in kernel.DiscoverInput) (kernel.Inventory, error) {
	out := kernel.Inventory{Scope: in.Scope, Items: []kernel.InventoryItem{}, DisabledKinds: []string{"skills", "mcp"}}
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
		attrs := "'{}'::jsonb"
		if in.Kind == "scripts" {
			attrs = `jsonb_build_object('runtime',runtime,'execMode',exec_mode,'machineId',machine_id,'casePurpose',case_purpose,'caseMetrics',case_metrics)`
		}
		q = "select id,name," + col + "," + attrs + " from " + table + " where scope=$1 and project_id=$2 and ($1<>'personal' or owner_id=$3)"
		if in.Kind == "channels" {
			q += " and deleted_at is null"
		}
	case "knowledge":
		q = `select id,record->>'name',0,'{}'::jsonb from aib_mem_libraries l where ($1='personal' and record->>'ownerId'=$3) or ($1='project' and exists(select from aib_cp_projects p where p.id=$2 and p.record->'memoryLibraryIds' ? l.id))`
	case "storage":
		q = `select v->>'id',v->>'name',0,'{}'::jsonb from aib_storage_registry cross join lateral jsonb_each(registry->'volumes') as volume(k,v) where v->>'scope'=$1 and coalesce(v->>'projectId','')=$2 and ($1<>'personal' or v->>'ownerId'=$3)`
	case "accountPools", "account_pools":
		q = `select id,coalesce(record->>'name',id),coalesce((record->>'version')::bigint,0),
 jsonb_build_object('provider',record->>'provider','memberCount',coalesce(jsonb_array_length(record->'accountIds'),0))
 from aib_res_account_pools a where record->>'ownerId'=$3 or exists(select from aib_cp_projects p where p.id=$2 and p.record#>>ARRAY['accountPoolIds',a.record->>'provider']=a.id)`
	case "workspaces":
		q = `select id,coalesce(record#>>'{workspace,name}',path),version,jsonb_build_object('machineId',machine_id,'status',status)
 from aib_cp_workspaces where not deleted and project_id=$2 and ($2<>'' or owner_id=$3)`
	case "projects":
		if a.Runtime {
			return out, messagingDenied()
		}
		q = "select p.id,p.record->>'name',0,'{}'::jsonb from aib_cp_projects p join aib_cp_project_members m on m.project_id=p.id where m.user_id=$3"
	case "", "machines", "harnesses", "models":
		return p.discoverMachines(ctx, tx, a, in, out)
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
		if e = rows.Scan(&v.ID, &v.Name, &v.Version, &v.Attributes); e != nil {
			return out, e
		}
		if len(out.Items) == limit {
			out.NextCursor = out.Items[limit-1].ID
			break
		}

		out.Items = append(out.Items, v)
	}
	return out, rows.Err()
}

func (p *casePorts) discoverMachines(ctx context.Context, tx pgx.Tx, a kernel.Actor, in kernel.DiscoverInput, out kernel.Inventory) (kernel.Inventory, error) {
	machines, e := fleet.PlacementInventoryTx(ctx, tx, fleet.PlacementQuery{Scope: in.Scope.Scope, ProjectID: projectID(in.Scope), RunAs: a.UserID}, p.cfg.Now())
	if e != nil {
		return out, e
	}
	seen := map[string]bool{}
	add := func(id, name string, version int64, attrs map[string]any) {
		if id > in.Cursor && !seen[id] {
			out.Items = append(out.Items, kernel.InventoryItem{ID: id, Name: name, Version: version, Attributes: attrs})
			seen[id] = true
		}
	}
	for _, m := range machines {
		harnesses := []string{}
		for _, h := range m.Harnesses {
			if !h.Available {
				continue
			}
			harnesses = append(harnesses, h.ID)
			if in.Kind == "harnesses" {
				add(h.ID, h.Name, 0, map[string]any{"protocol": h.Protocol})
			}
			if in.Kind == "models" && m.Online && m.AIBRuntime && m.CaseExecutionVersion >= 1 {
				add(m.ID+":"+h.ID, h.ID, 0, map[string]any{"machineId": m.ID, "harnessId": h.ID})
			}
		}
		if in.Kind == "" || in.Kind == "machines" {
			add(m.ID, m.Name, m.MetadataVersion, map[string]any{"os": m.OS, "arch": m.Arch, "online": m.Online, "kind": m.Kind, "caseLabels": m.CaseLabels, "harnesses": harnesses, "scriptExecution": m.ScriptExecution, "aibRuntime": m.AIBRuntime, "capacity": m.Capacity, "used": m.Used})
		}
	}
	slices.SortFunc(out.Items, func(x, y kernel.InventoryItem) int { return strings.Compare(x.ID, y.ID) })
	limit := in.Limit
	if limit < 1 {
		limit = 50
	}
	if len(out.Items) > limit {
		out.Items = out.Items[:limit]
		out.NextCursor = out.Items[limit-1].ID
	}
	if in.Kind == "models" && len(out.Items) > 0 {
		ids := make([]string, len(out.Items))
		for i, v := range out.Items {
			ids[i] = v.ID
		}
		rows, err := tx.Query(ctx, `select machine_id,harness_id,generation,invalidated,record->'snapshot' from aib_cp_catalog_records where machine_id||':'||harness_id=any($1)`, ids)
		if err != nil {
			return out, err
		}
		defer rows.Close()
		catalogs := map[string]fleet.Catalog{}
		for rows.Next() {
			var c fleet.Catalog
			if err = rows.Scan(&c.MachineID, &c.HarnessID, &c.Generation, &c.Invalidated, &c.Snapshot); err != nil {
				return out, err
			}
			catalogs[c.MachineID+":"+c.HarnessID] = c
		}
		if err = rows.Err(); err != nil {
			return out, err
		}
		for i, v := range out.Items {
			c := catalogs[v.ID]
			status := "ready"
			if c.Invalidated {
				status = "invalidated"
			} else if len(c.Snapshot) == 0 {
				status = "missing"
			}
			models, err := c.CaseModels()
			if err != nil {
				return out, err
			}
			out.Items[i].Version = c.Generation
			v.Attributes["status"], v.Attributes["models"] = status, models
		}
	}
	return out, nil
}
