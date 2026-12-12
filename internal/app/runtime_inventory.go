package app

import (
	"context"

	"github.com/ai-builder/controller/internal/api/controlhttp"
	"github.com/ai-builder/controller/internal/control/sessions"
	"github.com/jackc/pgx/v5"
)

func (a *App) runtimeDevices(ctx context.Context, user string, source *sessions.Session) ([]controlhttp.RuntimeDevice, error) {
	type args struct {
		project, session string
		epoch            int64
	}
	x := args{}
	if source != nil {
		x = args{source.ProjectID, source.ID, source.ExecutionEpoch}
	}
	rows, err := a.state.Query(ctx, `WITH RECURSIVE ancestry(id,parent_session_id,meta,resident_id) AS (
        SELECT id,parent_session_id,meta,resident_id FROM aib_cp_sessions WHERE id=$3
        UNION SELECT s.id,s.parent_session_id,s.meta,s.resident_id FROM aib_cp_sessions s JOIN ancestry a ON a.parent_session_id=s.id
    ), resident_grants AS (
        SELECT DISTINCT ON (b->>'deviceId') b->>'deviceId' id,b->>'mode' mode,b->>'ownerId' owner
        FROM aib_cp_resident_agents a CROSS JOIN LATERAL jsonb_array_elements(coalesce(nullif(a.record->'boundDevices','null'),'[]')) b
        JOIN ancestry s ON a.id=coalesce(s.resident_id,s.meta#>>'{session,caseAgentId}')
        WHERE a.record->>'enabled'='true'
        AND (a.active_session_id=s.id OR s.meta#>>'{session,caseId}'<>'')
        AND (a.project_id='' AND a.owner_id=b->>'ownerId' OR EXISTS(SELECT 1 FROM aib_cp_project_members p
            WHERE p.project_id=a.project_id AND p.user_id=b->>'ownerId' AND p.role IN('owner','admin')))
        ORDER BY b->>'deviceId',a.id
    )
    SELECT d.record->>'ownerId',(d.record->>'version')::int,d.id,d.record->>'name',d.record#>>'{connection,type}',d.record#>>'{connection,endpoint}',
        coalesce(d.record#>>'{connection,namespace}',''),
        CASE WHEN $3='' THEN 'allow'
            WHEN EXISTS(SELECT 1 FROM ancestry WHERE meta#>>'{session,caseRole}'='reviewer' OR
                meta#>>'{session,casePhase}'='diagnose' AND meta#>>'{session,caseProtocol}' IN ('incident-recovery/v1','batch-anomaly/v1')) THEN 'read_only'
            WHEN g.mode IS NOT NULL AND b.mode='read_only' THEN 'read_only'
            WHEN g.mode='allow' AND b.mode='ask' THEN 'ask'
            ELSE coalesce(g.mode,nullif(b.mode,''),'ask') END,
        CASE WHEN $3='' THEN 'owner' WHEN g.id IS NOT NULL THEN 'resident_agent' WHEN b.device_id IS NOT NULL THEN 'project' ELSE 'session_grant' END
    FROM aib_res_records d
    LEFT JOIN aib_cp_project_bindings b ON b.device_id=d.id AND b.project_id=$2 AND b.owner_id=d.record->>'ownerId'
        AND EXISTS(SELECT 1 FROM aib_cp_project_members p WHERE p.project_id=$2 AND p.user_id=b.owner_id AND p.role IN('owner','admin'))
    LEFT JOIN resident_grants g ON g.id=d.id AND g.owner=d.record->>'ownerId'
    LEFT JOIN aib_cp_session_device_grants t ON t.session_id=$3 AND t.device_id=d.id AND t.owner_id=$1
        AND t.owner_id=d.record->>'ownerId' AND t.execution_epoch=$4
    WHERE d.record->>'kind'='device_resource'  AND d.record#>>'{connection,type}' IN('ssh','kubernetes','http')
    AND ($3='' AND d.record->>'ownerId'=$1 OR $3<>'' AND (g.id IS NOT NULL OR b.device_id IS NOT NULL OR t.device_id IS NOT NULL) AND
        ($2='' OR EXISTS(SELECT 1 FROM aib_cp_project_members p WHERE p.project_id=$2 AND p.user_id=$1)))
    ORDER BY d.id`, user, x.project, x.session, x.epoch)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[controlhttp.RuntimeDevice])
}
