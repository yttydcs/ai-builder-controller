package app

import (
	"context"
	"time"

	"github.com/ai-builder/controller/internal/kernel"
	"github.com/jackc/pgx/v5"
)

func (p *casePorts) CaseMetricsTx(ctx context.Context, tx pgx.Tx, caseID string, now time.Time) (kernel.CaseTreeMetrics, error) {
	rows, err := tx.Query(ctx, `WITH RECURSIVE tree(id, status, updated_at, attempt, loops, max_loops, depth) AS (
		SELECT c.id, c.status, c.updated_at,
			c.attempt,
			coalesce((c.projection->>'loops')::int, 0),
			coalesce((c.protocol_snapshot#>>'{protocol,maxLoops}')::int, 0),
			0
		FROM aib_cases c
		WHERE c.id = $1
		UNION ALL
		SELECT ch.id, ch.status, ch.updated_at,
			ch.attempt,
			coalesce((ch.projection->>'loops')::int, 0),
			coalesce((ch.protocol_snapshot#>>'{protocol,maxLoops}')::int, 0),
			t.depth + 1
		FROM aib_cases ch
		JOIN tree t ON ch.parent_case_id = t.id
		WHERE t.depth < 8
	),
	usage AS (
		SELECT
			coalesce(nullif(s.meta#>>'{session,caseId}',''), s.meta#>>'{session,caseExecution,caseId}') AS case_id,
			count(*)::int AS session_count,
			coalesce(sum(coalesce((s.meta#>>'{session,contextUsage,inputTokens}')::bigint, 0)), 0)::bigint AS input_tokens,
			coalesce(sum(coalesce((s.meta#>>'{session,contextUsage,cachedTokens}')::bigint, 0)), 0)::bigint AS cached_tokens,
			coalesce(sum(coalesce((s.meta#>>'{session,contextUsage,outputTokens}')::bigint, 0)), 0)::bigint AS output_tokens,
			coalesce(sum(
				CASE
					WHEN coalesce((s.meta#>>'{session,contextUsage,totalTokens}')::bigint, 0) > 0
						THEN (s.meta#>>'{session,contextUsage,totalTokens}')::bigint
					WHEN coalesce((s.meta#>>'{session,contextUsage,usedTokens}')::bigint, 0) > 0
						THEN (s.meta#>>'{session,contextUsage,usedTokens}')::bigint
					ELSE coalesce((s.meta#>>'{session,contextUsage,inputTokens}')::bigint, 0) +
						coalesce((s.meta#>>'{session,contextUsage,outputTokens}')::bigint, 0)
				END
			), 0)::bigint AS total_tokens
		FROM aib_cp_sessions s
		WHERE coalesce(nullif(s.meta#>>'{session,caseId}',''), s.meta#>>'{session,caseExecution,caseId}') IN (SELECT id FROM tree)
		GROUP BY 1
	)
	SELECT t.id, t.status,
		coalesce((SELECT e.recorded_at FROM aib_case_events e WHERE e.case_id = t.id AND e.seq = 1), t.updated_at),
		t.updated_at, t.attempt, t.loops, t.max_loops,
		coalesce(u.session_count, 0),
		coalesce(u.input_tokens, 0),
		coalesce(u.cached_tokens, 0),
		coalesce(u.output_tokens, 0),
		coalesce(u.total_tokens, 0)
	FROM tree t
	LEFT JOIN usage u ON u.case_id = t.id`, caseID)
	if err != nil {
		return kernel.CaseTreeMetrics{}, err
	}
	defer rows.Close()

	byCase := map[string]kernel.CaseNodeMetrics{}
	var self kernel.CaseNodeMetrics
	var tree kernel.CaseNodeMetrics
	tree.CaseID = caseID
	for rows.Next() {
		var id, status string
		var createdAt, updatedAt time.Time
		var attempt int64
		var loops, maxLoops, sessCount int
		var inTok, cachedTok, outTok, totalTok int64
		if err := rows.Scan(&id, &status, &createdAt, &updatedAt, &attempt, &loops, &maxLoops, &sessCount, &inTok, &cachedTok, &outTok, &totalTok); err != nil {
			return kernel.CaseTreeMetrics{}, err
		}
		terminal := status == "succeeded" || status == "failed" || status == "canceled"
		endAt := now
		if terminal {
			endAt = updatedAt
		}
		durMs := endAt.Sub(createdAt).Milliseconds()
		if durMs < 0 {
			durMs = 0
		}
		node := kernel.CaseNodeMetrics{
			CaseID:       id,
			DurationMs:   durMs,
			Active:       !terminal,
			Attempt:      attempt,
			Loops:        loops,
			MaxLoops:     maxLoops,
			SessionCount: sessCount,
			InputTokens:  inTok,
			CachedTokens: cachedTok,
			OutputTokens: outTok,
			TotalTokens:  totalTok,
		}
		byCase[id] = node
		if id == caseID {
			self = node
			tree.DurationMs = node.DurationMs
			tree.Active = node.Active
			tree.Attempt = node.Attempt
			tree.Loops = node.Loops
			tree.MaxLoops = node.MaxLoops
		}
		tree.SessionCount += node.SessionCount
		tree.InputTokens += node.InputTokens
		tree.CachedTokens += node.CachedTokens
		tree.OutputTokens += node.OutputTokens
		tree.TotalTokens += node.TotalTokens
		if node.Active {
			tree.Active = true
		}
	}
	if err := rows.Err(); err != nil {
		return kernel.CaseTreeMetrics{}, err
	}
	return kernel.CaseTreeMetrics{
		Self:   self,
		Tree:   tree,
		ByCase: byCase,
	}, nil
}
