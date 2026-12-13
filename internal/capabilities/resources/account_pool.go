package resources

import (
	"sort"
	"time"
)

type AccountPool struct {
	ID               string    `json:"id"`
	OwnerID          string    `json:"ownerId,omitempty"`
	Name             string    `json:"name"`
	Provider         string    `json:"provider"`
	AccountIDs       []string  `json:"accountIds"`
	Strategy         string    `json:"strategy"`
	AutoFailover     bool      `json:"autoFailover"`
	CooldownMinutes  int       `json:"cooldownMinutes"`
	Notes            string    `json:"notes,omitempty"`
	RoundRobinCursor int       `json:"roundRobinCursor,omitempty"`
	Version          int       `json:"version"`
	CreatedAt        time.Time `json:"createdAt"`
	UpdatedAt        time.Time `json:"updatedAt"`
}

type AccountHealthState struct {
	Status           string     `json:"status"`
	CooldownUntil    *time.Time `json:"cooldownUntil,omitempty"`
	LastFailureKind  string     `json:"lastFailureKind,omitempty"`
	LastFailureError string     `json:"lastFailureError,omitempty"`
	LastFailedAt     *time.Time `json:"lastFailedAt,omitempty"`
}

type AccountQuotaSummary struct {
	QuotaStatus string         `json:"quotaStatus"`
	Quotas      []AccountQuota `json:"quotas"`
	CheckedAt   string         `json:"checkedAt"`
	MachineID   string         `json:"machineId"`
}

type AccountQuota struct {
	ID            string  `json:"id"`
	Name          string  `json:"name,omitempty"`
	UsedPercent   float64 `json:"usedPercent"`
	WindowMinutes int     `json:"windowMinutes"`
	ResetsAt      string  `json:"resetsAt"`
}

func AccountHealthy(h AccountHealthState, now time.Time) bool {
	return h.Status == "" || h.Status == "healthy" || h.Status == "cooldown" && h.CooldownUntil != nil && !now.Before(*h.CooldownUntil)
}
func quotaReset(q AccountQuota) time.Time {
	t, _ := time.Parse(time.RFC3339Nano, q.ResetsAt)
	return t
}
func minRemainingPercent(q *AccountQuotaSummary) float64 {
	if q == nil || len(q.Quotas) == 0 {
		return 50
	}
	score := 100.0
	for _, w := range q.Quotas {
		score = min(score, 100-w.UsedPercent)
	}
	return score
}
func FutureQuotaReset(q *AccountQuotaSummary, now time.Time, onlyExhausted bool) *time.Time {
	var earliest *time.Time
	if q != nil {
		for _, w := range q.Quotas {
			t := quotaReset(w)
			if t.After(now) && (!onlyExhausted || 100-w.UsedPercent <= 5) && (earliest == nil || t.Before(*earliest)) {
				earliest = &t
			}
		}
	}
	return earliest
}
func QuotaExhausted(q *AccountQuotaSummary, now time.Time) bool {
	if q != nil {
		for _, w := range q.Quotas {
			if w.UsedPercent >= 100 && quotaReset(w).After(now) {
				return true
			}
		}
	}
	return false
}

type PoolCandidate struct {
	Bound bool
	Busy  bool
	Quota *AccountQuotaSummary
}

func SelectPoolCandidate(pool *AccountPool, now time.Time, eligible func(string) (PoolCandidate, bool)) string {
	candidates := make([]PoolCandidate, len(pool.AccountIDs))
	tiers := [2][]int{}
	for i, id := range pool.AccountIDs {
		candidate, ok := eligible(id)
		if !ok {
			continue
		}
		if candidate.Bound {
			return id
		}
		candidates[i] = candidate
		if candidate.Busy {
			tiers[1] = append(tiers[1], i)
		} else {
			tiers[0] = append(tiers[0], i)
		}
	}
	indices := tiers[0]
	if len(indices) == 0 {
		indices = tiers[1]
	}
	if len(indices) == 0 {
		return ""
	}
	switch pool.Strategy {
	case "round_robin":
		cursor := pool.RoundRobinCursor % len(pool.AccountIDs)
		sort.SliceStable(indices, func(i, j int) bool {
			return (indices[i]-cursor+len(pool.AccountIDs))%len(pool.AccountIDs) < (indices[j]-cursor+len(pool.AccountIDs))%len(pool.AccountIDs)
		})
		pool.RoundRobinCursor = (indices[0] + 1) % len(pool.AccountIDs)
	case "quota_first":
		sort.SliceStable(indices, func(i, j int) bool {
			a, b := candidates[indices[i]].Quota, candidates[indices[j]].Quota
			sa, sb := minRemainingPercent(a), minRemainingPercent(b)
			if sa != sb {
				return sa > sb
			}
			ta, tb := FutureQuotaReset(a, now, false), FutureQuotaReset(b, now, false)
			if ta == nil {
				return false
			}
			return tb == nil || ta.Before(*tb)
		})
	}
	return pool.AccountIDs[indices[0]]
}
