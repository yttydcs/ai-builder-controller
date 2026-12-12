package resources

import (
	"slices"
	"time"
)

func SupportedAccountProvider(provider string) bool {
	switch provider {
	case "codex", "antigravity", "claude", "pi", "opencode", "copilot", "qwen":
		return true
	}
	return false
}

func ValidateAccountPool(rs State, pool AccountPool) error {
	if !label(pool.Name, 128) || !SupportedAccountProvider(pool.Provider) || !bounded(pool.Notes, 4096) || pool.CooldownMinutes < 1 || pool.CooldownMinutes > 10080 || len(pool.AccountIDs) > 128 {
		return invalid("Use a name of 1..128 characters, a supported provider, at most 128 accounts, cooldownMinutes 1..10080 and notes up to 4096 characters.")
	}
	if pool.Strategy != "quota_first" && pool.Strategy != "priority" && pool.Strategy != "round_robin" {
		return invalid("strategy must be quota_first, priority or round_robin.")
	}
	seen := map[string]bool{}
	for _, id := range pool.AccountIDs {
		a := rs.Records[id]
		if !safeID(id) || seen[id] || a.OwnerID != pool.OwnerID || a.Kind != "subscription_account" || a.Subscription == nil || !a.Subscription.HasPayload || a.Subscription.Provider != pool.Provider {
			return invalid("Pool members must be unique owned subscription accounts with managed credentials and a matching provider.")
		}
		seen[id] = true
	}
	return nil
}

func RemovePoolAccount(rs *State, owner, accountID string, now time.Time) {
	delete(rs.AccountHealth, accountID)
	for id, pool := range rs.AccountPools {
		if pool.OwnerID == owner && slices.Contains(pool.AccountIDs, accountID) {
			pool.AccountIDs = slices.DeleteFunc(pool.AccountIDs, func(id string) bool { return id == accountID })
			pool.Version++
			pool.UpdatedAt = now.UTC()
			rs.AccountPools[id] = pool
		}
	}
}

func OwnedAccountPool(rs State, owner, id string) (AccountPool, error) {
	p, ok := rs.AccountPools[id]
	if !safeID(id) || !ok || p.OwnerID != owner {
		return AccountPool{}, missing()
	}
	return p, nil
}

func PoolVersion(pool AccountPool, version int) error {
	return VersionMatches(Record{Version: pool.Version}, version)
}
