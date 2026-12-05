package agentplatform

import (
	"errors"
	"math"
	"net/mail"
	"time"
)

type NativeAccountQuota struct {
	ID            string  `json:"id"`
	Name          string  `json:"name,omitempty"`
	UsedPercent   float64 `json:"usedPercent"`
	WindowMinutes int     `json:"windowMinutes"`
	ResetsAt      string  `json:"resetsAt"`
}

// NativeAccount contains only public, read-only identity and quota metadata.
// Authentication secrets and raw provider replies are never part of this DTO.
type NativeAccount struct {
	Status      string               `json:"status"`
	AuthType    string               `json:"authType,omitempty"`
	Email       string               `json:"email,omitempty"`
	Plan        string               `json:"plan,omitempty"`
	QuotaStatus string               `json:"quotaStatus"`
	Quotas      []NativeAccountQuota `json:"quotas"`
	CheckedAt   string               `json:"checkedAt"`
}

func ownedAccountMachine(st *state, owner, machineID, projectID string) bool {
	machine := st.Machines[machineID]
	return projectID == "" && machine != nil && !machine.Machine.Revoked && machine.Machine.OwnerID == owner
}

func accountInspectionAccess(st *state, p principal, machineID, projectID string) error {
	if p.Legacy || p.CookieToken == "" {
		return problem(403, "ACCOUNT_REQUIRED", "Native account inspection requires a personal account sign-in.")
	}
	if !ownedAccountMachine(st, p.UserID, machineID, projectID) {
		return missing()
	}
	return nil
}

func optionalAccountLabel(value string, maximum int) bool {
	return value == "" || label(value, maximum)
}

func validateAccountInspection(kind string, result *InspectResult) error {
	if kind != "account" {
		if result.Account != nil || result.Capabilities.Account {
			return errors.New("account metadata requires an account inspection")
		}
		return nil
	}
	c := result.Capabilities
	if c.Models || c.Skills || c.Commands || c.NativeSessions || c.NativeHistory || c.ModelSelection || len(result.Models) > 0 || len(result.Tokens) > 0 || len(result.NativeSessions) > 0 || result.NativeSession != nil || result.NextCursor != "" || len(result.ConfigOptions) > 0 || result.Catalog != nil {
		return errors.New("account inspection contains unrelated catalog or session fields")
	}
	if !c.Account {
		if result.Account != nil || len(result.Warnings) == 0 {
			return errors.New("unsupported account inspection requires a warning and no account metadata")
		}
		return nil
	}
	a := result.Account
	if a == nil || a.Quotas == nil || len(a.Quotas) > 32 || !optionalAccountLabel(a.AuthType, 128) || !optionalAccountLabel(a.Plan, 128) {
		return errors.New("invalid native account metadata")
	}
	if _, err := time.Parse(time.RFC3339Nano, a.CheckedAt); err != nil {
		return errors.New("invalid account inspection timestamp")
	}
	if a.Email != "" {
		email, err := mail.ParseAddress(a.Email)
		if err != nil || email.Address != a.Email || email.Name != "" || len(a.Email) > 254 {
			return errors.New("invalid native account email")
		}
	}
	switch a.Status {
	case "authenticated", "signed_out", "not_required", "unavailable":
	default:
		return errors.New("invalid native account status")
	}
	if a.Status != "authenticated" && (a.Email != "" || a.Plan != "") {
		return errors.New("unauthenticated account cannot advertise identity or a subscription plan")
	}
	switch a.QuotaStatus {
	case "available":
		if a.Status != "authenticated" || len(a.Quotas) == 0 {
			return errors.New("available account quota requires authenticated identity and windows")
		}
	case "unavailable", "not_applicable":
		if len(a.Quotas) > 0 {
			return errors.New("unavailable account quota cannot advertise windows")
		}
	default:
		return errors.New("invalid native quota status")
	}
	if (a.Status == "unavailable" || a.QuotaStatus == "unavailable") && len(result.Warnings) == 0 {
		return errors.New("unavailable native account metadata requires an explicit warning")
	}
	seen := map[string]bool{}
	for _, quota := range a.Quotas {
		if !label(quota.ID, 256) || seen[quota.ID] || !optionalAccountLabel(quota.Name, 256) || math.IsNaN(quota.UsedPercent) || math.IsInf(quota.UsedPercent, 0) || quota.UsedPercent < 0 || quota.UsedPercent > 100 || quota.WindowMinutes < 1 || quota.WindowMinutes > 525600 {
			return errors.New("invalid native account quota window")
		}
		if _, err := time.Parse(time.RFC3339Nano, quota.ResetsAt); err != nil {
			return errors.New("invalid native quota reset timestamp")
		}
		seen[quota.ID] = true
	}
	return nil
}
