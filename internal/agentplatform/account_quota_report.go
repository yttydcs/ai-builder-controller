package agentplatform

import (
	"net/http"
	"time"
)

func (s *Server) receiveAccountQuota(st *state, r *http.Request, raw []byte) (int, any, error) {
	var input struct {
		BindingGeneration string               `json:"bindingGeneration"`
		HarnessID         string               `json:"harnessId"`
		AccountID         string               `json:"accountId"`
		PayloadHash       string               `json:"payloadHash"`
		Plan              string               `json:"plan,omitempty"`
		Quotas            []NativeAccountQuota `json:"quotas"`
		CheckedAt         string               `json:"checkedAt"`
	}
	if len(raw) > 64<<10 || strictDecode(raw, &input) != nil || !safeID(input.HarnessID) || !safeID(input.AccountID) ||
		!validHash(input.PayloadHash) || input.BindingGeneration != "" && !safeID(input.BindingGeneration) || !bounded(input.Plan, 4096) || len(input.Quotas) == 0 {
		return 0, nil, invalid("Invalid account quota report.")
	}
	observed := &MachineAccountState{Status: "authenticated", StorageMode: "file", QuotaStatus: "available", Quotas: input.Quotas, CheckedAt: input.CheckedAt}
	if err := validateMachineAccountState(observed); err != nil {
		return 0, nil, err
	}
	checked, _ := time.Parse(time.RFC3339Nano, input.CheckedAt)
	if checked.After(s.now().Add(5 * time.Minute)) {
		return 0, nil, invalid("Quota checkedAt is in the future.")
	}
	machine := r.PathValue("id")
	b := st.AccountBindings[machine+":"+input.HarnessID]
	discarded := map[string]bool{"applied": false}
	if input.BindingGeneration == "" || b == nil || b.CloudAccountID != input.AccountID || b.SyncedPayloadHash != input.PayloadHash || b.BindingGeneration != input.BindingGeneration {
		return 200, discarded, nil
	}
	s.resources.mu.Lock()
	defer s.resources.mu.Unlock()
	account := s.resources.state.Records[input.AccountID]
	if account.OwnerID != st.Machines[machine].Machine.OwnerID || account.Subscription == nil ||
		account.Subscription.Provider != b.Vendor || account.Subscription.PayloadHash != input.PayloadHash {
		return 200, discarded, nil
	}
	meta := *account.Subscription
	if meta.LastQuota != nil {
		previous, _ := time.Parse(time.RFC3339Nano, meta.LastQuota.CheckedAt)
		if !checked.After(previous) {
			return 200, discarded, nil
		}
	}
	meta.LastQuota, meta.QuotaCheckedAt = accountQuota(observed, machine), &checked
	if input.Plan != "" {
		meta.Plan = input.Plan
	}
	account.Subscription = &meta
	next := cloneAccountResources(s.resources.state)
	next.Records[account.ID] = account
	if err := s.resources.save(next); err != nil {
		return 0, nil, err
	}
	return 200, map[string]bool{"applied": true}, nil
}
