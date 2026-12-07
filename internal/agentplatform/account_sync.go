package agentplatform

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"time"
)

func (s *Server) accountSyncRoutes() {
	s.route("POST /api/v1/machines/{id}/account-quota", "node", true, s.receiveAccountQuota)
	for _, action := range []string{"inspect", "pull", "push", "rollback", "clear"} {
		s.route("POST /api/v1/account-sync/"+action, "admin", true, s.startAccountSync)
	}
	s.route("GET /api/v1/account-sync/bindings", "admin", false, s.getAccountBindings)
	s.route("GET /api/v1/account-sync/operations/{id}", "admin", false, s.getAccountSync)
	s.route("GET /api/v1/machines/{id}/account-sync/{opId}/payload", "node", false, s.getAccountSyncPayload)
	s.route("POST /api/v1/machines/{id}/account-sync/{opId}/payload", "node", true, s.receiveAccountSyncPayload)
}

func ownedSyncMachine(st *state, owner, machineID, harnessID string) (*machineRecord, error) {
	m := st.Machines[machineID]
	if !safeID(machineID) || !safeID(harnessID) || m == nil || m.Machine.OwnerID != owner || m.Machine.Revoked {
		return nil, missing()
	}
	return m, nil
}
func (s *Server) accountSyncMachine(st *state, owner, machineID, harnessID string) (*machineRecord, string, error) {
	m, err := ownedSyncMachine(st, owner, machineID, harnessID)
	if err != nil {
		return nil, "", err
	}
	if m.CatalogProbeLease != nil {
		return nil, "", conflict("Wait for the Worker catalog probe to finish before synchronizing accounts.")
	}
	if !machineOnline(m.Machine, s.now()) {
		return nil, "", conflict("Wait for the owned machine to reconnect before synchronizing accounts.")
	}
	if !m.Machine.AccountSync {
		return nil, "", problem(422, "NODE_UPDATE_REQUIRED", "This Node does not advertise accountSync; upgrade it before synchronizing accounts.")
	}
	for _, h := range m.Machine.Harnesses {
		if h.ID == harnessID {
			return m, accountVendor(h), nil
		}
	}
	return nil, "", problem(422, "HARNESS_UNAVAILABLE", "This machine does not advertise the selected Harness.")
}
func (s *Server) accountResourceLocked(owner, id string, version int, requirePayload bool) (personalResource, error) {
	r, ok := s.resources.state.Records[id]
	if !ok || r.OwnerID != owner || r.Kind != "subscription_account" {
		return personalResource{}, missing()
	}
	if err := versionMatches(r, version); err != nil {
		return personalResource{}, err
	}
	if requirePayload && !r.Subscription.HasPayload {
		return personalResource{}, conflict("This cloud account has no managed credentials.")
	}
	return r, nil
}
func (s *Server) accountBinding(st *state, machine, harness, vendor string) *MachineAccountBinding {
	if st.AccountBindings == nil {
		st.AccountBindings = map[string]*MachineAccountBinding{}
	}
	key := machine + ":" + harness
	b := st.AccountBindings[key]
	if b == nil {
		b = &MachineAccountBinding{MachineID: machine, HarnessID: harness, Vendor: vendor}
		st.AccountBindings[key] = b
	}
	if vendor != "" {
		b.Vendor = vendor
	}
	b.UpdatedAt = s.now().UTC()
	return b
}
func unbindAccount(b *MachineAccountBinding) {
	b.BindingGeneration = ""
	b.CloudAccountID, b.CloudAccountVersion, b.SyncedPayloadHash = "", 0, ""
	b.LastSyncedAt = nil
}
func validateSelectedProviders(providers []string) error {
	if len(providers) > 256 {
		return invalid("Select at most 256 providers.")
	}
	seen := map[string]bool{}
	for _, id := range providers {
		if !label(id, 256) || seen[id] {
			return invalid("Selected provider IDs must be nonempty and unique.")
		}
		seen[id] = true
	}
	return nil
}
func (s *Server) queueAccountSync(st *state, m *machineRecord, record accountSyncRecord) (AccountSyncOperation, error) {
	// Keep retry receipts for seven days; backups remain referenced by bindings.
	for id, previous := range st.AccountSync {
		b := st.AccountBindings[previous.Operation.MachineID+":"+previous.Operation.HarnessID]
		linked := b != nil && b.CloudAccountID != "" && b.CloudAccountID == previous.Operation.AccountID && b.CloudAccountVersion == previous.Operation.AccountVersion
		if !linked && s.now().After(previous.Operation.ExpiresAt.Add(7*24*time.Hour)) {
			delete(st.AccountSync, id)
		} else if previous.Operation.Status == "pending" && !s.now().Before(previous.Operation.ExpiresAt) {
			previous.Operation.Status, previous.Operation.Error = "expired", "Account synchronization expired; request a new operation."
		}
	}
	commands := st.Commands[:0]
	for _, command := range st.Commands {
		if command.Command.Type != "account_sync" || st.AccountSync[command.Command.ID] != nil {
			commands = append(commands, command)
		}
	}
	st.Commands = commands
	if len(st.AccountSync) >= maximumAccountSyncOperations || len(st.Commands) >= 100000 {
		return AccountSyncOperation{}, errStateLimit
	}
	if st.AccountSync == nil {
		st.AccountSync = map[string]*accountSyncRecord{}
	}
	if record.Operation.Action == "push" && record.Operation.AccountID != "" {
		s.resources.mu.Lock()
		if acc, ok := s.resources.state.Records[record.Operation.AccountID]; ok && acc.OwnerID == m.Machine.OwnerID && acc.Subscription != nil && acc.Subscription.HasPayload {
			if content, rErr := s.readInventoryContent(acc); rErr == nil && content.AccountPayload != nil {
				if trueHash, hErr := normalizeAccountPayload(content.AccountPayload); hErr == nil {
					record.PayloadHash = trueHash
					if acc.Subscription.PayloadHash != trueHash {
						nextRes := cloneAccountResources(s.resources.state)
						subCopy := *acc.Subscription
						subCopy.PayloadHash = trueHash
						acc.Subscription = &subCopy
						nextRes.Records[acc.ID] = acc
						_ = s.resources.save(nextRes)
					}
				}
			}
		}
		s.resources.mu.Unlock()
	}
	id, err := newID("acctop_")
	if err != nil {
		return AccountSyncOperation{}, err
	}
	now := s.now().UTC()
	record.OwnerID, record.InstanceID = m.Machine.OwnerID, m.Machine.InstanceID
	record.Operation.ID, record.Operation.Status, record.Operation.CreatedAt, record.Operation.ExpiresAt = id, "pending", now, now.Add(10*time.Minute)
	st.AccountSync[id] = &record
	// Delivery materializes public command metadata only. Credentials use the Node-only endpoint.
	st.Commands = append(st.Commands, &commandRecord{Command: Command{ID: id, MachineID: m.Machine.ID, Type: "account_sync", Payload: map[string]any{"operationId": id}, CreatedAt: now}, InstanceID: record.InstanceID})
	return record.Operation, nil
}
func (s *Server) startAccountSync(st *state, r *http.Request, raw []byte) (int, any, error) {
	action := strings.TrimPrefix(r.URL.Path, "/api/v1/account-sync/")
	if action == "push" {
		return s.startAccountPush(st, r, raw)
	}
	var input struct {
		MachineID              string   `json:"machineId"`
		HarnessID              string   `json:"harnessId"`
		TargetAccountID        string   `json:"targetAccountId,omitempty"`
		ExpectedAccountVersion int      `json:"expectedAccountVersion,omitempty"`
		Name                   string   `json:"name,omitempty"`
		Plan                   string   `json:"plan,omitempty"`
		Notes                  string   `json:"notes,omitempty"`
		Pool                   string   `json:"pool,omitempty"`
		Tags                   []string `json:"tags,omitempty"`
		SelectedProviders      []string `json:"selectedProviders,omitempty"`
		BackupID               string   `json:"backupId,omitempty"`
		UnbindOnly             bool     `json:"unbindOnly,omitempty"`
	}
	if strictDecode(raw, &input) != nil {
		return 0, nil, invalid("Invalid account synchronization JSON.")
	}
	owner := actor(r).UserID
	if machine, err := ownedSyncMachine(st, owner, input.MachineID, input.HarnessID); err != nil {
		return 0, nil, err
	} else if machine.CatalogProbeLease != nil {
		return 0, nil, conflict("Wait for the Worker catalog probe to finish before synchronizing accounts.")
	}
	if action == "clear" && input.UnbindOnly {
		b := s.accountBinding(st, input.MachineID, input.HarnessID, "")
		cancelAccountTransfers(st, input.MachineID, input.HarnessID)
		unbindAccount(b)
		invalidateAccountCatalog(st, b.MachineID, b.HarnessID)
		return 200, map[string]any{"ok": true, "binding": b}, nil
	}
	m, vendor, err := s.accountSyncMachine(st, owner, input.MachineID, input.HarnessID)
	if err != nil {
		return 0, nil, err
	}
	if err := validateSelectedProviders(input.SelectedProviders); err != nil {
		return 0, nil, err
	}
	record := accountSyncRecord{Vendor: vendor, SelectedProviders: input.SelectedProviders, Operation: AccountSyncOperation{Action: action, MachineID: input.MachineID, HarnessID: input.HarnessID}}
	b := st.AccountBindings[input.MachineID+":"+input.HarnessID]
	if action == "pull" {
		if vendor == "" {
			return 0, nil, problem(422, "ACCOUNT_VENDOR_UNSUPPORTED", "The selected Harness has no portable account driver.")
		}
		if !optionalInventoryLabel(input.Name, 128) || !bounded(input.Plan, 4096) || !bounded(input.Pool, 128) || len(input.Tags) > 128 {
			return 0, nil, invalid("Invalid cloud account metadata.")
		}
		for _, tag := range input.Tags {
			if !label(tag, 256) {
				return 0, nil, invalid("Invalid account tag.")
			}
		}
		if err := validateInventoryContent(inventoryContent{Notes: input.Notes}, false, s.resources.limits.MaxConfigurationBytes); err != nil {
			return 0, nil, err
		}
		if input.TargetAccountID != "" {
			s.resources.mu.Lock()
			account, err := s.accountResourceLocked(owner, input.TargetAccountID, input.ExpectedAccountVersion, false)
			s.resources.mu.Unlock()
			if err != nil {
				return 0, nil, err
			}
			if account.Subscription.Provider != vendor {
				return 0, nil, invalid("The target cloud account provider does not match the Harness.")
			}
			record.Operation.AccountID, record.Operation.AccountVersion = account.ID, account.Version
		} else if input.ExpectedAccountVersion != 0 {
			return 0, nil, invalid("A new cloud account must not specify expectedAccountVersion.")
		}
		record.Name, record.Plan, record.Notes, record.Pool, record.Tags = input.Name, input.Plan, input.Notes, input.Pool, input.Tags
	}
	if action == "rollback" {
		record.BackupID = input.BackupID
		if record.BackupID == "" && b != nil {
			record.BackupID = b.LastBackupID
		}
		if !safeID(record.BackupID) {
			return 0, nil, invalid("Select a backup or a binding with a previous backup.")
		}
	}
	if action == "clear" && b != nil && b.CloudAccountID != "" {
		record.Operation.AccountID, record.Operation.AccountVersion = b.CloudAccountID, b.CloudAccountVersion
		s.resources.mu.Lock()
		account := s.resources.state.Records[b.CloudAccountID]
		if account.Subscription != nil {
			record.SelectedProviders = accountClearProviders(st, b, account.Subscription.SubProviders)
		}
		s.resources.mu.Unlock()
	}
	op, err := s.queueAccountSync(st, m, record)
	if err != nil {
		return 0, nil, err
	}
	return 202, map[string]any{"operation": op}, nil
}

type accountPushTarget struct {
	MachineID         string   `json:"machineId"`
	HarnessID         string   `json:"harnessId"`
	SelectedProviders []string `json:"selectedProviders,omitempty"`
}
type accountMigration struct {
	MachineID  string `json:"machineId"`
	HarnessID  string `json:"harnessId"`
	ClearLocal bool   `json:"clearLocal,omitempty"`
}

func (s *Server) startAccountPush(st *state, r *http.Request, raw []byte) (int, any, error) {
	var input struct {
		AccountID              string              `json:"accountId"`
		ExpectedAccountVersion int                 `json:"expectedAccountVersion"`
		Targets                []accountPushTarget `json:"targets"`
		MigrateFrom            []accountMigration  `json:"migrateFrom,omitempty"`
	}
	if strictDecode(raw, &input) != nil {
		return 0, nil, invalid("Invalid account push JSON.")
	}
	if len(input.Targets) == 0 || len(input.Targets) > 256 || len(input.MigrateFrom) > 256 {
		return 0, nil, invalid("Select between 1 and 256 push targets and at most 256 migration sources.")
	}
	owner := actor(r).UserID
	s.resources.mu.Lock()
	account, err := s.accountResourceLocked(owner, input.AccountID, input.ExpectedAccountVersion, true)
	s.resources.mu.Unlock()
	if err != nil {
		return 0, nil, err
	}
	targets := map[string]bool{}
	machines := map[string]*machineRecord{}
	for _, target := range input.Targets {
		m, vendor, err := s.accountSyncMachine(st, owner, target.MachineID, target.HarnessID)
		if err != nil {
			return 0, nil, err
		}
		if vendor != account.Subscription.Provider {
			return 0, nil, invalid("The cloud account provider does not match the target Harness.")
		}
		if err := validateSelectedProviders(target.SelectedProviders); err != nil {
			return 0, nil, err
		}
		for _, id := range target.SelectedProviders {
			found := false
			for _, provider := range account.Subscription.SubProviders {
				if provider == id {
					found = true
				}
			}
			if !found {
				return 0, nil, invalid("A selected provider is absent from this cloud account.")
			}
		}
		key := target.MachineID + ":" + target.HarnessID
		if targets[key] {
			return 0, nil, invalid("Push targets must be unique.")
		}
		targets[key] = true
		machines[key] = m
	}
	sources := map[string]bool{}
	for _, source := range input.MigrateFrom {
		if machine, err := ownedSyncMachine(st, owner, source.MachineID, source.HarnessID); err != nil {
			return 0, nil, err
		} else if machine.CatalogProbeLease != nil {
			return 0, nil, conflict("Wait for the Worker catalog probe to finish before migrating accounts.")
		}
		key := source.MachineID + ":" + source.HarnessID
		if sources[key] || targets[key] {
			return 0, nil, invalid("Migration sources must be unique and separate from push targets.")
		}
		sources[key] = true
		b := st.AccountBindings[key]
		if b == nil || b.CloudAccountID != account.ID {
			return 0, nil, conflict("A migration source is not bound to this cloud account.")
		}
	}
	operations := []AccountSyncOperation{}
	warnings := []string{}
	for _, target := range input.Targets {
		record := accountSyncRecord{Vendor: account.Subscription.Provider, PayloadHash: account.Subscription.PayloadHash, SelectedProviders: target.SelectedProviders, Operation: AccountSyncOperation{Action: "push", MachineID: target.MachineID, HarnessID: target.HarnessID, AccountID: account.ID, AccountVersion: account.Version}}
		if len(record.SelectedProviders) == 0 {
			record.SelectedProviders = account.Subscription.SubProviders
		}
		op, err := s.queueAccountSync(st, machines[target.MachineID+":"+target.HarnessID], record)
		if err != nil {
			return 0, nil, err
		}
		operations = append(operations, op)
	}
	for _, source := range input.MigrateFrom {
		b := st.AccountBindings[source.MachineID+":"+source.HarnessID]
		if source.ClearLocal {
			m, vendor, err := s.accountSyncMachine(st, owner, source.MachineID, source.HarnessID)
			if err == nil && vendor == account.Subscription.Provider {
				op, err := s.queueAccountSync(st, m, accountSyncRecord{Vendor: vendor, SelectedProviders: accountClearProviders(st, b, account.Subscription.SubProviders), Operation: AccountSyncOperation{Action: "clear", MachineID: source.MachineID, HarnessID: source.HarnessID, AccountID: account.ID, AccountVersion: account.Version}})
				if err != nil {
					return 0, nil, err
				}
				operations = append(operations, op)
			} else {
				warnings = append(warnings, "The migration source could not receive a local clear; its cloud binding was removed.")
			}
		}
		cancelAccountTransfers(st, source.MachineID, source.HarnessID)
		unbindAccount(b)
		invalidateAccountCatalog(st, b.MachineID, b.HarnessID)
		b.UpdatedAt = s.now().UTC()
	}
	bound := map[string]bool{}
	for key, b := range st.AccountBindings {
		if b.CloudAccountID == account.ID && !sources[key] {
			if m := st.Machines[b.MachineID]; m != nil && !m.Machine.Revoked {
				bound[b.MachineID] = true
			}
		}
	}
	for _, pending := range st.AccountSync {
		op := pending.Operation
		if op.Action == "push" && op.AccountID == account.ID && op.Status == "pending" && s.now().Before(op.ExpiresAt) && !sources[op.MachineID+":"+op.HarnessID] {
			bound[op.MachineID] = true
		}
	}
	for _, target := range input.Targets {
		bound[target.MachineID] = true
	}
	if account.Subscription.AuthKind == "oauth_session" && len(bound) > 1 {
		warnings = append(warnings, "OAuth Refresh Token rotation may conflict when this session is synchronized across multiple machines.")
	}
	return 202, map[string]any{"operations": operations, "warnings": warnings}, nil
}

func (s *Server) getAccountBindings(st *state, r *http.Request, _ []byte) (int, any, error) {
	bindings := []any{}
	s.resources.mu.Lock()
	defer s.resources.mu.Unlock()
	for _, key := range sortedKeys(st.AccountBindings) {
		b := st.AccountBindings[key]
		if _, err := ownedSyncMachine(st, actor(r).UserID, b.MachineID, b.HarnessID); err != nil {
			continue
		}
		account := s.resources.state.Records[b.CloudAccountID]
		var a *subscriptionAccount
		if account.OwnerID == actor(r).UserID {
			a = account.Subscription
		}
		bindings = append(bindings, struct {
			*MachineAccountBinding
			SyncState string `json:"syncState"`
		}{b, accountBindingSyncState(b, a)})
	}
	return 200, map[string]any{"bindings": bindings}, nil
}
func (s *Server) getAccountSync(st *state, r *http.Request, _ []byte) (int, any, error) {
	record := st.AccountSync[r.PathValue("id")]
	if record == nil || record.OwnerID != actor(r).UserID {
		return 0, nil, missing()
	}
	if _, err := ownedSyncMachine(st, actor(r).UserID, record.Operation.MachineID, record.Operation.HarnessID); err != nil {
		return 0, nil, err
	}
	op := record.Operation
	if op.Status == "pending" && !s.now().Before(op.ExpiresAt) {
		op.Status, op.Error = "expired", "Account synchronization expired; request a new operation."
	}
	return 200, map[string]any{"operation": op}, nil
}
func retireAccountSync(st *state, machineID, message string) {
	for _, record := range st.AccountSync {
		if record.Operation.MachineID == machineID && record.Operation.Status == "pending" {
			record.Operation.Status, record.Operation.Error = "failed", message
		}
	}
	for _, command := range st.Commands {
		if command.Command.MachineID == machineID && command.Command.Type == "account_sync" && command.Result == nil {
			command.Retired = true
		}
	}
}
func (s *Server) pendingAccountSync(st *state, machineID, operationID, action string) (*accountSyncRecord, error) {
	record := st.AccountSync[operationID]
	m := st.Machines[machineID]
	if record == nil || record.Operation.MachineID != machineID || m == nil || m.Machine.Revoked || record.OwnerID != m.Machine.OwnerID {
		return nil, missing()
	}
	if record.InstanceID != m.Machine.InstanceID || !m.Machine.AccountSync {
		return nil, conflict("This account operation belongs to an inactive Node instance.")
	}
	if record.Operation.Status != "pending" || !s.now().Before(record.Operation.ExpiresAt) || action != "" && record.Operation.Action != action {
		return nil, conflict("This account operation is no longer pending or has a different action.")
	}
	return record, nil
}
func (s *Server) accountSyncDelivery(st *state, command *commandRecord) *Command {
	record, err := s.pendingAccountSync(st, command.Command.MachineID, command.Command.ID, "")
	if err != nil {
		return nil
	}
	op := record.Operation
	payload := map[string]any{"operationId": op.ID, "action": op.Action, "harnessId": op.HarnessID}
	// Pull creates or bumps the cloud account before the command ACK arrives, so
	// keep delivered pull command fields immutable across redeliveries.
	if op.Action != "pull" && op.AccountID != "" {
		payload["accountId"], payload["accountVersion"] = op.AccountID, op.AccountVersion
	}
	if len(record.SelectedProviders) > 0 {
		payload["selectedProviders"] = record.SelectedProviders
	}
	if record.BackupID != "" {
		payload["backupId"] = record.BackupID
	}
	copy := command.Command
	copy.Payload = payload
	return &copy
}
func (s *Server) getAccountSyncPayload(st *state, r *http.Request, _ []byte) (int, any, error) {
	record, err := s.pendingAccountSync(st, r.PathValue("id"), r.PathValue("opId"), "push")
	if err != nil {
		return 0, nil, err
	}
	s.resources.mu.Lock()
	defer s.resources.mu.Unlock()
	account, err := s.accountResourceLocked(record.OwnerID, record.Operation.AccountID, record.Operation.AccountVersion, true)
	if err != nil {
		return 0, nil, err
	}
	content, err := s.readInventoryContent(account)
	if err != nil {
		return 0, nil, err
	}
	hash, err := normalizeAccountPayload(content.AccountPayload)
	if err != nil || hash != record.PayloadHash {
		return 0, nil, conflict("The cloud credentials changed; request a new push.")
	}
	return 200, map[string]any{"payload": content.AccountPayload, "accountId": account.ID, "accountVersion": account.Version}, nil
}

type accountPullReceipt struct {
	OK             bool   `json:"ok"`
	AccountID      string `json:"accountId"`
	AccountVersion int    `json:"accountVersion"`
	PayloadHash    string `json:"payloadHash"`
}

// Resource writes are committed under store.mu -> resources.mu. A public receipt
// in the same manifest as the encrypted blob makes a retry safe if the Controller
// stops between the resource commit and the main state commit.
func (s *Server) receiveAccountSyncPayload(st *state, r *http.Request, raw []byte) (int, any, error) {
	if len(raw) > 256<<10 {
		return 0, nil, problem(413, "BODY_TOO_LARGE", "Account capture exceeds 256 KiB.")
	}
	record, err := s.pendingAccountSync(st, r.PathValue("id"), r.PathValue("opId"), "pull")
	if err != nil {
		return 0, nil, err
	}
	var input struct {
		Payload *AccountPayloadEnvelope `json:"payload"`
		State   *MachineAccountState    `json:"state"`
	}
	if strictDecode(raw, &input) != nil {
		return 0, nil, invalid("Invalid account capture JSON.")
	}
	hash, err := normalizeAccountPayload(input.Payload)
	if err != nil {
		return 0, nil, err
	}
	if err := validateMachineAccountState(input.State); err != nil {
		return 0, nil, err
	}
	if input.Payload.Vendor != record.Vendor || input.State.Vendor != record.Vendor {
		return 0, nil, invalid("Captured vendor does not match the requested Harness.")
	}
	s.resources.mu.Lock()
	defer s.resources.mu.Unlock()
	key := record.OwnerID + ":account-pull:" + record.Operation.ID
	canonical, _ := json.Marshal(input)
	requestHash := digest(canonical)
	var receipt accountPullReceipt
	if replay, ok := s.resources.state.Replays[key]; ok {
		if replay.Hash != requestHash {
			return 0, nil, conflict("This pull already received a different capture.")
		}
		if err := json.Unmarshal(replay.Body, &receipt); err != nil {
			return 0, nil, err
		}
		if account := s.resources.state.Records[receipt.AccountID]; account.Kind != "subscription_account" || account.OwnerID != record.OwnerID {
			return 0, nil, missing()
		}
	} else {
		next := cloneAccountResources(s.resources.state)
		var account personalResource
		var content inventoryContent
		if record.Operation.AccountID != "" {
			account, err = s.accountResourceLocked(record.OwnerID, record.Operation.AccountID, record.Operation.AccountVersion, false)
			if err != nil {
				return 0, nil, err
			}
			if account.Subscription.Provider != record.Vendor {
				return 0, nil, invalid("Captured provider does not match the cloud account.")
			}
			content, err = s.readInventoryContent(account)
			if err != nil {
				return 0, nil, err
			}
			meta := *account.Subscription
			account.Subscription = &meta
			if record.Name != "" {
				account.Name = record.Name
			}
			if record.Notes != "" {
				content.Notes = record.Notes
			}
			if record.Pool != "" {
				meta.Pool = record.Pool
			}
			if len(record.Tags) > 0 {
				meta.Tags = record.Tags
			}
		} else {
			id, err := newID("resource_")
			if err != nil {
				return 0, nil, err
			}
			name := record.Name
			if name == "" {
				identity := input.State.Email
				if identity == "" {
					identity = st.Machines[record.Operation.MachineID].Machine.Name
				}
				harnessName := record.Operation.HarnessID
				for _, harness := range st.Machines[record.Operation.MachineID].Machine.Harnesses {
					if harness.ID == record.Operation.HarnessID {
						harnessName = harness.Name
						break
					}
				}
				name = harnessName + " (" + identity + ")"
				if len([]rune(name)) > 128 {
					name = string([]rune(name)[:128])
				}
			}
			account = personalResource{ID: id, OwnerID: record.OwnerID, Kind: "subscription_account", Name: name, CreatedAt: s.now().UTC(), Subscription: &subscriptionAccount{Provider: record.Vendor, Pool: record.Pool, Tags: record.Tags}}
			content.Notes = record.Notes
		}
		meta := account.Subscription
		meta.Email, meta.AccountID = input.State.Email, input.State.AccountID
		if record.Plan != "" {
			meta.Plan = record.Plan
		} else if input.State.Plan != "" {
			meta.Plan = input.State.Plan
		}
		if err := setAccountPayloadMetadata(meta, input.Payload); err != nil {
			return 0, nil, err
		}
		now := s.now().UTC()
		meta.SourceKind, meta.SourceMachineID, meta.SourceHarnessID, meta.PulledAt = "pulled", record.Operation.MachineID, record.Operation.HarnessID, &now
		if input.State.QuotaStatus == "available" {
			meta.LastQuota = accountQuota(input.State, record.Operation.MachineID)
		}
		content.AccountPayload = input.Payload
		retired := account.BlobID
		blob, err := s.writeAccountResource(&next, &account, content)
		if err != nil {
			s.resources.removeUnreferenced(blob)
			return 0, nil, err
		}
		delete(next.AccountHealth, account.ID)
		receipt = accountPullReceipt{true, account.ID, account.Version, hash}
		body, _ := json.Marshal(receipt)
		for id, replay := range next.Replays {
			if !s.now().Before(replay.Expires) {
				delete(next.Replays, id)
			}
		}
		if len(next.Replays) >= maximumResourceReplays {
			s.resources.removeUnreferenced(blob)
			return 0, nil, errStateLimit
		}
		next.Replays[key] = resourceReplay{OwnerID: record.OwnerID, Hash: requestHash, Status: 200, Body: body, Expires: now.Add(7 * 24 * time.Hour)}
		if err := s.resources.save(next); err != nil {
			s.resources.removeUnreferenced(blob)
			return 0, nil, err
		}
		s.resources.removeUnreferenced(retired)
	}
	record.Operation.AccountID, record.Operation.AccountVersion = receipt.AccountID, receipt.AccountVersion
	record.PayloadHash, record.PayloadReceived = receipt.PayloadHash, true
	record.CapturedProviders = sortedKeys(input.Payload.Providers)
	b := s.accountBinding(st, record.Operation.MachineID, record.Operation.HarnessID, record.Vendor)
	b.BindingGeneration = ""
	invalidateAccountCatalog(st, b.MachineID, b.HarnessID)
	b.CloudAccountID, b.CloudAccountVersion, b.SyncedPayloadHash = receipt.AccountID, receipt.AccountVersion, receipt.PayloadHash
	b.LastObserved, b.LastOperationID, b.LastAction = input.State, record.Operation.ID, "pull"
	now := s.now().UTC()
	b.LastSyncedAt = &now
	return 200, receipt, nil
}
func cloneAccountResources(original resourceState) resourceState {
	next := original
	next.AccountPools = make(map[string]AccountPool, len(original.AccountPools))
	for id, pool := range original.AccountPools {
		pool.AccountIDs = append([]string{}, pool.AccountIDs...)
		next.AccountPools[id] = pool
	}
	next.AccountHealth = make(map[string]AccountHealthState, len(original.AccountHealth))
	for id, health := range original.AccountHealth {
		if health.CooldownUntil != nil {
			t := *health.CooldownUntil
			health.CooldownUntil = &t
		}
		if health.LastFailedAt != nil {
			t := *health.LastFailedAt
			health.LastFailedAt = &t
		}
		next.AccountHealth[id] = health
	}
	next.Records = make(map[string]personalResource, len(original.Records)+1)
	for id, r := range original.Records {
		r.SkillFiles = slices.Clone(r.SkillFiles)
		r.OfficialSkill = cloneOfficialSkillMeta(r.OfficialSkill)
		next.Records[id] = r
	}
	next.Replays = make(map[string]resourceReplay, len(original.Replays)+1)
	for id, r := range original.Replays {
		next.Replays[id] = r
	}
	return next
}
func (s *Server) writeAccountResource(next *resourceState, account *personalResource, content inventoryContent) (string, error) {
	if err := validateInventoryContent(content, false, s.resources.limits.MaxConfigurationBytes); err != nil {
		return "", err
	}
	if account.Version >= 1<<53-1 {
		return "", conflict("The cloud account version cannot be incremented.")
	}
	raw, err := json.Marshal(content)
	if err != nil {
		return "", err
	}
	account.Size, account.Hash = int64(len(raw)), digest(raw)
	if err := validateInventoryMetadata(*account); err != nil {
		return "", err
	}
	if err := s.checkResourceQuota(*next, *account); err != nil {
		return "", err
	}
	blob, err := newID("blob_")
	if err != nil {
		return "", err
	}
	if err := s.resources.writeBlob(blob, raw); err != nil {
		return blob, err
	}
	account.BlobID, account.Version, account.UpdatedAt = blob, account.Version+1, s.now().UTC()
	next.Records[account.ID] = *account
	return blob, nil
}
func accountQuota(a *MachineAccountState, machineID string) *AccountQuotaSummary {
	return &AccountQuotaSummary{QuotaStatus: a.QuotaStatus, Quotas: a.Quotas, CheckedAt: a.CheckedAt, MachineID: machineID}
}
func (s *Server) publishAccountSyncResult(st *state, command *commandRecord, ok bool, result *AccountSyncResult) error {
	record, err := s.pendingAccountSync(st, command.Command.MachineID, command.Command.ID, "")
	if err != nil {
		return nil
	}
	op := &record.Operation
	if !ok {
		op.Status, op.Error = "failed", "The Node could not complete account synchronization."
		return nil
	}
	if result == nil || result.Action != op.Action || result.Vendor != record.Vendor || !bounded(result.Summary, 4096) || len(result.Warnings) > 128 || result.BackupID != "" && !safeID(result.BackupID) {
		return invalid("Invalid account synchronization result.")
	}
	if result.State != nil {
		if err := validateMachineAccountState(result.State); err != nil {
			return err
		}
		if result.State.Vendor != record.Vendor {
			return invalid("The observed account vendor changed.")
		}
	}
	if result.AccountID != "" && (result.AccountID != op.AccountID || result.AccountVersion != op.AccountVersion) {
		return invalid("Account result does not match the requested cloud account.")
	}
	if op.Action == "pull" && !record.PayloadReceived {
		return conflict("The Node must upload the account capture before acknowledging pull.")
	}
	if result.Supported {
		if result.State == nil {
			return invalid("A supported account result requires public account state.")
		}
		if op.Action == "push" && (!result.Applied || result.BackupID == "") || op.Action == "clear" && (!result.Cleared || result.BackupID == "") || op.Action == "rollback" && !result.RolledBack {
			return invalid("Account result must confirm its action and backup.")
		}
	}
	// Resolve the account before mutating the binding; deleted or changed push
	// credentials must never be recorded as the newer version successfully applied.
	s.resources.mu.Lock()
	defer s.resources.mu.Unlock()
	var account personalResource
	if op.Action == "push" {
		account, err = s.accountResourceLocked(record.OwnerID, op.AccountID, op.AccountVersion, true)
		if err != nil {
			op.Status, op.Error = "failed", "The cloud account changed before the push was confirmed."
			return nil
		}
	}
	b := s.accountBinding(st, op.MachineID, op.HarnessID, record.Vendor)
	b.LastOperationID, b.LastAction = op.ID, op.Action
	if result.State != nil {
		b.LastObserved = result.State
	}
	if result.BackupID != "" {
		b.LastBackupID = result.BackupID
	}
	if result.Supported {
		switch op.Action {
		case "push":
			logical := op.MachineID
			worker := st.Machines[op.MachineID]
			if worker.HiddenClusterID != "" {
				logical = worker.HiddenClusterID
			}
			before := catalogGeneration(st, logical, op.HarnessID)
			invalidateAccountCatalog(st, op.MachineID, op.HarnessID)
			if lease := worker.CatalogProbeLease; lease != nil && lease.SyncID == op.ID {
				if inspection := st.Operations[lease.InspectionID]; inspection != nil && inspection.CatalogGen == before {
					inspection.CatalogGen = catalogGeneration(st, logical, op.HarnessID)
				}
			}
			b.BindingGeneration = op.ID
			b.CloudAccountID, b.CloudAccountVersion, b.SyncedPayloadHash = account.ID, account.Version, record.PayloadHash
		case "clear", "rollback":
			unbindAccount(b)
			invalidateAccountCatalog(st, b.MachineID, b.HarnessID)
		}
		if op.Action == "push" || op.Action == "pull" {
			now := s.now().UTC()
			b.LastSyncedAt = &now
		}
	}
	op.Status, op.Result = "succeeded", result
	if result.State != nil && (result.State.QuotaStatus == "available" || result.State.Plan != "") && b.CloudAccountID != "" {
		account = s.resources.state.Records[b.CloudAccountID]
		if account.Kind == "subscription_account" && account.OwnerID == record.OwnerID {
			next := cloneAccountResources(s.resources.state)
			meta := *account.Subscription
			changed := false
			if result.State.QuotaStatus == "available" {
				meta.LastQuota = accountQuota(result.State, op.MachineID)
				changed = true
			}
			if result.State.Plan != "" && (meta.Plan == "" || strings.HasPrefix(meta.Plan, "OAuth (")) {
				meta.Plan = result.State.Plan
				changed = true
			}
			if changed {
				account.Subscription = &meta
				// Observations do not change the credential revision used for CAS and bindings.
				next.Records[account.ID] = account
				if err := s.resources.save(next); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// Called with store.mu and resources.mu already held in that order. Replays also
// retry this cleanup if a resource deletion committed before the state write.
func (s *Server) cleanupDeletedAccountBindings(id string) error {
	if s.resources.state.Records[id].ID != "" {
		return nil
	}
	next, err := cloneState(s.store.state)
	if err != nil {
		return err
	}
	changed := false
	for _, b := range next.AccountBindings {
		if b.CloudAccountID == id {
			unbindAccount(b)
			invalidateAccountCatalog(&next, b.MachineID, b.HarnessID)
			b.UpdatedAt = s.now().UTC()
			changed = true
		}
	}
	for _, record := range next.AccountSync {
		if record.Operation.AccountID == id && record.Operation.Status == "pending" {
			record.Operation.Status, record.Operation.Error = "failed", "The cloud account was deleted before synchronization completed."
			changed = true
		}
	}
	if !changed {
		return nil
	}
	encoded, err := json.Marshal(next)
	if err != nil {
		return err
	}
	return s.store.save(next, encoded)
}

// Enforce machine ownership before the generic route's idempotency replay, too.
func accountSyncAccess(st *state, r *http.Request, raw []byte) error {
	if len(r.URL.Query()) != 0 {
		return invalid("Unsupported account synchronization query.")
	}
	if r.Method == "GET" {
		if strings.Contains(r.URL.Path, "/operations/") {
			op := st.AccountSync[r.PathValue("id")]
			if op == nil || op.OwnerID != actor(r).UserID {
				return missing()
			}
			_, err := ownedSyncMachine(st, actor(r).UserID, op.Operation.MachineID, op.Operation.HarnessID)
			return err
		}
		return nil
	}
	var input struct {
		MachineID   string              `json:"machineId"`
		HarnessID   string              `json:"harnessId"`
		Targets     []accountPushTarget `json:"targets"`
		MigrateFrom []accountMigration  `json:"migrateFrom"`
	}
	if json.Unmarshal(raw, &input) != nil {
		return invalid("Invalid account synchronization JSON.")
	}
	targets := input.Targets
	if strings.HasSuffix(r.URL.Path, "/push") {
		for _, source := range input.MigrateFrom {
			targets = append(targets, accountPushTarget{MachineID: source.MachineID, HarnessID: source.HarnessID})
		}
	} else {
		targets = []accountPushTarget{{MachineID: input.MachineID, HarnessID: input.HarnessID}}
	}
	for _, target := range targets {
		if _, err := ownedSyncMachine(st, actor(r).UserID, target.MachineID, target.HarnessID); err != nil {
			return err
		}
	}
	return nil
}

// A provider bundle can be pushed selectively. Clear only the provider set in
// the confirmed transfer receipt, even if the cloud bundle has since changed.
func accountClearProviders(st *state, b *MachineAccountBinding, fallback []string) []string {
	for i := len(st.Commands) - 1; i >= 0; i-- {
		record := st.AccountSync[st.Commands[i].Command.ID]
		if record == nil {
			continue
		}
		op := record.Operation
		if op.Status == "succeeded" && op.MachineID == b.MachineID && op.HarnessID == b.HarnessID && op.AccountID == b.CloudAccountID && op.AccountVersion == b.CloudAccountVersion && (op.Action == "pull" || op.Action == "push" && op.Result != nil && op.Result.BackupID == b.LastBackupID) {
			if len(record.CapturedProviders) > 0 {
				return record.CapturedProviders
			}
			return record.SelectedProviders
		}
	}
	return fallback
}
func cancelAccountTransfers(st *state, machine, harness string) {
	for _, record := range st.AccountSync {
		op := &record.Operation
		if op.MachineID == machine && op.HarnessID == harness && op.Status == "pending" && (op.Action == "push" || op.Action == "pull") {
			op.Status, op.Error = "failed", "The account binding was removed before synchronization completed."
			for _, command := range st.Commands {
				if command.Command.ID == op.ID {
					command.Retired = true
					break
				}
			}
		}
	}
}
