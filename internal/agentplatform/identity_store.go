package agentplatform

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
)

func validReplayKey(key string, version int) bool {
	if validUUID(key) {
		return true
	}
	if version != 2 && version != 3 {
		return false
	}
	owner, id, ok := strings.Cut(key, ":")
	return ok && safeID(owner) && validUUID(id)
}
func migrateLegacy(old state) (state, error) {
	if old.Version != 1 || old.BootstrapUserID != "" || old.Users != nil || old.AccountSessions != nil || old.Projects != nil || old.Locations != nil || old.Invitations != nil || old.Operations != nil || old.ResourceSync != nil {
		return state{}, errors.New("version 1 state contains foreign account data; refusing to discard it")
	}
	for _, m := range old.Machines {
		if m.Machine.ResourceSync || m.Machine.SessionConfig {
			return state{}, errors.New("version 1 state contains new Node capability fields")
		}
		if m.Machine.OwnerID != "" {
			return state{}, errors.New("version 1 state contains foreign machine ownership")
		}
		for _, h := range m.Machine.Harnesses {
			if h.Capabilities.Inspect {
				return state{}, errors.New("version 1 state contains unsupported inspection capabilities")
			}
		}
	}
	for _, s := range old.Sessions {
		if s.Session.OwnerID != "" || s.Session.ProjectID != "" || s.Session.ModelID != "" || len(s.Session.ConfigOptions) > 0 || s.Session.Capabilities.Inspect {
			return state{}, errors.New("version 1 state contains foreign session ownership")
		}
	}
	for _, e := range old.Enrollments {
		if e.OwnerID != "" {
			return state{}, errors.New("version 1 state contains foreign enrollment ownership")
		}
	}
	for _, r := range old.Replays {
		if r.OwnerID != "" {
			return state{}, errors.New("version 1 state contains foreign replay ownership")
		}
	}
	for _, c := range old.Commands {
		if c.Result != nil && c.Result.DataHash != "" {
			return state{}, errors.New("version 1 state contains foreign inspection results")
		}
	}
	next, err := cloneState(old)
	if err != nil {
		return state{}, err
	}
	fresh := emptyState()
	next.Version = 2
	next.Users = fresh.Users
	next.AccountSessions = fresh.AccountSessions
	next.Projects = fresh.Projects
	next.Locations = fresh.Locations
	next.Invitations = fresh.Invitations
	next.Operations = fresh.Operations
	for _, m := range next.Machines {
		m.Machine.OwnerID = legacyOwnerID
	}
	for _, s := range next.Sessions {
		s.Session.OwnerID = legacyOwnerID
	}
	for _, e := range next.Enrollments {
		e.OwnerID = legacyOwnerID
	}
	for key, r := range next.Replays {
		r.OwnerID = legacyOwnerID
		next.Replays[key] = r
	}
	return next, nil
}
func backupLegacy(path string, data []byte) error { return backupStateVersion(path, data, 1) }
func backupStateVersion(path string, data []byte, version int) error {
	name := fmt.Sprintf("%s.v%d-%s.bak", path, version, digest(data)[:16])
	file, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if errors.Is(err, os.ErrExist) {
		info, statErr := os.Lstat(name)
		if statErr != nil {
			return statErr
		}
		if !info.Mode().IsRegular() || runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
			return errors.New("migration backup must be a private regular file")
		}
		old, readErr := os.ReadFile(name)
		if readErr != nil {
			return readErr
		}
		if !bytes.Equal(old, data) {
			return errors.New("legacy migration backup conflicts; preserve and inspect the existing backup")
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("create private migration backup: %w", err)
	}
	_, writeErr := file.Write(data)
	if writeErr == nil {
		writeErr = file.Sync()
	}
	closeErr := file.Close()
	if writeErr != nil {
		return writeErr
	}
	return closeErr
}
func validateIdentityState(st state) error {
	if st.Users == nil || st.AccountSessions == nil || st.Projects == nil || st.Locations == nil || st.Invitations == nil || st.Operations == nil {
		return errors.New("incomplete account state")
	}
	exists := func(id string) bool { return st.Users[id] != nil || st.BootstrapUserID == "" && id == legacyOwnerID }
	if st.BootstrapUserID != "" && st.Users[st.BootstrapUserID] == nil {
		return errors.New("invalid bootstrap account")
	}
	if len(st.Users) > 10000 || len(st.AccountSessions) > 10000 || len(st.Projects) > 10000 || len(st.Locations) > 10000 || len(st.Invitations) > 10000 || len(st.Operations) > 256 {
		return errors.New("account state exceeds bounded limits")
	}
	emails := map[string]bool{}
	for id, u := range st.Users {
		if u == nil || u.User.ID != id || !safeID(id) || !label(u.User.Name, 128) || !validPasswordHash(u.PasswordHash) || u.CreatedAt.IsZero() {
			return errors.New("invalid account record")
		}
		if err := validateAvatar(u.User.Avatar); err != nil {
			return errors.New("invalid account avatar")
		}
		email, err := normalizedEmail(u.User.Email)
		if err != nil || email != u.User.Email || emails[email] {
			return errors.New("invalid account email")
		}
		emails[email] = true
	}
	for hash, session := range st.AccountSessions {
		if !validHash(hash) || st.Users[session.UserID] == nil || session.ExpiresAt.IsZero() {
			return errors.New("invalid account session")
		}
	}
	for _, m := range st.Machines {
		if !exists(m.Machine.OwnerID) {
			return errors.New("invalid machine owner")
		}
	}
	for _, s := range st.Sessions {
		if !exists(s.Session.OwnerID) || s.Session.ProjectID != "" && st.Projects[s.Session.ProjectID] == nil || !bounded(s.Session.ModelID, 256) {
			return errors.New("invalid session account scope")
		}
	}
	for _, e := range st.Enrollments {
		if !exists(e.OwnerID) {
			return errors.New("invalid enrollment owner")
		}
	}
	for key, r := range st.Replays {
		if !exists(r.OwnerID) {
			return errors.New("invalid replay owner")
		}
		if strings.Contains(key, ":") && !strings.HasPrefix(key, r.OwnerID+":") {
			return errors.New("replay key owner mismatch")
		}
	}
	for id, p := range st.Projects {
		if p == nil || p.Project.ID != id || !safeID(id) || !exists(p.Project.OwnerID) || !label(p.Project.Name, 128) || p.Project.CreatedAt.IsZero() || p.Project.UpdatedAt.IsZero() || p.Members == nil || p.Members[p.Project.OwnerID].Role != "owner" {
			return errors.New("invalid project record")
		}
		for uid, m := range p.Members {
			if !exists(uid) || m.JoinedAt.IsZero() || (m.Role != "owner" && !collaboratorRole(m.Role)) || m.Role == "owner" && uid != p.Project.OwnerID {
				return errors.New("invalid project membership")
			}
		}
	}
	for id, l := range st.Locations {
		if l == nil || l.ID != id || !safeID(id) || st.Projects[l.ProjectID] == nil || st.Machines[l.MachineID] == nil || !bounded(l.Name, 128) || l.CreatedAt.IsZero() {
			return errors.New("invalid project location")
		}
		m := st.Machines[l.MachineID].Machine
		m.Roots = []string{l.Cwd}
		if !pathAllowed(l.Cwd, m) {
			return errors.New("invalid project directory")
		}
	}
	for id, i := range st.Invitations {
		if i == nil || i.Invitation.ID != id || !safeID(id) || !validHash(i.TokenHash) || st.Projects[i.Invitation.ProjectID] == nil || !collaboratorRole(i.Invitation.Role) || i.Invitation.CreatedAt.IsZero() || i.Invitation.ExpiresAt != nil && !i.Invitation.ExpiresAt.IsZero() && !i.Invitation.ExpiresAt.After(i.Invitation.CreatedAt) {
			return errors.New("invalid project invitation")
		}
		if i.Invitation.Email != "" {
			e, err := normalizedEmail(i.Invitation.Email)
			if err != nil || e != i.Invitation.Email {
				return errors.New("invalid invitation email")
			}
		}
	}
	for id, record := range st.SessionShares {
		if record == nil {
			return errors.New("invalid session share")
		}
		share := record.Share
		session := st.Sessions[share.SessionID]
		if share.ID != id || !safeID(id) || session == nil || session.Session.OwnerID != share.OwnerID || session.Session.ProjectID != share.ProjectID ||
			share.CreatedAt.IsZero() || share.UpToSequence < 0 || share.ViewCount < 0 || (!share.UnlimitedViews && share.MaxViews < 1) ||
			(share.ContentMode != "live" && share.ContentMode != "snapshot") || (share.Permission != "read" && !share.writable()) || share.ShareToken != "" {
			return errors.New("invalid session share")
		}
		if (share.Scope != "project" && share.Scope != "public") ||
			(share.Scope == "project" && (share.ProjectID == "" || share.Audience != "all" && share.Audience != "members")) ||
			(share.Scope == "public" && (!validHash(record.TokenHash) || len(record.TokenCipher) < 28)) {
			return errors.New("invalid session share scope")
		}
		for _, cutoff := range record.ChildCutoffs {
			if cutoff < 0 {
				return errors.New("invalid session share snapshot cutoff")
			}
		}
	}
	for id, o := range st.Operations {
		if o == nil || o.Operation.ID != id || !safeID(id) || !exists(o.OwnerID) || st.Machines[o.Operation.MachineID] == nil || o.Operation.ProjectID != "" && st.Projects[o.Operation.ProjectID] == nil || !inspectKind(o.Operation.Kind) || o.Operation.CreatedAt.IsZero() || !o.Operation.ExpiresAt.After(o.Operation.CreatedAt) {
			return errors.New("invalid inspection ownership")
		}
		if !bounded(o.CatalogModelID, 256) || o.CatalogSessionID != "" && !safeID(o.CatalogSessionID) ||
			o.CatalogOpenID != "" && (!safeID(o.CatalogOpenID) || o.CatalogSessionID == "") ||
			o.CatalogRevision > maxCatalogRevision || o.CatalogSeq > st.CatalogSeq || o.CatalogGen > catalogGeneration(&st, o.Operation.MachineID, o.Operation.HarnessID) ||
			o.Operation.Kind != "catalog" && (o.CatalogModelID != "" || o.CatalogSessionID != "" || o.CatalogRevision != 0 || o.CatalogSeq != 0 || o.CatalogWarmCluster || o.CatalogGen != 0 || o.CatalogForce || o.CatalogDirectoryRead) {
			return errors.New("invalid persisted catalog inspection metadata")
		}
		if o.Operation.Kind == "account" && (o.Operation.ProjectID != "" || len(o.CursorCipher) != 0) {
			return errors.New("native account inspection cannot have a project scope or provider cursor")
		}
		switch o.Operation.Status {
		case "pending", "succeeded", "failed", "expired", "cancelled":
		default:
			return errors.New("invalid operation status")
		}
		if o.Operation.Result != nil {
			if err := validateInspection(o.Operation.Kind, o.Operation.Result); err != nil {
				return err
			}
		}
		if len(o.CursorCipher) > 0 && (len(o.CursorCipher) < 28 || len(o.CursorCipher) > 8192) {
			return errors.New("invalid saved inspection cursor")
		}
	}
	return nil
}
