package agentplatform

import (
	"crypto/subtle"
	"net/http"
	"strings"
)

func (s *Server) accountEntry(w http.ResponseWriter, r *http.Request, mode string) {
	if err := s.browserRequest(r, true); err != nil {
		writeError(w, err)
		return
	}
	if _, err := s.cookieSecure(r); err != nil {
		writeError(w, err)
		return
	}
	var input struct {
		Email       string `json:"email"`
		Name        string `json:"name"`
		Password    string `json:"password"`
		InviteToken string `json:"inviteToken"`
	}
	if err := decodeAuthBody(w, r, &input); err != nil {
		writeError(w, err)
		return
	}
	email, err := normalizedEmail(input.Email)
	if err != nil {
		writeError(w, err)
		return
	}
	if len(input.Password) > 1024 {
		writeError(w, invalid("Password is too long."))
		return
	}
	if mode != "login" && (!passwordValid(input.Password) || !label(strings.TrimSpace(input.Name), 128)) {
		writeError(w, invalid("Use a display name and a password of 15..128 characters."))
		return
	}
	if mode == "bootstrap" {
		auth := r.Header.Get("Authorization")
		if !strings.HasPrefix(auth, "Bearer ") || len(auth) > 4096 || subtle.ConstantTimeCompare([]byte(digest([]byte(strings.TrimPrefix(auth, "Bearer ")))), []byte(s.adminHash)) != 1 {
			writeError(w, problem(401, "BOOTSTRAP_PROOF_REQUIRED", "The existing owner credential is required to initialize this installation."))
			return
		}
	}
	release, err := s.authBudget(r, email)
	if err != nil {
		writeError(w, err)
		return
	}
	defer release()
	s.store.mu.Lock()
	if mode == "bootstrap" && s.store.state.BootstrapUserID != "" {
		s.store.mu.Unlock()
		writeError(w, conflict("This installation already has an account owner; sign in instead."))
		return
	}
	u := userByEmail(&s.store.state, email)
	if mode == "register" {
		if s.store.state.BootstrapUserID == "" {
			s.store.mu.Unlock()
			writeError(w, conflict("The installation owner must complete setup first."))
			return
		}
		if _, err := s.invitationByToken(&s.store.state, input.InviteToken); err != nil {
			s.store.mu.Unlock()
			writeError(w, err)
			return
		}
	}
	if mode != "login" && u != nil {
		s.store.mu.Unlock()
		writeError(w, problem(409, "EMAIL_TAKEN", "This local account already exists; sign in to accept the invitation."))
		return
	}
	var current userRecord
	if u != nil {
		current = *u
	}
	s.store.mu.Unlock()
	passwordHash := ""
	if mode == "login" {
		hash := current.PasswordHash
		if hash == "" {
			hash = "pbkdf2-sha256$v1$600000$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
		}
		valid := verifyPassword(hash, input.Password)
		if current.User.ID == "" || !valid {
			writeError(w, problem(401, "INVALID_CREDENTIALS", "Email or password is incorrect."))
			return
		}
	} else {
		passwordHash, err = hashPassword(input.Password)
		if err != nil {
			writeError(w, err)
			return
		}
	}
	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	next, err := cloneState(s.store.state)
	if err != nil {
		writeError(w, err)
		return
	}
	var user User
	if mode == "login" {
		record := next.Users[current.User.ID]
		if record == nil || record.PasswordHash != current.PasswordHash {
			writeError(w, problem(401, "INVALID_CREDENTIALS", "Email or password is incorrect."))
			return
		}
		user = record.User
	} else {
		if len(next.Users) >= 10000 {
			writeError(w, errStateLimit)
			return
		}
		if userByEmail(&next, email) != nil {
			writeError(w, problem(409, "EMAIL_TAKEN", "This local account already exists; sign in instead."))
			return
		}
		if mode == "bootstrap" && next.BootstrapUserID != "" {
			writeError(w, conflict("This installation already has an account owner."))
			return
		}
		id, err := newID("user_")
		if err != nil {
			writeError(w, err)
			return
		}
		user = User{ID: id, Email: email, Name: strings.TrimSpace(input.Name)}
		if mode == "register" {
			inv, err := s.invitationByToken(&next, input.InviteToken)
			if err != nil {
				writeError(w, err)
				return
			}
			if inv.Invitation.Email != "" && inv.Invitation.Email != email {
				writeError(w, problem(403, "INVITATION_EMAIL", "This invitation is restricted to a different local email address."))
				return
			}
			project := next.Projects[inv.Invitation.ProjectID]
			now := s.now().UTC()
			project.Members[id] = membership{Role: inv.Invitation.Role, JoinedAt: now}
			project.Project.UpdatedAt = now
			inv.Invitation.use(now)
		}
		next.Users[id] = &userRecord{User: user, PasswordHash: passwordHash, CreatedAt: s.now().UTC()}
		if mode == "bootstrap" {
			claimLegacy(&next, id)
		}
	}
	token, expires, err := s.issueAccountSession(&next, user.ID)
	if err != nil {
		writeError(w, err)
		return
	}
	if err := s.persistIdentity(next); err != nil {
		writeError(w, err)
		return
	}
	if mode == "register" {
		// Joining a project inside account creation changes live memory roles.
		s.authGeneration.Add(1)
	}
	if err := s.setAccountCookie(w, r, token, expires); err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, 200, s.authResponse(&next, user, token))
}

func claimLegacy(st *state, userID string) {
	for _, record := range st.SessionShares {
		if record.Share.OwnerID == legacyOwnerID {
			record.Share.OwnerID = userID
		}
	}
	st.BootstrapUserID = userID
	for _, m := range st.Machines {
		if m.Machine.OwnerID == legacyOwnerID {
			m.Machine.OwnerID = userID
		}
	}
	for _, session := range st.Sessions {
		if session.Session.OwnerID == legacyOwnerID {
			session.Session.OwnerID = userID
		}
	}
	for _, enroll := range st.Enrollments {
		if enroll.OwnerID == legacyOwnerID {
			enroll.OwnerID = userID
		}
	}
	for key, replay := range st.Replays {
		if replay.OwnerID == legacyOwnerID {
			replay.OwnerID = userID
			newKey := key
			if strings.HasPrefix(key, legacyOwnerID+":") {
				newKey = userID + strings.TrimPrefix(key, legacyOwnerID)
			}
			delete(st.Replays, key)
			st.Replays[newKey] = replay
		}
	}
	for _, p := range st.Projects {
		if p.Project.OwnerID == legacyOwnerID {
			p.Project.OwnerID = userID
		}
		if member, ok := p.Members[legacyOwnerID]; ok {
			delete(p.Members, legacyOwnerID)
			p.Members[userID] = member
		}
	}
	for _, op := range st.Operations {
		if op.OwnerID == legacyOwnerID {
			op.OwnerID = userID
		}
	}
}
