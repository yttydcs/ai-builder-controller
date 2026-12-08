package agentplatform

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
)

func gitPushDenied() error {
	return problem(403, "GIT_PUSH_DENIED", "The project policy does not allow pushing this ref.")
}

func gitApprovalRequired() error {
	return problem(403, "GIT_PUSH_APPROVAL_REQUIRED", "An account with project management access must approve this exact workspace branch update before pushing.")
}

func (a gitProxyAccess) allowedWorkspaceRef(ref string) bool {
	branch := a.branch
	return branch != "" && branch != "main" && branch != "master" && validWorkspaceGitBranch(branch) &&
		ref == "refs/heads/"+branch && !slices.Contains(a.bases, branch)
}

func gitManifestProtectedBranches(manifest *RepoManifest, target gitProxyTarget) []string {
	var branches []string
	if manifest == nil {
		return nil
	}
	add := func(remote, branch string) {
		host, repo, ok := gitProxyRemote(remote)
		if ok && host == target.host && repo == target.repo && branch != "" {
			branches = append(branches, branch)
		}
	}
	add(manifest.PrimaryRemoteURL, manifest.DefaultBranch)
	for _, entry := range manifest.Subrepos {
		add(entry.RemoteURL, entry.DefaultBranch)
	}
	return branches
}

type gitRefUpdate struct {
	Old string `json:"oldOid"`
	New string `json:"newOid"`
	Ref string `json:"ref"`
}

type gitPushApproval struct {
	SessionID, WorkspaceID, Host, Repo, ApprovedBy string
	RuntimeTokenHash                               string
	Update                                         gitRefUpdate
	Expires                                        time.Time
}

func (s *Server) approveGitPush(st *state, r *http.Request, raw []byte) (int, any, error) {
	var in struct {
		SessionID string `json:"sessionId"`
		RemoteURL string `json:"remoteUrl"`
		gitRefUpdate
	}
	if err := decodeBody(raw, &in); err != nil {
		return 0, nil, err
	}
	user := actor(r)
	session := st.Sessions[in.SessionID]
	if user.CookieToken == "" || session == nil || terminal(session.Session.Status) || session.Session.ArchivedAt != nil ||
		session.RuntimeTokenHash == "" || !manageable(projectRole(st, user.UserID, session.Session.ProjectID)) {
		return 0, nil, problem(403, "HUMAN_APPROVAL_REQUIRED", "A signed-in project manager must approve an active project session.")
	}
	if err := s.sessionExecutionScope(st, session.Session); err != nil {
		return 0, nil, err
	}
	w := workspaceByID(st, sessionWorkspaceView(st, session.Session).WorkspaceID)
	p := st.Projects[session.Session.ProjectID]
	host, repo, ok := gitProxyRemote(in.RemoteURL)
	if !ok || !validGitUpdate(in.gitRefUpdate) || p == nil || !gitProxyMatches(gitProxyTarget{host: host, repo: repo}, sessionGitRemotes(st, p.Project, w)) {
		return 0, nil, invalid("Supply the workspace Git remote and the old and new object IDs for the ref update.")
	}
	if w == nil || w.Workspace.Kind != "branch" || !w.Workspace.HasGit || workspaceGitPushPolicy(st, p.Project.ID) != "approve" {
		return 0, nil, gitPushDenied()
	}
	bases := gitManifestProtectedBranches(p.Project.RepoManifest, gitProxyTarget{host: host, repo: repo})
	for _, repo := range w.Workspace.Repos {
		bases = append(bases, repo.BaseBranch)
	}
	if !(gitProxyAccess{branch: w.Workspace.BranchName, bases: bases}).allowedWorkspaceRef(in.Ref) {
		return 0, nil, gitPushDenied()
	}
	now := s.now().UTC()
	if st.GitPushApprovals == nil {
		st.GitPushApprovals = map[string]gitPushApproval{}
	}
	for id, grant := range st.GitPushApprovals {
		if !now.Before(grant.Expires) || grant.SessionID == in.SessionID && grant.Host == host && grant.Repo == repo && grant.Update == in.gitRefUpdate {
			delete(st.GitPushApprovals, id)
		}
	}
	if len(st.GitPushApprovals) >= 1024 {
		return 0, nil, conflict("Too many outstanding Git push approvals.")
	}
	id, err := newID("gpa_")
	if err != nil {
		return 0, nil, err
	}
	granted := gitPushApproval{SessionID: in.SessionID, WorkspaceID: w.Workspace.ID, Host: host, Repo: repo, ApprovedBy: user.UserID, RuntimeTokenHash: session.RuntimeTokenHash, Update: in.gitRefUpdate, Expires: now.Add(5 * time.Minute)}
	st.GitPushApprovals[id] = granted
	slog.Info("Git push approved", "sessionId", in.SessionID, "host", host, "ref", in.Ref, "approvedBy", user.UserID)
	return 201, map[string]any{"id": id, "expiresAt": granted.Expires}, nil
}

func (s *Server) matchingGitApproval(st *state, a gitProxyAccess, target gitProxyTarget, update *gitRefUpdate) string {
	for id, grant := range st.GitPushApprovals {
		if grant.SessionID == a.sessionID && grant.WorkspaceID == a.workspaceID && grant.Host == target.host && grant.Repo == target.repo &&
			st.Sessions[a.sessionID] != nil && grant.RuntimeTokenHash == st.Sessions[a.sessionID].RuntimeTokenHash &&
			s.now().Before(grant.Expires) && manageable(projectRole(st, grant.ApprovedBy, a.project.ID)) && (update == nil || grant.Update == *update) {
			return id
		}
	}
	return ""
}

func validGitOID(oid string) bool {
	if len(oid) != 40 && len(oid) != 64 {
		return false
	}
	_, err := hex.DecodeString(oid)
	return err == nil && oid == strings.ToLower(oid)
}

func validGitUpdate(update gitRefUpdate) bool {
	return len(update.Old) == len(update.New) && validGitOID(update.Old) && validGitOID(update.New) &&
		strings.HasPrefix(update.Ref, "refs/") && len(update.Ref) <= 512 && !strings.ContainsAny(update.Ref, " \t\r\n\x00")
}

func gitPacket(r io.Reader) ([]byte, []byte, error) {
	var header [4]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, nil, err
	}
	for _, ch := range header {
		if !strings.ContainsRune("0123456789abcdefABCDEF", rune(ch)) {
			return nil, nil, errors.New("invalid Git packet length")
		}
	}
	n, err := strconv.ParseUint(string(header[:]), 16, 16)
	if err != nil || n > 65520 || (n > 0 && n < 5) {
		return nil, nil, errors.New("invalid Git packet length")
	}
	if n == 0 {
		return header[:], nil, nil
	}
	packet := make([]byte, n)
	copy(packet, header[:])
	_, err = io.ReadFull(r, packet[4:])
	return packet, packet[4:], err
}

// A scoped push can update exactly one ref. Replay that command and its flush
// verbatim before streaming the opaque pack.
func checkedGitPush(body io.Reader, a gitProxyAccess) (io.Reader, []gitRefUpdate, error) {
	packet, payload, err := gitPacket(body)
	if err != nil || payload == nil {
		return nil, nil, gitPushDenied()
	}
	line, _, _ := strings.Cut(strings.TrimSuffix(string(payload), "\n"), "\x00")
	fields := strings.Split(line, " ")
	if len(fields) != 3 {
		return nil, nil, gitPushDenied()
	}
	update := gitRefUpdate{Old: fields[0], New: fields[1], Ref: fields[2]}
	if !validGitUpdate(update) || !a.allowedWorkspaceRef(update.Ref) {
		return nil, nil, gitPushDenied()
	}
	flush, unexpected, err := gitPacket(body)
	if err != nil || unexpected != nil {
		return nil, nil, gitPushDenied()
	}
	return io.MultiReader(bytes.NewReader(packet), bytes.NewReader(flush), body), []gitRefUpdate{update}, nil
}

func (s *Server) checkUpstreamDefault(ctx context.Context, target gitProxyTarget, branch, username, password string) error {
	target.discovery, target.service = true, gitUploadPack
	res, err := s.gitRoundTrip(ctx, target, http.MethodGet, "", username, password, "", nil, 0)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	reader := io.LimitReader(res.Body, 1<<20)
	if _, line, err := gitPacket(reader); err != nil || string(line) != "# service=git-upload-pack\n" {
		return gitPushDenied()
	}
	if _, line, err := gitPacket(reader); err != nil || line != nil {
		return gitPushDenied()
	}
	_, line, err := gitPacket(reader)
	if err != nil {
		return gitPushDenied()
	}
	head, caps, hasCapabilities := strings.Cut(string(line), "\x00")
	oid, name, hasHead := strings.Cut(head, " ")
	if !hasCapabilities || !hasHead || name != "HEAD" || !validGitOID(oid) {
		return gitPushDenied()
	}
	var defaultBranch string
	for _, capability := range strings.Fields(caps) {
		if ref, ok := strings.CutPrefix(capability, "symref=HEAD:"); ok {
			ref, isBranch := strings.CutPrefix(ref, "refs/heads/")
			if defaultBranch != "" || !isBranch || !validWorkspaceGitBranch(ref) {
				return gitPushDenied()
			}
			defaultBranch = ref
		}
	}
	if defaultBranch != "" && defaultBranch != branch {
		return nil
	}
	return problem(403, "GIT_DEFAULT_BRANCH_PROTECTED", "The assigned workspace branch is the remote default or the server did not identify its default branch.")
}
