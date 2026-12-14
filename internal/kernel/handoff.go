package kernel

import (
	"context"
	"strings"

	"github.com/jackc/pgx/v5"
)

type HandoffSource struct {
	Base
	AutoApprove bool
}

type HandoffChildPlan struct {
	Key        string             `json:"key"`
	Title      string             `json:"title"`
	Objective  string             `json:"objective"`
	ProtocolID string             `json:"protocolId"`
	DependsOn  []string           `json:"dependsOn,omitempty"`
	Children   []HandoffChildPlan `json:"children,omitempty"`
}

type HandoffRequest struct {
	Scope       ScopeRef            `json:"scope,omitempty"`
	ProtocolID  string              `json:"protocolId"`
	Title       string              `json:"title"`
	Objective   string              `json:"objective"`
	WorkspaceID string              `json:"workspaceId,omitempty"`
	SessionID   string              `json:"sessionId,omitempty"`
	Overrides   map[string]Override `json:"overrides,omitempty"`
	ProposalID  string              `json:"proposalId,omitempty"`
	Children    []HandoffChildPlan  `json:"children,omitempty"`
}

type plannedCase struct {
	cmd      CreateCase
	snapshot ProtocolSnapshot
	children []plannedCase
}

func orderChildren(children []HandoffChildPlan) ([]HandoffChildPlan, error) {
	byKey := map[string]HandoffChildPlan{}
	for _, child := range children {
		if strings.TrimSpace(child.Key) == "" || byKey[child.Key].Key != "" {
			return nil, invalid("Sibling keys must be nonempty and unique")
		}
		byKey[child.Key] = child
	}
	var ordered []HandoffChildPlan
	visiting, done := map[string]bool{}, map[string]bool{}
	var visit func(string) error
	visit = func(key string) error {
		child, ok := byKey[key]
		if !ok {
			return invalid("Unknown sibling dependency: " + key)
		}
		if visiting[key] {
			return invalid("Cycle in sibling dependencies at " + key)
		}
		if done[key] {
			return nil
		}
		visiting[key] = true
		seen := map[string]bool{}
		for _, dep := range child.DependsOn {
			if seen[dep] {
				return invalid("Repeated dependency: " + dep)
			}
			seen[dep] = true
			if e := visit(dep); e != nil {
				return e
			}
		}
		visiting[key] = false
		done[key] = true
		ordered = append(ordered, child)
		return nil
	}
	for _, child := range children {
		if e := visit(child.Key); e != nil {
			return nil, e
		}
	}
	return ordered, nil
}

func (s *Store) planTree(ctx context.Context, tx pgx.Tx, cfg candidate, source HandoffSource, root CreateCase, children []HandoffChildPlan) (plannedCase, int, error) {
	count := 0
	var plan func(CreateCase, []HandoffChildPlan, int, bool) (plannedCase, error)
	plan = func(cmd CreateCase, children []HandoffChildPlan, depth int, wait bool) (plannedCase, error) {
		node := plannedCase{cmd: cmd}
		count++
		if depth > 4 || count+len(children) > 32 {
			return node, invalid("Case tree exceeds four levels or 32 cases")
		}
		if e := validateCaseText(cmd); e != nil {
			return node, e
		}
		ordered, e := orderChildren(children)
		if e != nil {
			return node, e
		}
		snap, e := s.compile(ctx, tx, cmd.Actor, cfg, cmd.ProtocolID, cmd.Overrides)
		if e != nil {
			return node, e
		}
		snap.WorkspaceID, snap.Repo = source.WorkspaceID, source.Repo
		snap.SeedCount = len(children)
		if len(children) > 0 {
			gate := snap.Protocol.integrationGate()
			if gate == "" {
				return node, bad("Protocol " + cmd.ProtocolID + " needs a childrenIntegrated gate")
			}
			entry := snap.Protocol.Nodes[snap.Protocol.Entry]
			if gate != snap.Protocol.Entry && (entry.Kind != "agent" || entry.Next["reported"] != gate) {
				return node, bad("Preplanned children require an entry integration gate or a direct planning step")
			}
		} else if snap.Protocol.integrationGate() == snap.Protocol.Entry {
			return node, bad("Integration entry requires children")
		}
		for _, child := range ordered {
			next := CreateCase{Actor: cmd.Actor, Scope: cmd.Scope, WorkspaceID: cmd.WorkspaceID, Title: child.Title, Objective: child.Objective, ProtocolID: child.ProtocolID, ChildKey: child.Key, DependsOn: child.DependsOn}
			sub, e := plan(next, child.Children, depth+1, wait || len(cmd.DependsOn) > 0)
			if e != nil {
				return node, e
			}
			if sub.snapshot.Code && !snap.Code {
				snap.Code = true
				snap.Coordinator = true
			}
			node.children = append(node.children, sub)
		}
		if snap.Code && snap.WorkspaceID == "" {
			return node, bad("Workspace required")
		}
		snap.WaitParent = wait || depth > 1 && snap.Code
		node.snapshot = snap
		return node, nil
	}
	node, e := plan(root, children, 1, false)
	return node, count, e
}

// CreateTreeTx consumes one validated release, resolving keys only within each sibling group.
func (s *Store) CreateTreeTx(ctx context.Context, tx pgx.Tx, node plannedCase, v int64, parent Case) (Case, []object, error) {
	c, e := s.insertCase(ctx, tx, node.cmd, node.snapshot, v, parent)
	if e != nil {
		return c, nil, e
	}
	tree := []object{}
	ids := map[string]string{}
	for _, sub := range node.children {
		cmd := &sub.cmd
		cmd.ParentCaseID = c.ID
		keys := cmd.DependsOn
		cmd.DependsOn = []string{}
		for _, key := range keys {
			cmd.DependsOn = append(cmd.DependsOn, ids[key])
		}
		cmd.Origin = Origin{Kind: "child", OriginKey: childHash(*cmd)}
		child, nested, e := s.CreateTreeTx(ctx, tx, sub, v, c)
		if e != nil {
			return c, nil, e
		}
		ids[cmd.ChildKey] = child.ID
		tree = append(tree, object{"id": child.ID, "key": cmd.ChildKey, "title": child.Title, "status": child.Status, "protocolId": child.ProtocolID, "dependsOn": child.DependsOn, "children": nested})
		c, e = Load(ctx, tx, c.ID, false)
		if e != nil {
			return c, nil, e
		}
	}
	return c, tree, nil
}

func (s *Store) HandoffTx(ctx context.Context, tx pgx.Tx, a Actor, in HandoffRequest) (int, any, error) {
	if err := s.AuthorizeTx(ctx, tx, a, in.Scope, "write"); err != nil {
		return 0, nil, err
	}
	source, e := s.Handoff.SourceTx(ctx, tx, a, in.Scope, in.SessionID, in.WorkspaceID)
	if e != nil {
		return 0, nil, e
	}
	in.WorkspaceID = source.WorkspaceID
	v, e := head(ctx, tx, in.Scope, false)
	if e != nil {
		return 0, nil, e
	}
	cfg, e := loadConfig(ctx, tx, in.Scope, v)
	if e != nil {
		return 0, nil, e
	}
	cmd := CreateCase{Actor: a, Scope: in.Scope, Title: in.Title, Objective: in.Objective, ProtocolID: in.ProtocolID, WorkspaceID: in.WorkspaceID, Overrides: in.Overrides, Origin: Origin{Kind: "handoff", SessionID: in.SessionID}}
	plan, count, e := s.planTree(ctx, tx, cfg, source, cmd, in.Children)
	if e != nil {
		return 0, nil, e
	}
	if source.BaseCommit != "" && !commit.MatchString(source.BaseCommit) {
		return 0, nil, bad("Invalid source base commit")
	}
	if a.Runtime && !source.AutoApprove {
		id := newID("cprop_")
		data := object{"kind": "case_handoff_proposal", "proposalId": id, "status": "pending", "nodeCount": count, "request": in}
		e = s.Handoff.NoticeTx(ctx, tx, in.SessionID, id, "待确认后台事项："+in.Title, data)
		return 202, object{"mode": "proposal_pending", "proposalId": id, "status": "pending_approval", "title": in.Title, "protocolId": in.ProtocolID, "nodeCount": count}, e
	}
	if in.ProposalID != "" {
		if e = s.Handoff.PendingProposalTx(ctx, tx, a, in.SessionID, in.ProposalID); e != nil {
			return 0, nil, e
		}
	}
	c, tree, e := s.CreateTreeTx(ctx, tx, plan, v, Case{})
	if e != nil {
		return 0, nil, e
	}
	if source.BaseCommit != "" {
		out, err := s.append(ctx, tx, c, AppendEvent{CaseID: c.ID, Type: "case.base_pinned", Actor: ActorRef{Kind: "handoff", ID: a.UserID}, IdempotencyKey: "handoff:" + c.ID, Payload: source.Base})
		if err != nil {
			return 0, nil, err
		}
		c = out.Case
	}
	data := object{"kind": "case_handoff", "caseId": c.ID, "protocolId": c.ProtocolID, "title": c.Title, "status": c.Status, "nodeCount": count, "children": tree, "tree": tree}
	if e = s.Handoff.NoticeTx(ctx, tx, in.SessionID, "handoff_"+c.ID, "已交接后台事项："+c.Title, data); e != nil {
		return 0, nil, e
	}
	if in.ProposalID != "" {
		e = s.resolveProposal(ctx, tx, in.SessionID, in.ProposalID, c.ID)
	}
	return 201, struct {
		CaseCard
		NodeCount int      `json:"nodeCount"`
		Tree      []object `json:"tree"`
	}{c.CaseCard, count, tree}, e
}

func (s *Store) resolveProposal(ctx context.Context, tx pgx.Tx, session, id, caseID string) error {
	data := object{"kind": "case_handoff_proposal_resolved", "proposalId": id, "status": "dismissed"}
	text := "已忽略后台事项提案"
	if caseID != "" {
		data["status"] = "approved"
		data["caseId"] = caseID
		text = "已批准后台事项提案"
	}
	return s.Handoff.NoticeTx(ctx, tx, session, "resolved_"+id, text, data)
}
func (s *Store) DismissProposalTx(ctx context.Context, tx pgx.Tx, a Actor, session, id string) error {
	if e := s.Handoff.PendingProposalTx(ctx, tx, a, session, id); e != nil {
		return e
	}
	return s.resolveProposal(ctx, tx, session, id, "")
}
