package kernel

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/ai-builder/controller/internal/contract"
	"github.com/jackc/pgx/v5"
)

type RepoImport struct {
	WorkspaceID string `json:"workspaceId"`
	Commit      string `json:"commit"`
	Path        string `json:"path"`
}
type Remove struct {
	Profiles  []string `json:"profiles,omitempty"`
	Protocols []string `json:"protocols,omitempty"`
	Routes    []string `json:"routes,omitempty"`
}
type ChangeSet struct {
	Profiles    []AgentProfile    `json:"profiles,omitempty"`
	Protocols   []Protocol        `json:"protocols,omitempty"`
	Routes      []json.RawMessage `json:"routes,omitempty"`
	RepoImports []RepoImport      `json:"repoImports,omitempty"`
	Remove      *Remove           `json:"remove,omitempty"`
}
type DraftInput struct {
	Scope       ScopeRef  `json:"scope,omitempty"`
	BaseVersion int64     `json:"baseVersion"`
	Changes     ChangeSet `json:"changes"`
}
type DraftDecision struct {
	DraftID         string `json:"draftId,omitempty"`
	CandidateHash   string `json:"candidateHash"`
	ExpectedVersion int64  `json:"expectedVersion"`
	OptionID        string `json:"optionId"`
}
type RollbackInput struct {
	Scope           ScopeRef `json:"scope"`
	TargetVersion   int64    `json:"targetVersion"`
	ExpectedVersion int64    `json:"expectedVersion"`
}
type SummaryCard struct {
	Changes  []string `json:"changes"`
	Triggers []string `json:"triggers"`
	Effects  []string `json:"effects"`
}
type Draft struct {
	DraftID       string      `json:"draftId"`
	BaseVersion   int64       `json:"baseVersion"`
	CandidateHash string      `json:"candidateHash"`
	Status        string      `json:"status"`
	SummaryCard   SummaryCard `json:"summaryCard"`
}
type Release struct {
	Version       int64  `json:"version"`
	RollbackOf    *int64 `json:"rollbackOf,omitempty"`
	CandidateHash string `json:"candidateHash"`
}
type Issue struct {
	Path    string `json:"path"`
	Code    string `json:"code"`
	Message string `json:"message"`
}
type Validation struct {
	Valid         bool        `json:"valid"`
	CandidateHash string      `json:"candidateHash"`
	Issues        []Issue     `json:"issues"`
	Summary       SummaryCard `json:"summary"`
}
type DiscoverInput struct {
	Scope        ScopeRef
	Kind, Cursor string
	Limit        int
}
type Inventory struct {
	Scope         ScopeRef        `json:"scope"`
	ConfigVersion int64           `json:"configVersion"`
	Items         []InventoryItem `json:"items"`
	NextCursor    string          `json:"nextCursor"`
	DisabledKinds []string        `json:"disabledKinds"`
}
type InventoryItem struct {
	ID         string         `json:"id"`
	Name       string         `json:"name"`
	Version    int64          `json:"version,omitempty"`
	Attributes map[string]any `json:"attributes"`
}
type Manifest struct {
	Profiles  map[string]int64           `json:"profiles"`
	Protocols map[string]int64           `json:"protocols"`
	Routes    map[string]json.RawMessage `json:"routes"`
}
type candidate struct {
	Scope       ScopeRef                   `json:"scope"`
	BaseVersion int64                      `json:"baseVersion"`
	Manifest    Manifest                   `json:"manifest"`
	Profiles    map[string]AgentProfile    `json:"profiles"`
	Protocols   map[string]Protocol        `json:"protocols"`
	Origins     map[string]json.RawMessage `json:"origins"`
}

func newID(prefix string) string {
	var b [16]byte
	rand.Read(b[:])
	return prefix + hex.EncodeToString(b[:])
}

func (s *Store) now() time.Time {
	now := time.Now
	if s.Clock != nil {
		now = s.Clock
	}
	return now().UTC().Truncate(time.Microsecond)
}

func configStale() error {
	return problem(409, "CONFIG_VERSION_STALE", "Reload the current release and regenerate the draft")
}

func (s *Store) AuthorizeTx(ctx context.Context, tx pgx.Tx, a Actor, r ScopeRef, op string) error {
	if !matches(defs["scope"].(object), scopeMap(r)) {
		return invalid("Invalid scope")
	}
	if a.UserID == "" || r.Scope == "personal" && r.ID != a.UserID || a.Runtime && (r != a.Scope || op == "publish" || op == "decision" || op == "config" && !a.AutomationConfig) {
		return forbidden()
	}
	return s.Access.AuthorizeTx(ctx, tx, a, r, op)
}

func scopeMap(r ScopeRef) object {
	m := object{"scope": r.Scope}
	if r.ID != "" {
		m["id"] = r.ID
	}
	return m
}

func (s *Store) read(ctx context.Context, f func(pgx.Tx) error) error {
	return pgx.BeginTxFunc(ctx, s.Pool, pgx.TxOptions{AccessMode: pgx.ReadOnly, IsoLevel: pgx.RepeatableRead}, f)
}

func head(ctx context.Context, tx pgx.Tx, r ScopeRef, lock bool) (int64, error) {
	q := "select version from aib_automation_heads where scope=$1 and scope_id=$2"
	if lock {
		_, e := tx.Exec(ctx, `insert into aib_automation_releases(scope,scope_id,version,manifest,approved_by,recorded_at) values($1,$2,0,'{"profiles":{},"protocols":{},"routes":{}}','system',now()) on conflict do nothing`, r.Scope, r.ID)
		if e != nil {
			return 0, e
		}
		if _, e = tx.Exec(ctx, "insert into aib_automation_heads values($1,$2,0) on conflict do nothing", r.Scope, r.ID); e != nil {
			return 0, e
		}
		q += " for update"
	}
	var v int64
	e := tx.QueryRow(ctx, q, r.Scope, r.ID).Scan(&v)
	if errors.Is(e, pgx.ErrNoRows) && !lock {
		return 0, nil
	}
	return v, e
}

func loadConfig(ctx context.Context, tx pgx.Tx, r ScopeRef, v int64) (candidate, error) {
	c := candidate{r, v, Manifest{map[string]int64{}, map[string]int64{}, map[string]json.RawMessage{}}, map[string]AgentProfile{}, map[string]Protocol{}, map[string]json.RawMessage{}}
	if v == 0 {
		return c, nil
	}
	e := tx.QueryRow(ctx, "select manifest from aib_automation_releases where scope=$1 and scope_id=$2 and version=$3", r.Scope, r.ID, v).Scan(&c.Manifest)
	if errors.Is(e, pgx.ErrNoRows) {
		return c, missing()
	}
	if e != nil {
		return c, e
	}
	for id, version := range c.Manifest.Profiles {
		var a AgentProfile
		e = tx.QueryRow(ctx, "select document from aib_agent_profiles where scope=$1 and scope_id=$2 and id=$3 and version=$4", r.Scope, r.ID, id, version).Scan(&a)
		if e != nil {
			return c, e
		}
		c.Profiles[id] = a
	}
	for id, version := range c.Manifest.Protocols {
		var p Protocol
		var o json.RawMessage
		e = tx.QueryRow(ctx, "select document,origin from aib_protocols where scope=$1 and scope_id=$2 and id=$3 and version=$4", r.Scope, r.ID, id, version).Scan(&p, &o)
		if e != nil {
			return c, e
		}
		c.Protocols[id] = p
		c.Origins[id] = o
	}
	return c, nil
}

func normalize(v *Settings) {
	slices.Sort(v.MachineLabels)
	for _, refs := range [][]Ref{v.Skills, v.MCP, v.AllowedScripts} {
		slices.SortFunc(refs, func(a, b Ref) int {
			if a.ID == b.ID {
				return int(a.Version - b.Version)
			}
			return strings.Compare(a.ID, b.ID)
		})
	}
}

func (s *Store) compile(ctx context.Context, tx pgx.Tx, a Actor, c candidate, id string, over map[string]Override) (ProtocolSnapshot, error) {
	p, ok := c.Protocols[id]
	snap := ProtocolSnapshot{Protocol: p, Profiles: map[string]Settings{}, Scripts: map[string]ScriptInfo{}, Resources: map[string]string{}}
	if !ok {
		return snap, bad("Unknown protocol " + id)
	}
	for k := range over {
		if p.Nodes[k].Kind != "agent" {
			return snap, bad("Unknown agent override " + k)
		}
	}
	integration := p.integrationGate() != ""
	for _, k := range sorted(p.Nodes) {
		n := p.Nodes[k]
		if n.ResourceKey != "" {
			key, e := s.Assets.ResourceTx(ctx, tx, a, c.Scope, n.ResourceKey)
			if e != nil {
				return snap, e
			}
			if key == "" {
				return snap, bad("Unknown resource")
			}
			snap.Resources[k] = key
		}
		switch n.Kind {
		case "agent":
			ref := *n.Profile
			if c.Manifest.Profiles[ref.ID] != ref.Version || strings.HasPrefix(ref.ID, "slot-") {
				return snap, bad("nodes." + k + ".profile.version does not match release")
			}
			o := over[k]
			v, e := ResolveSettings(c.Profiles[ref.ID].Defaults, n.Override, &o)
			if e != nil {
				return snap, e
			}
			normalize(&v)
			if p.Autonomy == "L0" && (v.CanWriteCode || v.CanSpawnChild || slices.Contains(slices.Collect(maps.Values(v.Capabilities)), "write")) {
				return snap, bad("L0 agent must be read only")
			}
			if e = s.Assets.CheckProfileTx(ctx, tx, a, c.Scope, v); e != nil {
				return snap, e
			}
			if p.Autonomy == "L0" {
				for _, ref := range v.AllowedScripts {
					info, err := s.Assets.ScriptTx(ctx, tx, a, c.Scope, ref, nil)
					if err != nil {
						return snap, err
					}
					if info.Purpose != "read_only" {
						return snap, bad("L0 script allowlist must be read only")
					}
				}
			}
			snap.Profiles[k] = v
			snap.Code = snap.Code || v.CanWriteCode
		case "exec":
			if strings.HasPrefix(n.Script.ID, "slot-") {
				return snap, bad("Unbound script slot")
			}
			info, e := s.Assets.ScriptTx(ctx, tx, a, c.Scope, *n.Script, n.MachineLabels)
			if e != nil {
				return snap, e
			}
			if !slices.Contains([]string{"read_only", "isolated_write", "scoped_write"}, info.Purpose) || p.Autonomy == "L0" && info.Purpose != "read_only" || info.Purpose == "isolated_write" && n.RunOn != "workspace" {
				return snap, bad("Invalid script purpose")
			}
			if n.RunOn == "fleet" && info.ExecMode == "repo" {
				return snap, bad("Fleet exec " + k + " requires an inline script")
			}
			snap.Scripts[k] = info
			snap.Code = snap.Code || info.Purpose == "isolated_write" || n.RunOn == "workspace" && integration
		}
	}
	if !snap.Code {
		for _, key := range sorted(p.Nodes) {
			n := p.Nodes[key]
			if n.RunOn == "workspace" {
				return snap, bad("Workspace exec " + key + " requires a code worktree and candidate commit")
			}
		}
	}
	if snap.Code {
		if len(p.JudgePaths) == 0 || c.Scope.Scope != "project" {
			return snap, bad("Code requires project and JudgePaths")
		}
		for _, info := range snap.Scripts {
			for _, file := range info.JudgePaths {
				if !protected(p.JudgePaths, file) {
					return snap, bad("Missing protected path " + file)
				}
			}
		}
	}
	return snap, graph(snap)
}

func (s *Store) check(ctx context.Context, tx pgx.Tx, a Actor, c candidate, summary *SummaryCard) error {
	for _, v := range c.Profiles {
		if v.Scope != c.Scope {
			return bad("Profile scope mismatch")
		}
		if e := s.Assets.CheckProfileTx(ctx, tx, a, c.Scope, v.Defaults); e != nil {
			return e
		}
	}
	for _, id := range sorted(c.Protocols) {
		snap, e := s.compile(ctx, tx, a, c, id, nil)
		if e != nil {
			return e
		}
		if summary != nil {
			summary.Effects = append(summary.Effects, fmt.Sprintf("%s 执行级别 %s，每小时最多唤醒 %d 次，requiresCode=%t requiresWorkspace=%t", id, snap.Protocol.Autonomy, snap.Protocol.WakeBudgetPerHour, snap.Code, snap.Code))
			for _, key := range sorted(snap.Protocol.Nodes) {
				n := snap.Protocol.Nodes[key]
				if n.Kind == "exec" {
					v := snap.Scripts[key]
					summary.Effects = append(summary.Effects, fmt.Sprintf("%s/%s %s@%d %s %s machine=%s labels=%v", id, key, n.Script.ID, n.Script.Version, v.Purpose, n.RunOn, v.MachineID, n.MachineLabels))
				}
				if n.Kind == "agent" {
					v := snap.Profiles[key]
					summary.Effects = append(summary.Effects, fmt.Sprintf("%s/%s agent labels=%v preferences=%s", id, key, v.MachineLabels, raw(v.Preferences)))
				}
			}
		}
	}
	for _, id := range sorted(c.Manifest.Routes) {
		v := c.Manifest.Routes[id]
		if e := validateTargets(v, c.Manifest.Protocols); e != nil {
			return e
		}
		if e := s.Routes.ValidateRouteTx(ctx, tx, a, c.Scope, v, c.Manifest.Protocols); e != nil {
			return e
		}
	}
	return nil
}

var importPath = regexp.MustCompile(`^\.ai-builder/protocols/[A-Za-z0-9_-][A-Za-z0-9._-]*\.json$`)

func (s *Store) build(ctx context.Context, tx pgx.Tx, a Actor, in DraftInput) (candidate, SummaryCard, error) {
	r := in.Scope
	ch := in.Changes
	sum := SummaryCard{[]string{}, []string{}, []string{}}
	c, e := loadConfig(ctx, tx, r, in.BaseVersion)
	if e != nil {
		return c, sum, e
	}
	seen := map[string]bool{}
	mark := func(kind, id, action string) error {
		key := kind + " " + id
		if id == "" || seen[key] {
			return bad("Duplicate or missing " + key)
		}
		seen[key] = true
		sum.Changes = append(sum.Changes, action+key)
		return nil
	}
	if rm := ch.Remove; rm != nil {
		for _, id := range rm.Profiles {
			if e = mark("岗位", id, "移除"); e != nil {
				return c, sum, e
			}
			delete(c.Manifest.Profiles, id)
			delete(c.Profiles, id)
		}
		for _, id := range rm.Protocols {
			if e = mark("协议", id, "移除"); e != nil {
				return c, sum, e
			}
			delete(c.Manifest.Protocols, id)
			delete(c.Protocols, id)
			delete(c.Origins, id)
		}
		for _, id := range rm.Routes {
			if e = mark("路由", id, "移除"); e != nil {
				return c, sum, e
			}
			delete(c.Manifest.Routes, id)
		}
	}
	next := func(table, id string) (int64, error) {
		var v int64
		err := tx.QueryRow(ctx, "select coalesce(max(version),0)+1 from "+table+" where scope=$1 and scope_id=$2 and id=$3", r.Scope, r.ID, id).Scan(&v)
		return v, err
	}
	for _, v := range ch.Profiles {
		if e = ValidateSchema("profile", raw(v)); e != nil {
			return c, sum, e
		}
		if e = mark("岗位", v.ID, "设置"); e != nil {
			return c, sum, e
		}
		v.Defaults.MachineLabels = slices.Clone(v.Defaults.MachineLabels)
		v.Defaults.Skills = slices.Clone(v.Defaults.Skills)
		v.Defaults.MCP = slices.Clone(v.Defaults.MCP)
		v.Defaults.AllowedScripts = slices.Clone(v.Defaults.AllowedScripts)
		normalize(&v.Defaults)
		if old, ok := c.Profiles[v.ID]; !ok || hash(old) != hash(v) {
			version, err := next("aib_agent_profiles", v.ID)
			if err != nil {
				return c, sum, err
			}
			c.Manifest.Profiles[v.ID] = version
			c.Profiles[v.ID] = v
		}
	}
	put := func(p Protocol, o json.RawMessage) error {
		if err := ValidateSchema("protocol", raw(p)); err != nil {
			return err
		}
		if err := mark("协议", p.ID, "设置"); err != nil {
			return err
		}
		p.JudgePaths = slices.Clone(p.JudgePaths)
		slices.Sort(p.JudgePaths)
		p.Nodes = maps.Clone(p.Nodes)
		for id, n := range p.Nodes {
			if n.Override != nil {
				o := *n.Override
				if o.MachineLabels != nil {
					labels := slices.Clone(*o.MachineLabels)
					slices.Sort(labels)
					o.MachineLabels = &labels
				}
				for _, refs := range []**[]Ref{&o.MCP, &o.Skills, &o.AllowedScripts} {
					if *refs != nil {
						r := slices.Clone(**refs)
						normalize(&Settings{Skills: r})
						*refs = &r
					}
				}
				n.Override = &o
				p.Nodes[id] = n
			}
		}
		if old, ok := c.Protocols[p.ID]; !ok || hash(old) != hash(p) || hash(o) != hash(c.Origins[p.ID]) {
			version, err := next("aib_protocols", p.ID)
			if err != nil {
				return err
			}
			c.Protocols[p.ID] = p
			c.Manifest.Protocols[p.ID] = version
			c.Origins[p.ID] = o
		}
		return nil
	}
	for _, p := range ch.Protocols {
		if e = put(p, raw(object{"kind": "inline"})); e != nil {
			return c, sum, e
		}
	}
	for _, x := range ch.RepoImports {
		if r.Scope != "project" || !commit.MatchString(x.Commit) || !importPath.MatchString(x.Path) || x.WorkspaceID == "" {
			return c, sum, bad("Expected fixed project protocol blob")
		}
		b, err := s.Assets.RegularBlob(ctx, tx, a, r, x)
		if err != nil {
			return c, sum, err
		}
		if len(b) > 256<<10 {
			return c, sum, bad("Protocol blob exceeds 256 KiB")
		}
		var p Protocol
		if err = Decode(b, &p); err != nil {
			return c, sum, err
		}
		if err = put(p, raw(object{"kind": "repo", "workspaceId": x.WorkspaceID, "commit": x.Commit, "path": x.Path, "blobSha256": digest(b)})); err != nil {
			return c, sum, err
		}
	}
	for _, v := range ch.Routes {
		var route struct {
			ID      string
			Name    string
			Sources []json.RawMessage
			Targets []json.RawMessage
		}
		if err := json.Unmarshal(v, &route); err != nil {
			return c, sum, bad("Invalid route")
		}
		if e = mark("路由", route.ID, "设置"); e != nil {
			return c, sum, e
		}
		c.Manifest.Routes[route.ID] = v
		sum.Triggers = append(sum.Triggers, fmt.Sprintf("%s，%d 个来源，%d 个目标", route.Name, len(route.Sources), len(route.Targets)))
	}
	if e = s.check(ctx, tx, a, c, &sum); e != nil {
		return c, sum, e
	}
	return c, sum, nil
}

func (s *Store) Validate(ctx context.Context, a Actor, r ScopeRef, ch ChangeSet) (Validation, error) {
	return s.validate(ctx, a, DraftInput{r, -1, ch})
}

func (s *Store) ValidateDraft(ctx context.Context, a Actor, in DraftInput) (Validation, error) {
	if in.BaseVersion < 0 {
		return Validation{}, invalid("Invalid baseVersion")
	}
	return s.validate(ctx, a, in)
}

func (s *Store) validate(ctx context.Context, a Actor, in DraftInput) (Validation, error) {
	out := Validation{Issues: []Issue{}}
	e := s.read(ctx, func(tx pgx.Tx) error {
		if a.Runtime && !a.AutomationConfig {
			return forbidden()
		}
		if e := s.AuthorizeTx(ctx, tx, a, in.Scope, "read"); e != nil {
			return e
		}
		v, e := head(ctx, tx, in.Scope, false)
		if e != nil {
			return e
		}
		if in.BaseVersion >= 0 && v != in.BaseVersion {
			return configStale()
		}
		in.BaseVersion = v
		c, sum, e := s.build(ctx, tx, a, in)
		var p *contract.Problem
		if errors.As(e, &p) && p.Status == 422 {
			out.Issues = append(out.Issues, Issue{"changes", string(p.Code), p.Message})
			return nil
		}
		if e != nil {
			return e
		}
		out.Valid = true
		out.CandidateHash = hash(c)
		out.Summary = sum
		return nil
	})
	return out, e
}

// Messaging validates its source bindings and non-protocol targets.
func validateTargets(data json.RawMessage, versions map[string]int64) error {
	v, e := parse(data)
	if e != nil {
		return e
	}
	route, ok := v.(object)
	if !ok {
		return bad("Expected route object")
	}
	for k := range route {
		switch strings.ToLower(k) {
		case "author", "authorid", "createdby", "owner", "ownerid", "managed", "managedby":
			return bad("Route ownership is server assigned")
		}
	}
	targets, ok := route["targets"].([]any)
	if !ok || len(targets) == 0 {
		return bad("Expected route targets")
	}
	for _, target := range targets {
		item, ok := target.(object)
		if !ok {
			return bad("Expected route target")
		}
		if item["targetKind"] == "protocol" {
			if !matches(defs["triggerTarget"].(object), item) {
				return bad("Invalid protocol target")
			}
			if versions[item["targetId"].(string)] == 0 {
				return bad("Protocol target missing from release")
			}
		}
	}
	return nil
}
