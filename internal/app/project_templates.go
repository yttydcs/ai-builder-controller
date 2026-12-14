package app

import (
	"context"
	"regexp"
	"slices"
	"strings"

	"github.com/ai-builder/controller/internal/api/controlhttp"
	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/control/fleet"
	"github.com/ai-builder/controller/internal/kernel"
	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
)

var (
	templateTagPattern = regexp.MustCompile(`^(os:)?[A-Za-z0-9][A-Za-z0-9._-]{0,95}$`)
	templateIDPattern  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$`)
)

type projectTemplateService struct {
	app *App
	cfg Config
}

var projectTemplateCatalog = []controlhttp.ProjectTemplateSummary{
	{
		ID:          "blank",
		Title:       "空白项目",
		Description: "不预置自动化协议，适合按需自行配置。",
		Protocols:   []string{},
	},
	{
		ID:          "software",
		Title:       "软件研发",
		Description: "预置「单任务自动交付」与「多里程碑编排」协议，开箱支持代码分支修改与验证。",
		Protocols:   []string{"software-deliver/v1", "software-milestone/v1"},
	},
	{
		ID:          "hardware",
		Title:       "硬件与嵌入式研发",
		Description: "预置「方案设计评审」与「固件台架联调」协议（含人工签收）。",
		Protocols:   []string{"hardware-design-review/v1", "hardware-bringup/v1"},
	},
	{
		ID:          "research-ops",
		Title:       "运维与研究分析",
		Description: "预置「只读排障调研」与「诊断变更评审」协议。",
		Protocols:   []string{"readonly-investigate/v1", "ops-runbook-deliver/v1"},
	},
}

func ListProjectTemplates() []controlhttp.ProjectTemplateSummary {
	out := make([]controlhttp.ProjectTemplateSummary, len(projectTemplateCatalog))
	for i, tpl := range projectTemplateCatalog {
		tpl.Protocols = slices.Clone(tpl.Protocols)
		out[i] = tpl
	}
	return out
}

func ValidateProjectTemplateID(templateID string) error {
	id := strings.TrimSpace(templateID)
	if id == "" || id == "blank" {
		return nil
	}
	for _, tpl := range projectTemplateCatalog {
		if tpl.ID == id {
			return nil
		}
	}
	return contract.NewProblem(400, "INVALID_ARGUMENT", "Unknown project template.")
}

func (s *projectTemplateService) List() []controlhttp.ProjectTemplateSummary {
	return ListProjectTemplates()
}

func (s *projectTemplateService) Validate(templateID string) error {
	return ValidateProjectTemplateID(templateID)
}

func (s *projectTemplateService) Apply(ctx context.Context, userID, projectID, templateID string) error {
	id := strings.TrimSpace(templateID)
	if id == "" || id == "blank" {
		return nil
	}
	if err := ValidateProjectTemplateID(id); err != nil {
		return err
	}
	if s.app == nil || s.app.caseStore == nil {
		return contract.NewProblem(503, "KERNEL_STORE_UNAVAILABLE", "Case automation store is unavailable.")
	}
	var machines []fleet.Machine
	if s.app.control != nil && s.app.control.Fleet != nil {
		if list, err := s.app.control.Fleet.List(ctx, userID, s.cfg.Now()); err == nil {
			machines = list
		}
	}
	labels, prefs := pickTemplatePlacement(machines)
	scope := kernel.ScopeRef{Scope: "project", ID: projectID}
	changes, err := BuildProjectTemplateChangeSet(id, scope, labels, prefs)
	if err != nil {
		return err
	}
	return pgutil.WithTransaction(ctx, s.app.state, func(ctx context.Context, tx pgx.Tx) error {
		_, err := s.app.caseStore.PublishDirectTx(ctx, tx, kernel.Actor{UserID: userID, Via: "web"}, kernel.DraftInput{
			Scope:       scope,
			BaseVersion: 0,
			Changes:     changes,
		})
		return err
	})
}

func pickTemplatePlacement(machines []fleet.Machine) ([]string, []kernel.Preference) {
	ordered := make([]fleet.Machine, 0, len(machines))
	for _, m := range machines {
		if !m.Revoked {
			ordered = append(ordered, m)
		}
	}
	slices.SortStableFunc(ordered, func(a, b fleet.Machine) int {
		if a.Online != b.Online {
			if a.Online {
				return -1
			}
			return 1
		}
		if (a.CaseExecutionVersion > 0) != (b.CaseExecutionVersion > 0) {
			if a.CaseExecutionVersion > 0 {
				return -1
			}
			return 1
		}
		return strings.Compare(a.ID, b.ID)
	})

	labels := []string{}
	for _, m := range ordered {
		if !m.Online {
			continue
		}
		picked := ""
		for _, label := range m.CaseLabels {
			if templateTagPattern.MatchString(label) {
				picked = label
				break
			}
		}
		if picked == "" && m.OS != "" {
			candidate := "os:" + strings.ToLower(strings.TrimSpace(m.OS))
			if templateTagPattern.MatchString(candidate) {
				picked = candidate
			}
		}
		if picked != "" {
			labels = []string{picked}
			break
		}
	}

	prefs := []kernel.Preference{}
	seenHarness := map[string]bool{}
	for _, m := range ordered {
		if !m.Online {
			continue
		}
		for _, h := range m.Harnesses {
			if !h.Available || !templateIDPattern.MatchString(h.ID) || seenHarness[h.ID] {
				continue
			}
			seenHarness[h.ID] = true
			prefs = append(prefs, kernel.Preference{
				HarnessID: h.ID,
				ModelID:   defaultModelForHarness(h.ID),
			})
			if len(prefs) >= 2 {
				break
			}
		}
		if len(prefs) >= 2 {
			break
		}
	}
	if len(prefs) == 0 {
		prefs = []kernel.Preference{{HarnessID: "codex", ModelID: "gpt-5"}}
	}
	return labels, prefs
}

func defaultModelForHarness(harnessID string) string {
	lower := strings.ToLower(harnessID)
	switch {
	case strings.Contains(lower, "claude"):
		return "claude-sonnet-4-5"
	case strings.Contains(lower, "gemini"):
		return "gemini-2.5-pro"
	default:
		return "gpt-5"
	}
}

func templateProfile(scope kernel.ScopeRef, id, name, prompt string, labels []string, prefs []kernel.Preference, canWriteCode, canSpawnChild bool, caps map[string]string) kernel.AgentProfile {
	clonedLabels := []string{}
	if len(labels) > 0 {
		clonedLabels = slices.Clone(labels)
	}
	clonedPrefs := slices.Clone(prefs)
	if len(clonedPrefs) == 0 {
		clonedPrefs = []kernel.Preference{{HarnessID: "codex", ModelID: "gpt-5"}}
	}
	return kernel.AgentProfile{
		SchemaVersion: 1,
		ID:            id,
		Name:          name,
		Scope:         scope,
		Defaults: kernel.Settings{
			SystemPrompt:   prompt,
			Preferences:    clonedPrefs,
			Skills:         []kernel.Ref{},
			MCP:            []kernel.Ref{},
			AllowedScripts: []kernel.Ref{},
			Capabilities:   caps,
			MachineLabels:  clonedLabels,
			CanWriteCode:   canWriteCode,
			CanSpawnChild:  canSpawnChild,
		},
	}
}

func BuildProjectTemplateChangeSet(templateID string, scope kernel.ScopeRef, labels []string, prefs []kernel.Preference) (kernel.ChangeSet, error) {
	id := strings.TrimSpace(templateID)
	switch id {
	case "", "blank":
		return kernel.ChangeSet{}, nil
	case "software":
		devProfile := templateProfile(
			scope,
			"software-developer",
			"软件研发工程师",
			"在隔离代码分支内完成需求实现、补充必要测试并执行本地验证，保持改动清晰可控并在汇报中列出验证证据。",
			labels,
			prefs,
			true,
			false,
			map[string]string{"messaging": "read", "knowledge": "write", "tables": "read", "storage": "read"},
		)
		coordProfile := templateProfile(
			scope,
			"software-coordinator",
			"里程碑协调者",
			"拆解多阶段研发目标并协调子事项按依赖推进，在汇报前核对子项范围、接口契约与集成风险。",
			labels,
			prefs,
			false,
			true,
			map[string]string{"messaging": "read", "knowledge": "write", "tables": "read", "storage": "read"},
		)
		deliverProtocol := kernel.Protocol{
			SchemaVersion:     1,
			ID:                "software-deliver/v1",
			Entry:             "implement",
			MaxLoops:          3,
			WakeBudgetPerHour: 6,
			JudgePaths:        []string{".ai-builder/judge/**"},
			Observe:           kernel.Observe{Seconds: 0, OnRegression: "fail"},
			Autonomy:          "L1",
			Nodes: map[string]kernel.Node{
				"implement": {
					Kind:           "agent",
					Profile:        &kernel.Ref{ID: devProfile.ID, Version: 1},
					TimeoutSeconds: 3600,
					Next:           map[string]string{"reported": "accept", "error": "implement"},
				},
				"accept": {
					Kind:   "gate",
					Mode:   "rule",
					Checks: []kernel.Check{{Kind: "judgePathsUnchanged"}},
					Next:   map[string]string{"pass": "review", "fail": "$failed"},
				},
				"review": {
					Kind:   "gate",
					Mode:   "human",
					Prompt: "确认代码修改与验证结果并批准交付？",
					Next:   map[string]string{"approve": "$succeeded", "reject": "$failed", "retry": "implement"},
				},
			},
		}
		milestoneProtocol := kernel.Protocol{
			SchemaVersion:     1,
			ID:                "software-milestone/v1",
			Entry:             "plan",
			MaxLoops:          3,
			WakeBudgetPerHour: 6,
			JudgePaths:        []string{".ai-builder/judge/**"},
			Observe:           kernel.Observe{Seconds: 0, OnRegression: "fail"},
			Autonomy:          "L1",
			Nodes: map[string]kernel.Node{
				"plan": {
					Kind:           "agent",
					Profile:        &kernel.Ref{ID: coordProfile.ID, Version: 1},
					TimeoutSeconds: 1800,
					Next:           map[string]string{"reported": "integrated", "error": "$failed"},
				},
				"integrated": {
					Kind:   "gate",
					Mode:   "rule",
					Checks: []kernel.Check{{Kind: "childrenIntegrated"}},
					Next:   map[string]string{"pass": "review", "fail": "$failed"},
				},
				"review": {
					Kind:   "gate",
					Mode:   "human",
					Prompt: "确认全部子里程碑集成结果并批准交付？",
					Next:   map[string]string{"approve": "$succeeded", "reject": "$failed", "retry": "plan"},
				},
			},
		}
		return kernel.ChangeSet{
			Profiles:  []kernel.AgentProfile{devProfile, coordProfile},
			Protocols: []kernel.Protocol{deliverProtocol, milestoneProtocol},
		}, nil

	case "hardware":
		designerProfile := templateProfile(
			scope,
			"hardware-designer",
			"硬件方案评审工程师",
			"核查原理图、器件选型、接口时序、供电热设计与 BOM 风险，整理结构化评审结论与待人工确认清单。",
			labels,
			prefs,
			false,
			false,
			map[string]string{"messaging": "read", "knowledge": "write", "tables": "read", "storage": "write"},
		)
		firmwareProfile := templateProfile(
			scope,
			"firmware-engineer",
			"嵌入式固件联调工程师",
			"在隔离分支完成固件/驱动修改并整理构建、烧录与台架联调验证记录，明确风险项后提交人工签收。",
			labels,
			prefs,
			true,
			false,
			map[string]string{"messaging": "read", "knowledge": "write", "tables": "read", "storage": "write"},
		)
		designReviewProtocol := kernel.Protocol{
			SchemaVersion:     1,
			ID:                "hardware-design-review/v1",
			Entry:             "analyze",
			MaxLoops:          2,
			WakeBudgetPerHour: 4,
			JudgePaths:        []string{},
			Observe:           kernel.Observe{Seconds: 0, OnRegression: "fail"},
			Autonomy:          "L1",
			Nodes: map[string]kernel.Node{
				"analyze": {
					Kind:           "agent",
					Profile:        &kernel.Ref{ID: designerProfile.ID, Version: 1},
					TimeoutSeconds: 2400,
					Next:           map[string]string{"reported": "review", "error": "analyze"},
				},
				"review": {
					Kind:   "gate",
					Mode:   "human",
					Prompt: "确认原理图与硬件方案评审结论并签收？",
					Next:   map[string]string{"approve": "$succeeded", "reject": "$failed", "retry": "analyze"},
				},
			},
		}
		bringupProtocol := kernel.Protocol{
			SchemaVersion:     1,
			ID:                "hardware-bringup/v1",
			Entry:             "bringup",
			MaxLoops:          3,
			WakeBudgetPerHour: 4,
			JudgePaths:        []string{".ai-builder/judge/**"},
			Observe:           kernel.Observe{Seconds: 0, OnRegression: "fail"},
			Autonomy:          "L1",
			Nodes: map[string]kernel.Node{
				"bringup": {
					Kind:           "agent",
					Profile:        &kernel.Ref{ID: firmwareProfile.ID, Version: 1},
					TimeoutSeconds: 3600,
					Next:           map[string]string{"reported": "guard", "error": "bringup"},
				},
				"guard": {
					Kind:   "gate",
					Mode:   "rule",
					Checks: []kernel.Check{{Kind: "judgePathsUnchanged"}},
					Next:   map[string]string{"pass": "signoff", "fail": "$failed"},
				},
				"signoff": {
					Kind:   "gate",
					Mode:   "human",
					Prompt: "确认固件改动与台架联调记录并签收？",
					Next:   map[string]string{"approve": "$succeeded", "reject": "$failed", "retry": "bringup"},
				},
			},
		}
		return kernel.ChangeSet{
			Profiles:  []kernel.AgentProfile{designerProfile, firmwareProfile},
			Protocols: []kernel.Protocol{designReviewProtocol, bringupProtocol},
		}, nil

	case "research-ops":
		analystProfile := templateProfile(
			scope,
			"readonly-analyst",
			"只读排障与研究分析师",
			"以严格只读方式收集日志、指标、文档与代码上下文，定位根因或输出调研结论，不修改任何仓库文件或生产状态。",
			labels,
			prefs,
			false,
			false,
			map[string]string{"messaging": "read", "knowledge": "read", "tables": "read", "storage": "read"},
		)
		opsProfile := templateProfile(
			scope,
			"ops-engineer",
			"运维诊断与变更工程师",
			"完成系统排障诊断并编写可回滚的运维变更步骤与验证清单，等待人工审批后再执行后续操作。",
			labels,
			prefs,
			false,
			false,
			map[string]string{"messaging": "read", "knowledge": "write", "tables": "read", "storage": "read"},
		)
		investigateProtocol := kernel.Protocol{
			SchemaVersion:     1,
			ID:                "readonly-investigate/v1",
			Entry:             "investigate",
			MaxLoops:          2,
			WakeBudgetPerHour: 6,
			JudgePaths:        []string{},
			Observe:           kernel.Observe{Seconds: 0, OnRegression: "fail"},
			Autonomy:          "L0",
			Nodes: map[string]kernel.Node{
				"investigate": {
					Kind:           "agent",
					Profile:        &kernel.Ref{ID: analystProfile.ID, Version: 1},
					TimeoutSeconds: 1800,
					Next:           map[string]string{"reported": "$succeeded", "error": "investigate"},
				},
			},
		}
		runbookProtocol := kernel.Protocol{
			SchemaVersion:     1,
			ID:                "ops-runbook-deliver/v1",
			Entry:             "diagnose",
			MaxLoops:          2,
			WakeBudgetPerHour: 4,
			JudgePaths:        []string{},
			Observe:           kernel.Observe{Seconds: 0, OnRegression: "fail"},
			Autonomy:          "L1",
			Nodes: map[string]kernel.Node{
				"diagnose": {
					Kind:           "agent",
					Profile:        &kernel.Ref{ID: opsProfile.ID, Version: 1},
					TimeoutSeconds: 2400,
					Next:           map[string]string{"reported": "review", "error": "diagnose"},
				},
				"review": {
					Kind:   "gate",
					Mode:   "human",
					Prompt: "确认运维诊断结论与变更方案并批准？",
					Next:   map[string]string{"approve": "$succeeded", "reject": "$failed", "retry": "diagnose"},
				},
			},
		}
		return kernel.ChangeSet{
			Profiles:  []kernel.AgentProfile{analystProfile, opsProfile},
			Protocols: []kernel.Protocol{investigateProtocol, runbookProtocol},
		}, nil

	default:
		return kernel.ChangeSet{}, contract.NewProblem(400, "INVALID_ARGUMENT", "Unknown project template.")
	}
}
