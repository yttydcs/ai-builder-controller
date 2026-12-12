package messaging

import (
	"context"
	"net/url"

	"github.com/ai-builder/controller/internal/contract"
)

type Request struct {
	ID, Token, Method, Pattern, Key string
	Query                           url.Values
	Body                            []byte
}

type Actor struct {
	UserID         string
	Write, PAT     bool
	Scopes         []string
	Role           func(scope, owner, project string) string
	Visible        func(scope, project string) SourceAccess
	Session        *SessionOrigin
	CurrentSession func() (SessionOrigin, error)
	Run            *RunOrigin
	Activity       func(contract.ResourceActivity)
}

type SourceAccess struct {
	Personal, System bool
	Projects         []string
}

type SessionOrigin struct {
	ID, CaseID, Root string
	Hop              int
	Scopes           []string
}

type RunOrigin struct {
	Root, Trigger string
	Hop           int
}

func (a Actor) CheckScope(scope, project string) error {
	if scope == "system" && a.Role(scope, a.UserID, project) == "" {
		return problem(403, "SITE_ADMIN_REQUIRED", "Only site administrators can access system scope.")
	}
	return nil
}

func (a Actor) authorizeSubscriptionModule(target string) error {
	switch target {
	case "session", "resident_agent":
		if a.PAT || a.Run != nil || a.Scopes != nil {
			return problem(403, "SESSION_SUBSCRIPTION_OWNER_REQUIRED", "Authorize session subscriptions from a personal account or its session runtime.")
		}
	case "table":
		if !contract.AllowsModule(a.Scopes, "tables") {
			return runtimeModuleDenied()
		}
	case "script":
		if !contract.AllowsModule(a.Scopes, "scripts") {
			return runtimeModuleDenied()
		}
	case "channel":
		if !contract.AllowsModule(a.Scopes, "messages") {
			return runtimeModuleDenied()
		}
	}
	return nil
}

func runtimeModuleDenied() error {
	return problem(403, "RUNTIME_SCOPE_DENIED", "The automation credential does not grant access to this module.")
}

type SourceHooks struct {
	Target        func(context.Context, EventSource, EventSubscription) (string, error)
	StandardTable func(context.Context, EventSource) (int, any, error)
}

type RouteHooks struct {
	CanBindSession func(id, project, scope string) bool
	SourceVisible  func(kind, id string, route MessageRoute) bool
	SourceAsset    func(context.Context, string, string) (MessageTargetAsset, error)
	UserExists     func(string) bool
	ProjectMember  func(string, string) bool
	Target         func(context.Context, EventSource, EventSubscription) (string, error)
	Names          func(context.Context, *MessageRoute)
}

type BatchSnapshot func(context.Context, MessageBatchInput) (string, []MessageWorkItem, error)
