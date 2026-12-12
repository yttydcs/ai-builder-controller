package messaging

import (
	"context"
	"encoding/json"
	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
	"sync"
)

type Control struct {
	AttachmentLimit     func() int64
	MailAssets          func(MessageChannel, string, []MailAsset) ([]Attachment, error)
	EmailApprover       func(context.Context, string, MessageInteraction) (string, error)
	EmailView           func(context.Context, string, MessageInteraction) (bool, bool, error)
	ResolveBinding      func(context.Context, string, string, string) (string, error)
	WithResponse        func(context.Context, ResponseIdentity, string, func(MessageInteraction, ResponseSession) (int, any, error)) (int, any, error)
	Seal                func([]byte) ([]byte, error)
	Unseal              func([]byte) ([]byte, error)
	SigningKey          string
	PublicOrigin        string
	Decode              func([]byte, any) error
	StrictDecode        func([]byte, any) error
	ValidUUID           func(string) bool
	AuthFence           *sync.RWMutex
	DeliverSession      func(context.Context, DeliveryInput, func()) (string, bool, error)
	DeliverProtocol     func(context.Context, DeliveryInput) (string, bool, error)
	DeliverCase         func(context.Context, EventDelivery, PlatformEvent, EventSource) (string, bool, error)
	DeliverTable        func(context.Context, DeliveryInput, func(pgx.Tx, string) error) error
	TargetAsset         func(context.Context, pgutil.DB, EventSubscription) (MessageTargetAsset, error)
	AuthorizeDelivery   func(DeliveryInput) error
	ChannelContext      func(string, MessageInteraction) ChannelContext
	ReleaseInboxReceipt func(EventDelivery, string)

	FlushResidentChanges func(context.Context) error
	FlushInboxes         func(context.Context) error
	OutboxSnapshot       func() []OutboxSnapshot
	AcknowledgeOutbox    func(map[string]map[string]bool) error
	ChannelProofAllowed  func(string, MessageChannel) bool
	SiteAdmin            func(string) bool
	SiteAdmins           func() []string
	WriteBack            func(context.Context, MessageBatchRun, MessageWorkItem) error
	Script               func(context.Context, pgutil.DB, string, bool) (Script, error)
	ScriptAuthorized     func(string, Script) bool
	CancelScripts        func(context.Context, pgx.Tx, []string) error
	WakeScripts          func()
	ScriptOutcome        func(context.Context, string) (string, string, error)
	ScriptStdout         func(context.Context, string, int, int) (string, error)
}

type Script struct {
	ID, Name, Scope, ProjectID, OwnerID, AuthorizedBy, ConcurrencyPolicy string
	Version                                                              int64
	Enqueue                                                              func(context.Context, pgx.Tx, ScriptLaunch) (string, func(), error)
}

type DeliveryInput struct {
	Delivery            EventDelivery
	Event               PlatformEvent
	Source              EventSource
	Subscription        EventSubscription
	Route               MessageRoute
	Asset               MessageTargetAsset
	BoundUser, BoundVia string
	ThreadReply         bool
}

type ChannelContext struct {
	CaseID, Title string
	Open          bool
}

type ScriptLaunch struct {
	User, Kind, Trigger, Root string
	Hop                       int
	Bulk                      bool
	Scopes                    []string
	Input                     json.RawMessage
}
