package agentplatform

import (
	"bufio"
	"compress/gzip"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"path"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

type Config struct {
	PostgresDSN                  string
	ElasticsearchURL             string
	ElasticsearchUser            string
	ElasticsearchPassword        string
	AllowPrivateMessageEndpoints bool
	StateFile                    string
	AdminToken                   string
	PreviousAdminToken           string
	keyring                      *masterKeyring
	pgPool                       *pgxpool.Pool
	AllowedOrigins               []string
	PublicOrigin                 string
	AllowInsecureHTTP            bool
	Now                          func() time.Time
	ResourceDirectory            string
	MemoryDirectory              string
	StorageDirectory             string
	MaxAssetBytes                int64
	MaxConfigurationBytes        int64
	MaxAccountResourceBytes      int64
	OfficialSkillsRepo           string
	OfficialSkillsBranch         string
	OfficialSkillsRawBase        string
	OfficialSkillsCheckInterval  time.Duration
}

type Server struct {
	presenceMu        sync.Mutex
	presence          map[string]map[string]presenceEntry
	runtimeChanged    chan struct{}
	probeWaiters      map[string]chan probeOutcome
	diffWaiters       map[string]chan probeOutcome
	cleanupWaiters    map[string]chan commandResult
	devicePermissions map[string]devicePermissionWaiter
	store             *store
	adminHash         string
	origins           map[string]bool
	now               func() time.Time
	mux               *http.ServeMux
	auth              *authRuntime
	results           map[string]resultSequenceCache
	resources         *resourceStore
	memories          *memoryStore
	tables            *tableStore
	scripts           *scriptStore
	messages          *messageStore
	remote            *remoteBroker
	storage           *storageStore
	// authFence serializes Controller membership mutations (write lock) against
	// memory authorization/commit critical sections (read lock). Lock order:
	// authFence -> store.mu -> memories.mu; memory operations must release
	// memories.mu before acquiring Controller state or authFence.
	authFence           sync.RWMutex
	authGeneration      atomic.Uint64
	quotaHTTP           *http.Client
	antigravityQuotaURL string
	antigravityTokenURL string
	codexUsageURL       string
	clusterContext      context.Context
	clusterCancel       context.CancelFunc
	clusterWake         chan struct{}
	clusterMu           sync.Mutex
	clusterWG           sync.WaitGroup
	poolQuotaContext    context.Context
	poolQuotaCancel     context.CancelFunc
	poolQuotaWG         sync.WaitGroup
	officialSkills      *officialSkillsRuntime
	nodeReleaseMu       sync.RWMutex
	ctx                 context.Context
	cancel              context.CancelFunc
	nodeReleaseWG       sync.WaitGroup
	streamHub           *realtimeStreamHub
}

type apiError struct {
	status        int
	code, message string
	details       map[string]any
}

func (e *apiError) Error() string { return e.message }
func problem(status int, code, message string) error {
	return &apiError{status: status, code: code, message: message}
}
func invalid(message string) error  { return problem(400, "INVALID_ARGUMENT", message) }
func conflict(message string) error { return problem(409, "STATE_CONFLICT", message) }
func missing() error                { return problem(404, "NOT_FOUND", "The requested resource does not exist.") }

type endpoint func(*state, *http.Request, []byte) (int, any, error)

func NewServer(cfg Config) (*Server, error) {
	if len(cfg.AdminToken) < 32 || strings.TrimSpace(cfg.AdminToken) != cfg.AdminToken {
		return nil, errors.New("AI_BUILDER_ADMIN_TOKEN must contain at least 32 characters without surrounding whitespace")
	}
	origins := map[string]bool{}
	for _, origin := range cfg.AllowedOrigins {
		parsed, err := url.Parse(origin)
		if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.User != nil || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
			return nil, fmt.Errorf("invalid allowed browser origin %q", origin)
		}
		origins[origin] = true
	}
	auth, err := newAuthRuntime(cfg)
	if err != nil {
		return nil, err
	}
	st, err := openStoreWithConfig(cfg)
	if err != nil {
		return nil, err
	}
	cfg.keyring = st.keyring
	if st.pg != nil {
		cfg.pgPool = st.pg.pool
	}
	resources, err := openResourceStore(cfg)
	if err != nil {
		st.close()
		return nil, err
	}
	memories, err := openMemoryStore(cfg)
	if err != nil {
		resources.lock.Close()
		st.close()
		return nil, err
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	s := &Server{store: st, adminHash: digest([]byte(cfg.AdminToken)), origins: origins, now: now, mux: http.NewServeMux(), auth: auth, resources: resources, memories: memories}
	s.streamHub = newRealtimeStreamHub(s)
	st.onCommit = s.streamHub.onStateCommitted
	s.poolQuotaContext, s.poolQuotaCancel = context.WithCancel(context.Background())
	if err := s.initRemote(); err != nil {
		_ = errors.Join(memories.lock.Close(), resources.lock.Close(), st.close())
		return nil, err
	}
	s.tables, err = openTableStore(cfg)
	if err != nil {
		s.poolQuotaCancel()
		s.remote.close()
		_ = errors.Join(memories.close(), resources.lock.Close(), st.close())
		return nil, err
	}
	s.scripts, err = openScriptStore(cfg, s.tables)
	if err == nil {
		s.messages, err = openMessageStore(s.scripts, cfg.AllowPrivateMessageEndpoints)
	}
	if err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		err = s.restoreScriptReservations(ctx)
		cancel()
		if err != nil {
			err = errors.New("could not restore active script reservations")
		}
	}
	if err != nil {
		s.scripts.close()
		s.tables.close()
		s.poolQuotaCancel()
		s.remote.close()
		_ = errors.Join(memories.close(), resources.lock.Close(), st.close())
		return nil, err
	}
	s.storage, err = openStorageStore(cfg, &st.state, now, func(id string) { s.systemHealth("system.storage.error", "storage_implementation", id, "") })
	if err != nil {
		s.messages.close()
		s.scripts.close()
		s.tables.close()
		s.poolQuotaCancel()
		s.remote.close()
		_ = errors.Join(memories.close(), resources.lock.Close(), st.close())
		return nil, err
	}
	if s.tables != nil && s.messages != nil {
		s.tables.messageRowsChanged = s.emitTableMessageChange
	}
	if err := s.initOfficialSkills(cfg); err != nil {
		_ = s.storage.close()
		s.messages.close()
		s.scripts.close()
		s.tables.close()
		s.poolQuotaCancel()
		s.remote.close()
		_ = errors.Join(memories.close(), resources.lock.Close(), st.close())
		return nil, err
	}
	if err := s.rewrapLegacyCiphertextsOnStartup(); err != nil {
		s.stopOfficialSkillsChecker()
		_ = s.storage.close()
		s.messages.close()
		s.scripts.close()
		s.tables.close()
		s.poolQuotaCancel()
		s.remote.close()
		_ = errors.Join(memories.close(), resources.lock.Close(), st.close())
		return nil, err
	}
	s.tables.startWorker()
	s.routes()
	s.initClusters()
	s.startScriptScheduler()
	s.startMessageWorkers()
	s.startOfficialSkillsChecker()
	s.ctx, s.cancel = context.WithCancel(context.Background())
	s.startNodeReleaseChecker()
	return s, nil
}

func (s *Server) Fatal() <-chan error {
	if s != nil && s.store != nil && s.store.pg != nil {
		return s.store.pg.fatalCh
	}
	return nil
}

func (s *Server) Close() error {
	s.cancel()
	s.streamHub.close()
	s.nodeReleaseWG.Wait()
	s.stopOfficialSkillsChecker()
	s.messages.close()
	s.scripts.close()
	s.clusterCancel()
	s.clusterWG.Wait()
	s.poolQuotaCancel()
	s.poolQuotaWG.Wait()
	s.remote.close()
	s.tables.close()
	return errors.Join(s.storage.close(), s.memories.close(), s.resources.lock.Close(), s.store.close())
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	protocolGateway := strings.HasPrefix(r.URL.Path, "/dav/") || strings.HasPrefix(r.URL.Path, "/mirrors/")
	storageAPIRequest := strings.HasPrefix(r.URL.Path, storageAPI+"/")
	storageStream := protocolGateway || strings.HasPrefix(r.URL.Path, "/api/v1/node/storage-transfers/") ||
		storageAPIRequest && (strings.HasSuffix(r.URL.Path, "/upload") || strings.HasSuffix(r.URL.Path, "/content"))
	if storageStream {
		controller := http.NewResponseController(w)
		_ = controller.SetReadDeadline(time.Time{})
		_ = controller.SetWriteDeadline(time.Time{})
	}
	if !storageStream && r.Header.Get("Upgrade") == "" && !strings.HasSuffix(r.URL.Path, "/events") && !strings.HasSuffix(r.URL.Path, "/stream") {
		w = &jsonResponseWriter{ResponseWriter: w, gzip: acceptsGzip(r.Header.Values("Accept-Encoding"))}
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	canonical := r.URL.Path
	if protocolGateway {
		canonical = strings.TrimSuffix(canonical, "/")
	}
	if path.Clean(canonical) != canonical {
		writeError(w, invalid("Use a canonical API path without duplicate separators or dot segments."))
		return
	}
	origin := r.Header.Get("Origin")
	if origin != "" {
		w.Header().Add("Vary", "Origin")
		if !s.allowedOrigin(r, origin) {
			writeError(w, problem(403, "ORIGIN_DENIED", "This browser origin is not allowed."))
			return
		}
		w.Header().Set("Access-Control-Allow-Origin", origin)
		w.Header().Set("Access-Control-Allow-Credentials", "true")
		if r.Method == http.MethodOptions && !protocolGateway {
			method := r.Header.Get("Access-Control-Request-Method")
			settingsAPIRequest := r.URL.Path == "/api/v1/system-settings"
			if method != "GET" && method != "POST" && method != "PATCH" && method != "DELETE" && !(storageAPIRequest && (method == "PUT" || method == "HEAD")) && !(settingsAPIRequest && method == "PUT") {
				writeError(w, problem(405, "METHOD_NOT_ALLOWED", "Only GET, POST, PATCH and DELETE are supported."))
				return
			}
			for _, h := range strings.Split(r.Header.Get("Access-Control-Request-Headers"), ",") {
				h = strings.ToLower(strings.TrimSpace(h))
				if storageAPIRequest && (h == "range" || h == "if-none-match" || h == "if-range") {
					continue
				}
				if h != "" && h != "authorization" && h != "content-type" && h != "idempotency-key" && h != "x-csrf-token" && h != "x-aibuilder-request" && h != "mcp-protocol-version" && h != "x-share-view-token" && h != "x-aibuilder-client" && h != "content-encoding" && h != "x-aibuilder-expected-actor" {
					writeError(w, invalid("Unsupported browser request header."))
					return
				}
			}
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PATCH, DELETE, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, Idempotency-Key, X-CSRF-Token, X-AIBuilder-Request, MCP-Protocol-Version, X-Share-View-Token, X-AIBuilder-Client, Content-Encoding, "+expectedActorHeader)
			if settingsAPIRequest {
				w.Header().Set("Access-Control-Allow-Methods", "GET, PUT, OPTIONS")
			}
			if storageAPIRequest {
				w.Header().Set("Access-Control-Allow-Methods", "GET, HEAD, POST, PATCH, PUT, DELETE, OPTIONS")
				w.Header().Add("Access-Control-Allow-Headers", "Range, If-None-Match, If-Range")
			}
			w.Header().Set("Access-Control-Max-Age", "600")
			w.WriteHeader(http.StatusNoContent)
			return
		}
		exposed := actorIDHeader
		if storageAPIRequest {
			exposed += ", ETag, Accept-Ranges, Content-Range, Content-Disposition"
		}
		w.Header().Set("Access-Control-Expose-Headers", exposed)
	}
	queryCredentials := strings.Contains(strings.ToLower(r.URL.RawQuery), "token")
	if storageAPIRequest || protocolGateway {
		queryCredentials = false
		for key := range r.URL.Query() {
			if strings.Contains(strings.ToLower(key), "token") {
				queryCredentials = true
			}
		}
	}
	if queryCredentials && !s.attachmentViewQuery(r) {
		writeError(w, invalid("Credentials must only be sent in Authorization headers."))
		return
	}
	// Only the actual Cookie authentication path publishes the actor; an
	// incidental cookie on a public or bearer route is not authentication.
	s.mux.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), actorResponseHeaderKey{}, w.Header())))
}

func (s *Server) attachmentViewQuery(r *http.Request) bool {
	if r.Method != http.MethodGet {
		return false
	}
	_, pattern := s.mux.Handler(r)
	public := pattern == "GET /api/v1/public-shares/attachments/{assetId}"
	publicTable := pattern == "GET /api/v1/public-table-shares/{token}/assets/{assetId}"
	if !public && !publicTable && pattern != "GET /api/v1/sessions/{id}/attachments/{assetId}" {
		return false
	}
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return false
	}
	for key := range query {
		if key != "viewToken" && key != "preview" &&
			!(public && (key == "shareToken" || key == "visitorId")) &&
			!(publicTable && (key == "visitorId" || key == "rowId")) {
			return false
		}
	}
	return true
}

func (s *Server) routes() {
	s.authRoutes()
	s.projectRoutes()
	s.sessionShareRoutes()
	s.collaborationRoutes()
	s.residentAgentRoutes()
	s.caseRoutes()
	s.inspectionRoutes()
	s.resourceRoutes()
	s.resourceSyncRoutes()
	s.accountSyncRoutes()
	s.accountPoolRoutes()
	s.clusterRoutes()
	s.nodeReleaseRoutes()
	s.configurationSyncRoutes()
	s.route("GET /api/v1/configuration-variables", "admin", false, s.getConfigurationVariables)
	s.route("POST /api/v1/configuration-variables", "admin", true, s.setConfigurationVariables)
	s.memoryRoutes()
	s.tableRoutes()
	s.scriptRoutes()
	s.messageRoutes()
	s.remoteRoutes()
	s.storageRoutes()
	health := func(w http.ResponseWriter, r *http.Request) {
		if s.store.isPG() && s.store.pg.lockLost.Load() {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{
				"status":       "unhealthy",
				"reason":       "control_plane_lock_lost",
				"product":      "ai-builder-agent-platform",
				"version":      "1",
				"buildVersion": BuildVersion,
				"channel":      BuildChannel,
			})
			return
		}
		payload := map[string]any{
			"status":       "ok",
			"product":      "ai-builder-agent-platform",
			"version":      "1",
			"buildVersion": BuildVersion,
			"channel":      BuildChannel,
		}
		if BuildCommit != "" {
			payload["commit"] = BuildCommit
		}
		if BuildTime != "" {
			payload["buildTime"] = BuildTime
		}
		writeJSON(w, 200, payload)
	}
	s.mux.HandleFunc("GET /healthz", health)
	s.mux.HandleFunc("GET /api/v1/healthz", health)
	s.route("GET /api/v1/system-settings", "admin", false, s.getSystemSettings)
	s.route("PUT /api/v1/system-settings", "admin", true, s.putSystemSettings)
	s.route("POST /api/v1/machines/{id}/update", "admin", true, s.updateNode)
	s.route("POST /api/v1/machines/update-batch", "admin", true, s.updateNodes)
	s.route("GET /api/v1/machines", "admin", false, s.listMachines)
	s.route("POST /api/v1/machines/{id}/metadata", "admin", true, s.updateMachineMetadata)
	s.route("POST /api/v1/machines/{id}/settings", "admin", true, s.updateMachineSettings)
	s.route("GET /api/v1/machine-settings/operations/{id}", "admin", false, s.getMachineSettings)
	s.route("POST /api/v1/enrollment-tokens", "admin", true, s.issueEnrollment)
	s.route("POST /api/v1/machines/enroll", "enrollment", true, s.enroll)
	s.route("POST /api/v1/machines/{id}/heartbeat", "node", true, s.heartbeat)
	s.route("POST /api/v1/machines/{id}/revoke", "admin", true, s.revoke)
	s.route("GET /api/v1/machines/{id}/commands", "node", false, s.commands)
	s.route("POST /api/v1/machines/{id}/commands/{commandId}/result", "node", true, s.result)
	s.mux.HandleFunc("GET /api/v1/stream", s.handleRealtimeStreamWS)
	s.route("GET /api/v1/sessions", "admin", false, s.listSessions)
	s.route("POST /api/v1/sessions", "admin", true, s.openSession)
	s.route("GET /api/v1/sessions/{id}", "admin", false, s.getSession)
	s.route("GET /api/v1/sessions/{id}/summary", "admin", false, s.getSession)
	s.route("POST /api/v1/sessions/{id}/messages", "admin", true, s.message)
	s.route("POST /api/v1/sessions/{id}/interrupt", "admin", true, s.interrupt)
	s.route("POST /api/v1/sessions/{id}/permissions", "admin", true, s.permission)
	s.route("POST /api/v1/sessions/{id}/auto-approve", "admin", true, s.setSessionAutoApprove)
	s.route("POST /api/v1/sessions/{id}/close", "admin", true, s.closeSession)
	s.route("POST /api/v1/sessions/{id}/archive", "admin", true, s.archiveSession)
	s.route("POST /api/v1/sessions/{id}/unarchive", "admin", true, s.unarchiveSession)
	s.route("DELETE /api/v1/sessions/{id}", "admin", true, s.deleteSession)
	s.route("POST /api/v1/sessions/archived/purge", "admin", true, s.purgeArchivedSessions)
	s.route("GET /api/v1/sessions/{id}/events", "admin", false, s.events)
	s.route("POST /api/v1/machines/{id}/sessions/{sessionId}/events", "node", true, s.appendEvents)
	s.route(catalogObservationRoute, "node", true, s.receiveCatalogObservation)
	s.mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { writeError(w, missing()) })
}

const removeProjectMemberRoute = "POST /api/v1/projects/{id}/members/{userId}/remove"

func (s *Server) cleanupRemovedProjectMember(r *http.Request) error {
	st := &s.store.state
	project, user := r.PathValue("id"), r.PathValue("userId")
	if projectRole(st, user, project) != "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 10*time.Second)
	defer cancel()
	var machines []string
	for id, machine := range st.Machines {
		if machine.Machine.OwnerID == user {
			machines = append(machines, id)
		}
	}
	s.store.mu.Unlock()
	defer s.store.mu.Lock()
	scriptErr := s.suspendMemberScripts(ctx, project, user, machines)
	messageErr := s.suspendMemberSubscriptions(ctx, project, user)
	if scriptErr != nil {
		return scriptDBError(scriptErr)
	}
	return messageDBError(messageErr)
}

func (s *Server) route(pattern, role string, mutates bool, fn endpoint) {
	s.mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		var raw []byte
		if mutates {
			if ct := r.Header.Get("Content-Type"); ct != "" && !strings.HasPrefix(strings.ToLower(ct), "application/json") {
				writeError(w, problem(415, "UNSUPPORTED_MEDIA_TYPE", "Send a JSON request body."))
				return
			}
			var err error
			raw, err = io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
			if err != nil {
				var large *http.MaxBytesError
				if errors.As(err, &large) {
					writeError(w, problem(413, "BODY_TOO_LARGE", "Request body exceeds 1 MiB."))
				} else {
					writeError(w, invalid("Unable to read JSON request body."))
				}
				return
			}
		}
		if mutates && s.messages != nil && (pattern == "POST /api/v1/machines/{id}/sessions/{sessionId}/events" || pattern == "POST /api/v1/machines/{id}/heartbeat") {
			// Run only after state and authorization locks have been released.
			defer func() {
				if !s.messages.outboxDirty.Load() {
					return
				}
				if err := s.flushEventInboxes(r.Context()); err != nil {
					s.messages.signalOutbox()
				}
			}()
		}
		if mutates && changesAuthorization(pattern) {
			s.authFence.Lock()
			defer s.authFence.Unlock()
		}
		if s.messages != nil && strings.HasPrefix(pattern[strings.IndexByte(pattern, ' ')+1:], "/api/v1/resident-agents") {
			if pattern == "GET /api/v1/resident-agents" {
				s.authFence.RLock()
				defer s.authFence.RUnlock()
			}
			if err := s.prepareResidentDutyRequest(r, pattern, raw); err != nil {
				writeError(w, messageDBError(err))
				return
			}
		}
		s.store.mu.Lock()
		locked := true
		defer func() {
			if locked {
				s.store.mu.Unlock()
			}
		}()
		if err := s.authorize(&s.store.state, r, role); err != nil {
			writeError(w, err)
			return
		}
		if role == "runtime" {
			if err := s.authorizeRuntimeRequest(&s.store.state, r); err != nil {
				writeError(w, err)
				return
			}
		}
		if role == "admin" {
			if err := s.authorizeUserRequest(&s.store.state, r, raw, pattern); err != nil {
				writeError(w, err)
				return
			}
		}
		if pattern == "POST /api/v1/machines/{id}/heartbeat" && !s.hasConfigurationSync(&s.store.state, r.PathValue("id")) && !hasPendingPoolSwitch(&s.store.state, r.PathValue("id")) {
			fast, err := s.refreshUnchangedHeartbeat(&s.store.state, r, raw)
			if err != nil {
				writeError(w, err)
				return
			}
			if fast {
				writeJSON(w, 200, map[string]bool{"ok": true})
				return
			}
		}
		key := r.Header.Get("Idempotency-Key")
		replayKey := ""
		requestHash := ""
		if (role == "admin" || role == "runtime") && mutates {
			if !validUUID(key) {
				writeError(w, invalid("Idempotency-Key must be a stable UUID; reuse it when retrying this request."))
				return
			}
			requestHash = digest(append([]byte(r.Method+" "+workspaceRequestPath(r, pattern)+"\n"), raw...))
			replayKey = actor(r).UserID + ":" + key
			if runtimeSource(&s.store.state, r) != nil {
				replayKey = actor(r).UserID + ":" + digest([]byte(r.Header.Get("Authorization") + ":" + key))[:32]
			}
			old, ok := s.store.state.Replays[replayKey]
			if !ok && runtimeSource(&s.store.state, r) == nil {
				legacy, exists := s.store.state.Replays[key]
				if exists && legacy.OwnerID == actor(r).UserID {
					old = legacy
					ok = true
				}
			}
			if ok && old.OwnerID == actor(r).UserID {
				if old.RequestHash != requestHash {
					writeError(w, problem(409, "IDEMPOTENCY_CONFLICT", "This Idempotency-Key was already used for another request."))
					return
				}
				response, err := s.store.unseal(old.Response)
				if err != nil {
					writeError(w, problem(500, "REPLAY_UNAVAILABLE", "Saved response cannot be decrypted; preserve the original admin token for retries."))
					return
				}
				if pattern == removeProjectMemberRoute {
					if err := s.cleanupRemovedProjectMember(r); err != nil {
						writeError(w, err)
						return
					}
				}
				if old.Status == 202 && workspaceTicketRoute(pattern) {
					var ticket workspaceTicket
					if err := json.Unmarshal(response, &ticket); err != nil {
						writeError(w, err)
						return
					}
					locked = false
					s.store.mu.Unlock()
					s.finishWorkspaceHTTP(w, r, ticket)
					return
				}
				if s.messages != nil && (pattern == "POST /api/v1/resident-agents" || pattern == "PATCH /api/v1/resident-agents/{id}" || pattern == "POST /api/v1/resident-agents/{id}/delete") {
					locked = false
					s.store.mu.Unlock()
					if err := s.flushResidentMessageChanges(r.Context()); err != nil {
						writeError(w, messageDBError(err))
						return
					}
				}
				w.WriteHeader(old.Status)
				_, _ = w.Write(response)
				return
			}
		}
		current := &s.store.state
		var next state
		if mutates {
			var err error
			next, err = cloneState(s.store.state)
			if err != nil {
				writeError(w, err)
				return
			}
			current = &next
		}
		status, response, err := fn(current, r, raw)
		if err != nil {
			writeError(w, err)
			return
		}
		if mutates && pattern != catalogObservationRoute {
			s.advanceWorkspaceCommands(current)
			if err := s.advanceClusterSessions(current); err != nil {
				writeError(w, err)
				return
			}
			if err := s.advanceWaitingPoolSwitches(current); err != nil {
				writeError(w, err)
				return
			}
			if err := s.deliverSessionWatches(current); err != nil {
				writeError(w, err)
				return
			}
		}
		encoded, err := json.Marshal(response)
		if err != nil {
			writeError(w, err)
			return
		}
		if mutates {
			if role == "admin" || role == "runtime" {
				if len(next.Replays) >= 100000 {
					writeError(w, errStateLimit)
					return
				}
				sealed, err := s.store.seal(encoded)
				if err != nil {
					writeError(w, err)
					return
				}
				next.Replays[replayKey] = replay{OwnerID: actor(r).UserID, RequestHash: requestHash, Status: status, Response: sealed}
			}
			var previousMachine Machine
			if pattern == "POST /api/v1/machines/{id}/heartbeat" {
				previousMachine = s.store.state.Machines[r.PathValue("id")].Machine
			}
			if s.store.isPG() {
				if err := s.store.savePG(next); err != nil {
					slog.Error("persist controller transaction", "error", err)
					writeError(w, err)
					return
				}
			} else {
				limit := maxStateBytes
				if !usesControlReserve(pattern, raw) {
					limit = 60 << 20
				}
				candidate, err := json.Marshal(next)
				if err != nil {
					writeError(w, err)
					return
				}
				if len(candidate) > limit {
					writeError(w, errStateLimit)
					return
				}
				if (pattern == "POST /api/v1/machines/{id}/sessions/{sessionId}/events" || pattern == catalogObservationRoute) && reflect.DeepEqual(next, s.store.state) {
					w.WriteHeader(status)
					_, _ = w.Write(encoded)
					return
				}
				if err := s.store.saveFile(next, candidate); err != nil {
					slog.Error("persist controller transaction", "error", err)
					writeError(w, err)
					return
				}
			}
			if previousMachine.ID != "" && s.store.state.Machines[previousMachine.ID].HiddenClusterID == "" {
				s.machineRecovered(previousMachine, s.store.state.Machines[previousMachine.ID].Machine)
			}
			s.storage.broker.prune(&s.store.state)
			if pattern == "DELETE /api/v1/sessions/{id}" || pattern == "POST /api/v1/sessions/archived/purge" {
				s.pruneSessionPresence(&s.store.state)
			}
			s.notifyRuntimeChanged()
			s.notifyDevicePermissions()
			if pattern == "POST /api/v1/machines/{id}/commands/{commandId}/result" {
				s.notifyWorkspaceProbe(&s.store.state, r, raw)
				s.notifyGitDiff(&s.store.state, r, raw)
				s.notifyWorktreeCleanup(&s.store.state, r)
			}
			if changesAuthorization(pattern) {
				s.authGeneration.Add(1)
			}
			if pattern == removeProjectMemberRoute {
				if err := s.cleanupRemovedProjectMember(r); err != nil {
					writeError(w, err)
					return
				}
			}
		}
		if mutates && s.messages != nil && (pattern == "POST /api/v1/resident-agents" || pattern == "PATCH /api/v1/resident-agents/{id}" || pattern == "POST /api/v1/resident-agents/{id}/delete") {
			locked = false
			s.store.mu.Unlock()
			if err := s.flushResidentMessageChanges(r.Context()); err != nil {
				writeError(w, messageDBError(err))
				return
			}
		}
		if ticket, ok := response.(workspaceTicket); ok {
			locked = false
			s.store.mu.Unlock()
			s.finishWorkspaceHTTP(w, r, ticket)
			return
		}
		w.WriteHeader(status)
		_, _ = w.Write(encoded)
	})
}

func (s *Server) authorize(st *state, r *http.Request, role string) error {
	if role == "public-share" {
		return s.browserRequest(r, true)
	}
	if role == "admin" && strings.HasSuffix(r.URL.Path, "/auto-approve") && runtimeSource(st, r) != nil {
		return problem(403, "HUMAN_APPROVAL_REQUIRED", "跳过审批设置需要人工确认。")
	}
	if role == "runtime" && r.URL.Path == "/api/v1/runtime/status" && strings.HasPrefix(r.Header.Get("Authorization"), "Bearer "+scriptTokenPrefix) {
		run, err := s.activeScriptIdentity(r.Context(), st, strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), "")
		if err != nil {
			return err
		}
		*r = *r.WithContext(context.WithValue(r.Context(), scriptRuntimeContextKey{}, run))
		withActor(r, principal{UserID: run.TriggeredByUser})
		return nil
	}
	if role == "runtime" && strings.HasPrefix(r.Header.Get("Authorization"), "Bearer asess_") {
		source, err := runtimeSession(st, strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
		if err != nil {
			return err
		}
		withActor(r, principal{UserID: source.Session.OwnerID})
		return nil
	}
	if role == "admin" || role == "runtime" {
		p, err := s.authenticate(st, r)
		if err != nil {
			return err
		}
		withActor(r, p)
		return nil
	}
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "Bearer ") || len(auth) > 4096 {
		return problem(401, "UNAUTHORIZED", "A valid Bearer credential is required.")
	}
	token := strings.TrimPrefix(auth, "Bearer ")
	hash := digest([]byte(token))
	if role == "enrollment" {
		return nil
	} // Exchange validates the one-time credential inside the same transaction.
	if !safeID(r.PathValue("id")) {
		return missing()
	}
	m := st.Machines[r.PathValue("id")]
	if m == nil || subtle.ConstantTimeCompare([]byte(hash), []byte(m.TokenHash)) != 1 {
		return problem(403, "NODE_FORBIDDEN", "This credential cannot access that machine.")
	}
	if m.Machine.Revoked {
		return problem(403, "NODE_REVOKED", "This machine has been revoked; enroll it again with owner authorization.")
	}
	return nil
}

func decodeBody(raw []byte, target any) error {
	if err := strictDecode(raw, target); err != nil {
		return invalid("Invalid JSON body: " + err.Error())
	}
	return nil
}

type jsonResponseWriter struct {
	http.ResponseWriter
	gzip bool
}

func (w *jsonResponseWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *jsonResponseWriter) Flush() { _ = w.FlushError() }

func (w *jsonResponseWriter) FlushError() error {
	return http.NewResponseController(w.ResponseWriter).Flush()
}

func (w *jsonResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return http.NewResponseController(w.ResponseWriter).Hijack()
}

func acceptsGzip(values []string) bool {
	for _, value := range values {
		for _, encoding := range strings.Split(value, ",") {
			name, params, _ := strings.Cut(encoding, ";")
			if !strings.EqualFold(strings.TrimSpace(name), "gzip") {
				continue
			}
			if params == "" {
				return true
			}
			key, value, _ := strings.Cut(strings.TrimSpace(params), "=")
			quality, err := strconv.ParseFloat(strings.TrimSpace(value), 64)
			return strings.EqualFold(strings.TrimSpace(key), "q") && err == nil && quality > 0 && quality <= 1
		}
	}
	return false
}

var jsonGzipWriters = sync.Pool{New: func() any {
	w, _ := gzip.NewWriterLevel(io.Discard, gzip.BestSpeed)
	return w
}}

func writeJSON(w http.ResponseWriter, status int, value any) {
	data, err := json.Marshal(value)
	if err != nil {
		writeError(w, err)
		return
	}
	header := w.Header()
	if header.Get("Content-Type") == "" {
		header.Set("Content-Type", "application/json; charset=utf-8")
	}
	mediaType, _, _ := strings.Cut(header.Get("Content-Type"), ";")
	if response, ok := w.(*jsonResponseWriter); ok && len(data) >= 1024 && mediaType == "application/json" && header.Get("Content-Encoding") == "" {
		header.Add("Vary", "Accept-Encoding")
		if response.gzip {
			header.Set("Content-Encoding", "gzip")
			header.Del("Content-Length")
			w.WriteHeader(status)
			zw := jsonGzipWriters.Get().(*gzip.Writer)
			zw.Reset(w)
			_, _ = zw.Write(data)
			_ = zw.Close()
			zw.Reset(io.Discard)
			jsonGzipWriters.Put(zw)
			return
		}
	}
	w.WriteHeader(status)
	_, _ = w.Write(data)
}
func writeError(w http.ResponseWriter, err error) {
	e := &apiError{status: 500, code: "INTERNAL_ERROR", message: "The controller could not complete the request; check its local diagnostics."}
	var declared *apiError
	if errors.As(err, &declared) {
		e = declared
	} else if errors.Is(err, errStateLimit) {
		e = &apiError{status: 507, code: "STATE_CAPACITY", message: errStateLimit.Error()}
	}
	failure := map[string]any{"code": e.code, "message": e.message}
	for k, v := range e.details {
		failure[k] = v
	}
	writeJSON(w, e.status, map[string]any{"error": failure})
}

func machineOnline(m Machine, now time.Time) bool {
	return !m.Revoked && !m.LastSeen.After(now.Add(time.Second)) && now.Sub(m.LastSeen) <= 30*time.Second
}
func sortedKeys[T any](values map[string]T) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

// changesAuthorization reports transactions that can alter a user's live project
// roles, which memory authorization snapshots depend on.
func changesAuthorization(pattern string) bool {
	if strings.Contains(pattern, "/sessions") || strings.Contains(pattern, "/heartbeat") || strings.Contains(pattern, "/archive") || strings.Contains(pattern, "/revoke") {
		return true
	}
	switch pattern {
	case "POST /api/v1/resident-agents", "PATCH /api/v1/resident-agents/{id}", "POST /api/v1/resident-agents/{id}/delete", "POST /api/v1/resident-agents/{id}/ensure-session", "POST /api/v1/resident-agents/{id}/rollover", "PATCH /api/v1/projects/{id}", "PATCH /api/v1/projects/{id}/members/{userId}", "POST /api/v1/projects", "POST /api/v1/projects/{id}/members/{userId}/remove", "POST /api/v1/invitations/accept":
		return true
	}
	return false
}

// Ordinary history stops before the hard file ceiling so that interruption,
// revocation, command acknowledgements and terminal status can still be stored.
func usesControlReserve(pattern string, raw []byte) bool {
	switch pattern {
	case "POST /api/v1/projects/{id}/members/{userId}/remove", "POST /api/v1/sessions/{id}/interrupt", "POST /api/v1/sessions/{id}/close", "POST /api/v1/sessions/{id}/archive", "POST /api/v1/sessions/{id}/unarchive", "DELETE /api/v1/sessions/{id}", "POST /api/v1/sessions/archived/purge", "POST /api/v1/sessions/{id}/permissions", "POST /api/v1/sessions/{id}/auto-approve", "POST /api/v1/machines/{id}/revoke", "POST /api/v1/machines/{id}/heartbeat", "POST /api/v1/machines/{id}/commands/{commandId}/result":
		return true
	case "POST /api/v1/machines/{id}/sessions/{sessionId}/events":
		if len(raw) > 32768 {
			return false
		}
		var input struct {
			Events []IncomingEvent `json:"events"`
		}
		if strictDecode(raw, &input) != nil {
			return false
		}
		for _, event := range input.Events {
			switch event.Type {
			case "status", "permission_resolved", "error", "notice", "native_session", "capabilities":
			default:
				return false
			}
		}
		return true
	}
	return false
}
