package agentplatform

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// Resource bytes are already copied/decrypted before response output. A slow
// downloader must not hold either the resource or session-control transaction lock.
type resourceResponseWriter struct {
	http.ResponseWriter
	release func()
}

func (w *resourceResponseWriter) WriteHeader(status int) {
	w.release()
	w.ResponseWriter.WriteHeader(status)
}
func (w *resourceResponseWriter) Write(value []byte) (int, error) {
	w.release()
	return w.ResponseWriter.Write(value)
}

func (s *Server) resourceRoutes() {
	s.cloudSkillRoutes()
	s.mux.HandleFunc("GET /api/v1/preferences/model-pins", s.personalResourceHandler)
	s.mux.HandleFunc("POST /api/v1/preferences/model-pins", s.personalResourceHandler)
	for _, category := range []string{"assets", "configurations", "device-resources", "credentials", "subscription-accounts"} {
		for _, method := range []string{"GET", "POST"} {
			s.mux.HandleFunc(method+" /api/v1/"+category, s.personalResourceHandler)
			s.mux.HandleFunc(method+" /api/v1/"+category+"/{id}", s.personalResourceHandler)
		}
		s.mux.HandleFunc("POST /api/v1/"+category+"/{id}/delete", s.personalResourceHandler)
	}
	s.mux.HandleFunc("GET /api/v1/assets/{id}/content", s.personalResourceHandler)
	s.mux.HandleFunc("GET /api/v1/configurations/{id}/export", s.personalResourceHandler)
	s.mux.HandleFunc("POST /api/v1/credentials/{id}/reveal", s.personalResourceHandler)
	s.mux.HandleFunc("POST /api/v1/subscription-accounts/{id}/refresh-quota", s.refreshSubscriptionAccountQuotaHandler)
}

func (s *Server) personalPrincipal(r *http.Request) (principal, error) {
	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	p, err := s.authenticate(&s.store.state, r)
	if err != nil {
		return p, err
	}
	if p.Legacy || p.CookieToken == "" {
		return p, problem(403, "ACCOUNT_REQUIRED", "Sign in with a personal account to manage private assets and configurations.")
	}
	withActor(r, p)
	return p, nil
}

func (s *Server) personalResourceHandler(w http.ResponseWriter, r *http.Request) {
	assets := strings.HasPrefix(r.URL.Path, "/api/v1/assets")
	var p principal
	var err error
	if !assets {
		p, err = s.personalPrincipal(r)
		if err != nil {
			writeError(w, err)
			return
		}
	}
	id := r.PathValue("id")
	inventoryKind := inventoryPathKind(r.URL.Path)
	reveal := inventoryKind == "credential" && strings.HasSuffix(r.URL.Path, "/reveal")
	preferences := r.URL.Path == "/api/v1/preferences/model-pins"
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		writeError(w, invalid("Malformed resource query."))
		return
	}
	var projectID string
	if assets && r.Method == "GET" && id == "" && len(query) == 1 && len(query["projectId"]) == 1 {
		projectID = query.Get("projectId")
	} else if len(query) > 0 && !(assets && r.Method == "GET" && strings.HasSuffix(r.URL.Path, "/content") && len(query) == 1 && len(query["preview"]) == 1 && query.Get("preview") == "1") {
		writeError(w, invalid("Unsupported personal resource query."))
		return
	}
	var raw []byte
	if r.Method == "POST" {
		mediaType, _, parseErr := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if parseErr != nil || mediaType != "application/json" {
			writeError(w, problem(415, "UNSUPPORTED_MEDIA_TYPE", "Send an application/json request body."))
			return
		}
		if !validUUID(r.Header.Get("Idempotency-Key")) {
			writeError(w, invalid("Idempotency-Key must be a stable UUID."))
			return
		}
		select {
		case s.resources.readSlots <- struct{}{}:
			defer func() { <-s.resources.readSlots }()
		default:
			writeError(w, problem(429, "RESOURCE_BUSY", "Other personal-resource writes are in progress; retry this request with the same key."))
			return
		}
		limit := s.resources.limits.MaxConfigurationBytes*6 + 8192
		if preferences {
			limit = 1 << 20
		}
		if assets && r.PathValue("id") == "" {
			limit = ((s.resources.limits.MaxAssetBytes+2)/3)*4 + 8192
		}
		raw, err = io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
		if err != nil {
			var tooLarge *http.MaxBytesError
			if errors.As(err, &tooLarge) {
				writeError(w, problem(413, "RESOURCE_TOO_LARGE", "The resource request exceeds the configured size limit."))
			} else {
				writeError(w, invalid("Unable to read the resource request."))
			}
			return
		}
	}
	if r.Method == "GET" && r.PathValue("id") == "" && !assets && inventoryKind == "" && !preferences {
		if err := s.ensureBuiltinMemoryToken(p.UserID); err != nil {
			writeError(w, err)
			return
		}
	}
	configurationWrite := !assets && (inventoryKind == "" || inventoryKind == "subscription_account") && r.Method == "POST" && r.PathValue("id") != ""
	releaseControl := func() {}
	var access assetAccess
	var upload assetUpload
	if assets {
		s.store.mu.Lock()
		releaseControl = sync.OnceFunc(s.store.mu.Unlock)
		defer releaseControl()
		access, err = s.authorizeAssets(&s.store.state, r)
		if err != nil {
			writeError(w, err)
			return
		}
		p.UserID = access.userID
		if r.Method == "POST" && id == "" {
			if err := decodeBody(raw, &upload); err != nil {
				writeError(w, err)
				return
			}
			if err := access.authorizeScope(&s.store.state, upload.ProjectID, true); err != nil {
				writeError(w, err)
				return
			}
			// Provenance is ownership evidence; bytes always come from the request.
			if upload.SessionID != "" {
				record := s.store.state.Sessions[upload.SessionID]
				if !safeID(upload.SessionID) || record == nil || !s.canReadSession(&s.store.state, p.UserID, record.Session) ||
					(access.session != nil && record != access.session) {
					writeError(w, missing())
					return
				}
			}
		}
	}
	if configurationWrite {
		// Keep the checked revision stable while a device apply is pending. Never
		// wait for a slow download while holding the session-control store lock.
		s.store.mu.Lock()
		if !s.resources.mu.TryLock() {
			s.store.mu.Unlock()
			writeError(w, problem(429, "RESOURCE_BUSY", "Personal storage is busy; retry with the same key."))
			return
		}
		releaseControl = sync.OnceFunc(s.store.mu.Unlock)
	} else {
		s.resources.mu.Lock()
	}
	releaseResources := sync.OnceFunc(s.resources.mu.Unlock)
	release := func() { releaseResources(); releaseControl() }
	defer release()
	w = &resourceResponseWriter{ResponseWriter: w, release: release}
	if r.Method == "GET" {
		if inventoryKind != "" {
			s.readInventoryResource(w, r, p.UserID, inventoryKind)
			return
		}
		if preferences {
			value, ok := s.resources.state.ModelPins[p.UserID]
			if !ok {
				value = modelPinPreferences{ModelPins: map[string][]string{}}
			}
			writeJSON(w, 200, map[string]any{"preferences": value})
			return
		}
		if assets {
			if id == "" {
				err = access.authorizeScope(&s.store.state, projectID, false)
			} else {
				err = access.authorizeRecord(&s.store.state, s.resources.state.Records[id], false)
			}
			if err != nil {
				writeError(w, err)
				return
			}
		}
		s.readPersonalResource(w, r, p.UserID, assets, projectID)
		return
	}
	if reveal {
		// Reveals are authenticated reads, never mutation receipts: persisting a
		// replay response here would put the plaintext credential in the manifest.
		s.revealCredential(w, r, raw, p.UserID)
		return
	}
	key := p.UserID + ":" + access.credentialKey + r.Header.Get("Idempotency-Key")
	hash := sha256.New()
	_, _ = io.WriteString(hash, r.Method+" "+r.URL.Path+"\n")
	_, _ = hash.Write(raw)
	requestHash := hex.EncodeToString(hash.Sum(nil))
	record := s.resources.state.Records[id]
	if replay, ok := s.resources.state.Replays[key]; ok && s.now().Before(replay.Expires) {
		if replay.Hash != requestHash {
			writeError(w, problem(409, "IDEMPOTENCY_CONFLICT", "This key was used for a different personal-resource request."))
			return
		}
		if assets && id != "" {
			// Delete receipts retain the project's authorization and uploader.
			// Receipts created before project files belong to the acting owner.
			ownerID := replay.AssetOwnerID
			if ownerID == "" {
				ownerID = p.UserID
			}
			target := personalResource{ID: id, Kind: "asset", ProjectID: replay.ProjectID, OwnerID: ownerID}
			if err := access.authorizeRecord(&s.store.state, target, true); err != nil {
				writeError(w, err)
				return
			}
		}
		if inventoryKind == "subscription_account" && strings.HasSuffix(r.URL.Path, "/delete") {
			if err := s.cleanupDeletedAccountBindings(r.PathValue("id")); err != nil {
				writeError(w, err)
				return
			}
		}
		w.WriteHeader(replay.Status)
		_, _ = w.Write(replay.Body)
		return
	}
	if assets && id != "" {
		if err := access.authorizeRecord(&s.store.state, record, true); err != nil {
			writeError(w, err)
			return
		}
	}
	if configurationWrite {
		for _, op := range s.store.state.ResourceSync {
			if op.Operation.ResourceID == r.PathValue("id") && op.Operation.Action == "apply" && op.Operation.Status == "pending" && s.now().Before(op.Operation.ExpiresAt) {
				writeError(w, conflict("This configuration has a pending device apply; wait for its result before changing or deleting it."))
				return
			}
		}
	}
	next := cloneAccountResources(s.resources.state)
	next.Replays = map[string]resourceReplay{}
	next.SeededIntegrations = cloneSeededIntegrations(s.resources.state.SeededIntegrations)
	next.ConfigVariables = cloneConfigVariables(s.resources.state.ConfigVariables)
	next.ModelPins = make(map[string]modelPinPreferences, len(s.resources.state.ModelPins)+1)
	for owner, pins := range s.resources.state.ModelPins {
		next.ModelPins[owner] = pins
	}
	for id, replay := range s.resources.state.Replays {
		if s.now().Before(replay.Expires) {
			next.Replays[id] = replay
		}
	}
	if len(next.Replays) >= maximumResourceReplays {
		writeError(w, problem(507, "RESOURCE_QUOTA", "Personal-resource request history is full; wait for expired retry records or contact the administrator."))
		return
	}
	var status int
	var response any
	var newBlob, retiredBlob string
	if preferences {
		status, response, newBlob, retiredBlob, err = s.mutateModelPins(&next, raw, p.UserID)
	} else if inventoryKind != "" {
		status, response, newBlob, retiredBlob, err = s.mutateInventoryResource(&next, r, raw, p.UserID, inventoryKind)
	} else {
		status, response, newBlob, retiredBlob, err = s.mutatePersonalResource(&next, r, raw, p.UserID, assets, upload)
	}
	if err != nil {
		s.resources.removeUnreferenced(newBlob)
		writeError(w, err)
		return
	}
	encoded, err := json.Marshal(response)
	if err != nil {
		s.resources.removeUnreferenced(newBlob)
		writeError(w, err)
		return
	}
	replay := resourceReplay{OwnerID: p.UserID, Hash: requestHash, Status: status, Body: encoded, Expires: s.now().UTC().Add(7 * 24 * time.Hour)}
	if assets && id != "" && record.ProjectID != "" {
		replay.ProjectID, replay.AssetOwnerID = record.ProjectID, record.OwnerID
	}
	next.Replays[key] = replay
	if err := s.resources.save(next); err != nil {
		s.resources.removeUnreferenced(newBlob)
		slog.Error("persist personal resources", "error", err)
		writeError(w, err)
		return
	}
	s.resources.removeUnreferenced(retiredBlob)
	if access.session != nil {
		switch {
		case id == "":
			asset := response.(map[string]any)["asset"].(map[string]any)
			meta := map[string]any{"size": asset["size"], "mediaType": asset["mediaType"], "previewable": asset["previewable"]}
			s.emitSessionResourceActivity(access.session, sessionResourceActivity{"file", "uploaded", asset["id"].(string), upload.Name, sessionResourceScope(upload.ProjectID), upload.ProjectID, meta})
		case strings.HasSuffix(r.URL.Path, "/delete"):
			s.emitSessionResourceActivity(access.session, sessionResourceActivity{"file", "deleted", record.ID, record.Name, sessionResourceScope(record.ProjectID), record.ProjectID, nil})
		}
	}
	if inventoryKind == "subscription_account" && strings.HasSuffix(r.URL.Path, "/delete") {
		if err := s.cleanupDeletedAccountBindings(r.PathValue("id")); err != nil {
			writeError(w, err)
			return
		}
	}
	s.remote.invalidate()
	w.WriteHeader(status)
	_, _ = w.Write(encoded)
}

func (s *Server) mutateModelPins(next *resourceState, raw []byte, owner string) (int, any, string, string, error) {
	var input struct {
		ExpectedVersion int                 `json:"expectedVersion"`
		ModelPins       map[string][]string `json:"modelPins"`
	}
	if err := decodeBody(raw, &input); err != nil {
		return 0, nil, "", "", err
	}
	if input.ModelPins == nil {
		return 0, nil, "", "", invalid("modelPins must be an object, including when empty.")
	}
	previous := next.ModelPins[owner]
	if input.ExpectedVersion != previous.Version {
		return 0, nil, "", "", problem(409, "RESOURCE_CHANGED", "Model pins changed in another client; reload preferences before applying your change.")
	}
	now := s.now().UTC()
	pins := modelPinPreferences{Version: previous.Version + 1, ModelPins: input.ModelPins, UpdatedAt: &now}
	if err := validateModelPins(pins); err != nil {
		return 0, nil, "", "", err
	}
	next.ModelPins[owner] = pins
	return 200, map[string]any{"preferences": pins}, "", "", nil
}

func (s *Server) readPersonalResource(w http.ResponseWriter, r *http.Request, owner string, assets bool, projectID string) {
	id := r.PathValue("id")
	if id == "" {
		items := []personalResource{}
		for _, record := range s.resources.state.Records {
			if matchesResourceClass(record.Kind, assets) && record.ProjectID == projectID && (projectID != "" || record.OwnerID == owner) {
				items = append(items, record)
			}
		}
		sort.Slice(items, func(i, j int) bool {
			if items[i].UpdatedAt.Equal(items[j].UpdatedAt) {
				return items[i].ID < items[j].ID
			}
			return items[i].UpdatedAt.After(items[j].UpdatedAt)
		})
		result := make([]map[string]any, 0, len(items))
		for _, record := range items {
			result = append(result, resourceDTO(record, nil))
		}
		key := "configurations"
		if assets {
			key = "assets"
		}
		writeJSON(w, 200, map[string]any{key: result, "limits": s.resources.limits})
		return
	}
	record, ok := s.resources.state.Records[id]
	if !safeID(id) || !ok || !matchesResourceClass(record.Kind, assets) || !assets && record.OwnerID != owner {
		writeError(w, missing())
		return
	}
	if assets && !strings.HasSuffix(r.URL.Path, "/content") {
		writeJSON(w, 200, map[string]any{"asset": resourceDTO(record, nil)})
		return
	}
	content, err := s.resources.readBlob(record)
	if err != nil {
		slog.Error("read authenticated personal resource", "error", err)
		writeError(w, problem(500, "RESOURCE_CONTENT_UNAVAILABLE", "Resource content is unavailable; restore the original owner secret and a matching private backup."))
		return
	}
	if !assets && !strings.HasSuffix(r.URL.Path, "/export") {
		text := string(content)
		if record.SkillBundle {
			md, mdErr := extractSkillPrimaryMarkdownFromBlob(record, content)
			if mdErr != nil {
				writeError(w, problem(500, "RESOURCE_CONTENT_UNAVAILABLE", "Skill entry SKILL.md is unavailable."))
				return
			}
			text = md
		}
		writeJSON(w, 200, map[string]any{"configuration": resourceDTO(record, &text)})
		return
	}
	disposition, filename := "attachment", record.Name
	if assets && r.URL.Query().Get("preview") == "1" {
		if !previewable(record.MediaType) {
			writeError(w, problem(415, "PREVIEW_UNSUPPORTED", "Only detected PNG, JPEG, GIF and WebP images support inline preview; download this file instead."))
			return
		}
		disposition = "inline"
		w.Header().Set("Content-Type", record.MediaType)
	} else {
		w.Header().Set("Content-Type", "application/octet-stream")
	}
	if !assets {
		filename = record.Filename
	}
	w.Header().Set("Content-Disposition", mime.FormatMediaType(disposition, map[string]string{"filename": filename}))
	w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
	w.Header().Set("Content-Length", fmt.Sprint(len(content)))
	w.WriteHeader(200)
	_, _ = w.Write(content)
}

func validConfigurationKind(kind string) bool {
	return kind == "skill" || kind == "text" || kind == "json"
}

func matchesResourceClass(kind string, assets bool) bool {
	if assets {
		return kind == "asset"
	}
	return validConfigurationKind(kind)
}

func validateConfiguration(record personalResource, content string, max int64) error {
	if !label(record.Name, 128) || !resourceFilename(record.Filename) || !validConfigurationKind(record.Kind) || !validConfigurationCategory(configurationCategory(record), record.Kind) || !validConfigurationIntegration(record) {
		return invalid("Use a configuration name, supported kind and a filename without paths or control characters.")
	}
	if !utf8.ValidString(content) || strings.ContainsRune(content, 0) {
		return invalid("Configuration content must be UTF-8 text without NUL characters.")
	}
	if int64(len(content)) > max {
		return problem(413, "RESOURCE_TOO_LARGE", "Configuration content exceeds the configured byte limit.")
	}
	if record.Kind == "skill" && (!strings.HasSuffix(strings.ToLower(record.Filename), ".md") || strings.TrimSpace(content) == "") {
		return invalid("Skills require a nonempty Markdown file ending in .md.")
	}
	if record.Kind == "json" && (!strings.HasSuffix(strings.ToLower(record.Filename), ".json") || !json.Valid([]byte(content))) {
		return invalid("JSON configurations require a .json filename and valid JSON content.")
	}
	return nil
}

func (s *Server) checkResourceQuota(next resourceState, candidate personalResource) error {
	var bytes int64
	assets, configurations := 0, 0
	profiles := map[string]int{}
	for id, record := range next.Records {
		if id == candidate.ID || record.OwnerID != candidate.OwnerID {
			continue
		}
		bytes += record.Size
		if record.Kind == "asset" {
			assets++
		} else if validConfigurationKind(record.Kind) {
			configurations++
		} else {
			profiles[record.Kind]++
		}
	}
	if candidate.Kind == "asset" {
		assets++
	} else if validConfigurationKind(candidate.Kind) {
		configurations++
	} else {
		profiles[candidate.Kind]++
	}
	for _, count := range profiles {
		if count > maximumConfigurations {
			return problem(507, "RESOURCE_QUOTA", "The private device, credential or subscription-account profile quota is full.")
		}
	}
	if bytes+candidate.Size > s.resources.limits.MaxAccountBytes || assets > maximumAssets || configurations > maximumConfigurations || len(next.Records) >= maximumResources && next.Records[candidate.ID].ID == "" {
		return problem(507, "RESOURCE_QUOTA", "Personal storage quota is full; delete unused files or configurations before retrying.")
	}
	return nil
}

func (s *Server) mutatePersonalResource(next *resourceState, r *http.Request, raw []byte, owner string, assets bool, upload assetUpload) (status int, response any, newBlob, retiredBlob string, err error) {
	id := r.PathValue("id")
	var record personalResource
	if id != "" {
		var ok bool
		record, ok = next.Records[id]
		if !safeID(id) || !ok || !matchesResourceClass(record.Kind, assets) || !assets && record.OwnerID != owner {
			err = missing()
			return
		}
		if strings.HasSuffix(r.URL.Path, "/delete") {
			var input struct {
				ExpectedVersion int `json:"expectedVersion"`
			}
			if err = decodeBody(raw, &input); err != nil {
				return
			}
			if err = versionMatches(record, input.ExpectedVersion); err != nil {
				return
			}
			delete(next.Records, id)
			return 200, map[string]bool{"ok": true}, "", record.BlobID, nil
		}
		retiredBlob = record.BlobID
	} else {
		prefix := "resource_"
		if assets {
			prefix = "asset_"
		}
		id, err = newID(prefix)
		if err != nil {
			return
		}
		record = personalResource{ID: id, OwnerID: owner, Version: 0, CreatedAt: s.now().UTC()}
	}
	var content []byte
	if assets {
		if record.Version == 0 {
			if !resourceFilename(upload.Name) {
				err = invalid("Asset names must be safe filenames without paths or control characters.")
				return
			}
			if len(upload.ContentBase64) > int((s.resources.limits.MaxAssetBytes+2)/3*4) {
				err = problem(413, "RESOURCE_TOO_LARGE", "Asset content exceeds the configured byte limit.")
				return
			}
			content, err = base64.StdEncoding.Strict().DecodeString(upload.ContentBase64)
			if err != nil {
				err = invalid("contentBase64 must contain valid standard Base64 file data.")
				return
			}
			if int64(len(content)) > s.resources.limits.MaxAssetBytes {
				err = problem(413, "RESOURCE_TOO_LARGE", "Asset content exceeds the configured byte limit.")
				return
			}
			record.ProjectID = upload.ProjectID
			record.Name, record.Kind, record.SessionID, record.MediaType = upload.Name, "asset", upload.SessionID, http.DetectContentType(content)
		} else {
			var input struct {
				Name            string `json:"name"`
				ExpectedVersion int    `json:"expectedVersion"`
			}
			if err = decodeBody(raw, &input); err != nil {
				return
			}
			if err = versionMatches(record, input.ExpectedVersion); err != nil {
				return
			}
			if !resourceFilename(input.Name) {
				err = invalid("Asset names must be safe filenames without paths or control characters.")
				return
			}
			record.Name = input.Name
			retiredBlob = ""
		}
	} else {
		var input struct {
			Name            string  `json:"name"`
			Kind            string  `json:"kind"`
			Category        *string `json:"category,omitempty"`
			IntegrationKey  *string `json:"integrationKey,omitempty"`
			Filename        string  `json:"filename"`
			Content         string  `json:"content"`
			ExpectedVersion int     `json:"expectedVersion,omitempty"`
		}
		if err = decodeBody(raw, &input); err != nil {
			return
		}
		if record.Version > 0 {
			if err = versionMatches(record, input.ExpectedVersion); err != nil {
				return
			}
		} else if input.ExpectedVersion != 0 {
			err = invalid("New configurations must not specify expectedVersion.")
			return
		}
		record.Name, record.Kind, record.Filename = input.Name, input.Kind, input.Filename
		if input.IntegrationKey != nil {
			record.IntegrationKey = *input.IntegrationKey
		}
		if input.Category != nil {
			record.Category = *input.Category
			if record.Category == "" {
				err = invalid("Configuration category must be a supported nonempty category.")
				return
			}
		} else if !validConfigurationCategory(configurationCategory(record), record.Kind) {
			// Older clients cannot send category. Keep their existing format switch
			// working, while explicit category selections remain strictly validated.
			record.Category = ""
			record.Category = configurationCategory(record)
		} else if record.Category == "" {
			record.Category = configurationCategory(record)
		}
		if err = validateConfiguration(record, input.Content, s.resources.limits.MaxConfigurationBytes); err != nil {
			return
		}
		if record.IntegrationKey != "" {
			for existingID, existing := range next.Records {
				if existingID != record.ID && existing.OwnerID == owner && existing.IntegrationKey == record.IntegrationKey {
					err = problem(409, "RESOURCE_CHANGED", "This account already has that integration configuration; reload and update the existing entry.")
					return
				}
			}
		}
		content = []byte(input.Content)
		if record.Kind == "skill" {
			record.SkillBundle = false
			slug, desc, files := inferRecordSkillMeta(personalResource{ID: record.ID, Name: record.Name, Kind: "skill"}, content)
			record.SkillSlug = slug
			record.Description = desc
			record.SkillFiles = files
		} else {
			record.SkillSlug = ""
			record.Description = ""
			record.SkillBundle = false
			record.SkillFiles = nil
		}
	}
	if content != nil || record.Version == 0 || !assets {
		record.Size = int64(len(content))
		record.Hash = digest(content)
		if err = s.checkResourceQuota(*next, record); err != nil {
			return
		}
		newBlob, err = newID("blob_")
		if err != nil {
			return
		}
		record.BlobID = newBlob
		if err = s.resources.writeBlob(newBlob, content); err != nil {
			return
		}
	}
	if record.Version >= 1<<53-1 {
		err = conflict("This resource version cannot be incremented; export and recreate it.")
		return
	}
	record.Version++
	record.UpdatedAt = s.now().UTC()
	next.Records[id] = record
	if !assets && record.Version == 1 && record.IntegrationKey != "" {
		next.markIntegrationSeeded(owner, record.IntegrationKey)
	}
	key := "configuration"
	if assets {
		key = "asset"
	}
	status = 200
	if record.Version == 1 {
		status = 201
	}
	return status, map[string]any{key: resourceDTO(record, nil)}, newBlob, retiredBlob, nil
}
