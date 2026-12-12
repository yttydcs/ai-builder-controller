package resourceshttp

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

	"github.com/ai-builder/controller/internal/api"
	"github.com/ai-builder/controller/internal/capabilities/resources"
	"github.com/ai-builder/controller/internal/contract"
)

func (s *Handler) Personal(w http.ResponseWriter, r *http.Request) {
	assets := strings.HasPrefix(r.URL.Path, "/api/v1/assets")
	var userID string
	var err error
	if !assets {
		userID, err = s.control.PersonalAccount(r)
		if err != nil {
			writeError(w, err)
			return
		}
	}
	id := r.PathValue("id")
	inventoryKind := resources.InventoryPathKind(r.URL.Path)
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
		if !s.resources.AcquireWriteSlot() {
			writeError(w, problem(429, "RESOURCE_BUSY", "Other personal-resource writes are in progress; retry this request with the same key."))
			return
		}
		defer s.resources.ReleaseWriteSlot()
		limit := s.resources.Limits().MaxConfigurationBytes*6 + 8192
		if preferences {
			limit = 1 << 20
		}
		if assets && r.PathValue("id") == "" {
			limit = ((s.resources.Limits().MaxAssetBytes+2)/3)*4 + 8192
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
		if err := s.EnsureBuiltinMemoryToken(userID); err != nil {
			writeError(w, err)
			return
		}
		if err := s.EnsureOfficialSkills(userID); err != nil {
			slog.Warn("ensure official skills", "userId", userID, "error", err)
		}
	}
	configurationWrite := !assets && (inventoryKind == "" || inventoryKind == "subscription_account") && r.Method == "POST" && r.PathValue("id") != ""
	releaseControl := func() {}
	var access AssetAccess
	var upload resources.AssetUpload
	if assets {
		s.control.Lock()
		releaseControl = sync.OnceFunc(s.control.Unlock)
		defer releaseControl()
		w = api.ReleaseBeforeWrite(w, releaseControl)
		access, err = s.control.AssetsLocked(r)
		if err != nil {
			writeError(w, err)
			return
		}
		userID = access.UserID
		if r.Method == "POST" && id == "" {
			if err := decodeBody(raw, &upload); err != nil {
				writeError(w, err)
				return
			}
			if err := access.AuthorizeScope(upload.ProjectID, true); err != nil {
				writeError(w, err)
				return
			}
			// Provenance is ownership evidence; bytes always come from the request.
			if upload.SessionID != "" {
				if err := access.CheckSourceSession(upload.SessionID); err != nil {
					writeError(w, err)
					return
				}
			}
		}
	}
	if configurationWrite {
		// Keep the checked revision stable while a device apply is pending. Never
		// wait for a slow download while holding the session-control store lock.
		s.control.Lock()
		if !s.resources.TryLock() {
			s.control.Unlock()
			writeError(w, problem(429, "RESOURCE_BUSY", "Personal storage is busy; retry with the same key."))
			return
		}
		releaseControl = sync.OnceFunc(s.control.Unlock)
	} else {
		s.resources.Lock()
	}
	releaseResources := sync.OnceFunc(s.resources.Unlock)
	release := func() { releaseResources(); releaseControl() }
	defer release()
	w = api.ReleaseBeforeWrite(w, release)
	if r.Method == "GET" {
		if inventoryKind != "" {
			s.readInventoryResource(w, r, userID, inventoryKind)
			return
		}
		if preferences {
			value, ok := s.resources.Current().ModelPins[userID]
			if !ok {
				value = resources.ModelPinPreferences{ModelPins: map[string][]string{}}
			}
			writeJSON(w, 200, map[string]any{"preferences": value})
			return
		}
		if assets {
			if id == "" {
				err = access.AuthorizeScope(projectID, false)
			} else {
				err = access.AuthorizeRecord(s.resources.Current().Records[id], false)
			}
			if err != nil {
				writeError(w, err)
				return
			}
		}
		s.readPersonalResource(w, r, userID, assets, projectID)
		return
	}
	if reveal {
		// Reveals are authenticated reads, never mutation receipts: persisting a
		// replay response here would put the plaintext credential in the manifest.
		s.revealCredential(w, r, raw, userID)
		return
	}
	key := userID + ":" + access.CredentialKey + r.Header.Get("Idempotency-Key")
	hash := sha256.New()
	_, _ = io.WriteString(hash, r.Method+" "+r.URL.Path+"\n")
	_, _ = hash.Write(raw)
	requestHash := hex.EncodeToString(hash.Sum(nil))
	record := s.resources.Current().Records[id]
	replay, err := s.resources.LookupReplay(r.Context(), key, userID, requestHash, s.now())
	if err != nil {
		writeError(w, err)
		return
	}
	if replay != nil {
		if assets && id != "" {
			target := resources.Record{ID: id, Kind: "asset", ProjectID: replay.ProjectID, OwnerID: replay.AssetOwnerID}
			if err := access.AuthorizeRecord(target, true); err != nil {
				writeError(w, err)
				return
			}
		}
		if inventoryKind == "subscription_account" && strings.HasSuffix(r.URL.Path, "/delete") {
			if err := s.control.CleanupAccountBindings(r.PathValue("id")); err != nil {
				writeError(w, err)
				return
			}
		}
		w.WriteHeader(replay.Status)
		_, _ = w.Write(replay.Body)
		return
	}
	if assets && id != "" {
		if err := access.AuthorizeRecord(record, true); err != nil {
			writeError(w, err)
			return
		}
	}
	if configurationWrite && s.control.PendingApply(id) {
		writeError(w, conflict("This configuration has a pending device apply; wait for its result before changing or deleting it."))
		return
	}

	next := resources.CloneState(s.resources.Current())
	next.SeededIntegrations = resources.CloneSeededIntegrations(s.resources.Current().SeededIntegrations)
	next.ConfigVariables = resources.CloneVariables(s.resources.Current().ConfigVariables)
	next.ModelPins = make(map[string]resources.ModelPinPreferences, len(s.resources.Current().ModelPins)+1)
	for owner, pins := range s.resources.Current().ModelPins {
		next.ModelPins[owner] = pins
	}
	var status int
	var response any
	var newBlob, retiredBlob string
	if preferences {
		status, response, newBlob, retiredBlob, err = s.mutateModelPins(&next, raw, userID)
	} else if inventoryKind != "" {
		status, response, newBlob, retiredBlob, err = s.mutateInventoryResource(&next, r, raw, userID, inventoryKind)
	} else {
		status, response, newBlob, retiredBlob, err = s.mutatePersonalResource(&next, r, raw, userID, assets, upload)
	}
	if err != nil {
		s.resources.RemoveUnreferenced(newBlob)
		writeError(w, err)
		return
	}
	encoded, err := json.Marshal(response)
	if err != nil {
		s.resources.RemoveUnreferenced(newBlob)
		writeError(w, err)
		return
	}
	receipt := resources.Receipt{OwnerID: userID, Hash: requestHash, Status: status, Body: encoded, Expires: s.now().UTC().Add(7 * 24 * time.Hour)}
	if assets && id != "" {
		receipt.ProjectID, receipt.AssetOwnerID = record.ProjectID, record.OwnerID
	}
	if err := s.resources.SaveReplay(next, key, receipt, s.now(), problem(507, "RESOURCE_QUOTA", "Personal-resource request history is full; wait for expired retry records or contact the administrator.")); err != nil {
		s.resources.RemoveUnreferenced(newBlob)
		slog.Error("persist personal resources", "error", err)
		writeError(w, err)
		return
	}
	s.resources.RemoveUnreferenced(retiredBlob)
	if access.SessionID != "" {
		switch {
		case id == "":
			asset := response.(map[string]any)["asset"].(map[string]any)
			meta := map[string]any{"size": asset["size"], "mediaType": asset["mediaType"], "previewable": asset["previewable"]}
			access.PublishActivity(contract.ResourceActivity{Kind: "file", Action: "uploaded", ID: asset["id"].(string), Title: upload.Name, Scope: sessionResourceScope(upload.ProjectID), ProjectID: upload.ProjectID, Meta: meta})
		case strings.HasSuffix(r.URL.Path, "/delete"):
			access.PublishActivity(contract.ResourceActivity{Kind: "file", Action: "deleted", ID: record.ID, Title: record.Name, Scope: sessionResourceScope(record.ProjectID), ProjectID: record.ProjectID})
		}
	}
	if inventoryKind == "subscription_account" && strings.HasSuffix(r.URL.Path, "/delete") {
		if err := s.control.CleanupAccountBindings(r.PathValue("id")); err != nil {
			writeError(w, err)
			return
		}
	}
	s.control.InvalidateRemote()
	w.WriteHeader(status)
	_, _ = w.Write(encoded)
}

func (s *Handler) mutateModelPins(next *resources.State, raw []byte, owner string) (int, any, string, string, error) {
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
	pins := resources.ModelPinPreferences{Version: previous.Version + 1, ModelPins: input.ModelPins, UpdatedAt: &now}
	if err := resources.ValidateModelPins(pins); err != nil {
		return 0, nil, "", "", err
	}
	next.ModelPins[owner] = pins
	return 200, map[string]any{"preferences": pins}, "", "", nil
}

func (s *Handler) readPersonalResource(w http.ResponseWriter, r *http.Request, owner string, assets bool, projectID string) {
	id := r.PathValue("id")
	if id == "" {
		items := []resources.Record{}
		for _, record := range s.resources.Current().Records {
			if resources.MatchesResourceClass(record.Kind, assets) && record.ProjectID == projectID && (projectID != "" || record.OwnerID == owner) {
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
			result = append(result, resources.DTO(record, nil))
		}
		key := "configurations"
		if assets {
			key = "assets"
		}
		writeJSON(w, 200, map[string]any{key: result, "limits": s.resources.Limits()})
		return
	}
	record, ok := s.resources.Current().Records[id]
	if !safeID(id) || !ok || !resources.MatchesResourceClass(record.Kind, assets) || !assets && record.OwnerID != owner {
		writeError(w, missing())
		return
	}
	if assets && !strings.HasSuffix(r.URL.Path, "/content") {
		writeJSON(w, 200, map[string]any{"asset": resources.DTO(record, nil)})
		return
	}
	content, err := s.resources.ReadBlob(record)
	if err != nil {
		slog.Error("read authenticated personal resource", "error", err)
		writeError(w, problem(500, "RESOURCE_CONTENT_UNAVAILABLE", "Resource content is unavailable; restore the original owner secret and a matching private backup."))
		return
	}
	if !assets && !strings.HasSuffix(r.URL.Path, "/export") {
		text := string(content)
		if record.SkillBundle {
			md, mdErr := resources.PrimaryMarkdown(record, content)
			if mdErr != nil {
				writeError(w, problem(500, "RESOURCE_CONTENT_UNAVAILABLE", "Skill entry SKILL.md is unavailable."))
				return
			}
			text = md
		}
		writeJSON(w, 200, map[string]any{"configuration": resources.DTO(record, &text)})
		return
	}
	disposition, filename := "attachment", record.Name
	if assets && r.URL.Query().Get("preview") == "1" {
		if !resources.Previewable(record.MediaType) {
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

func (s *Handler) mutatePersonalResource(next *resources.State, r *http.Request, raw []byte, owner string, assets bool, upload resources.AssetUpload) (status int, response any, newBlob, retiredBlob string, err error) {
	id := r.PathValue("id")
	var record resources.Record
	if id != "" {
		var ok bool
		record, ok = next.Records[id]
		if !safeID(id) || !ok || !resources.MatchesResourceClass(record.Kind, assets) || !assets && record.OwnerID != owner {
			err = missing()
			return
		}
		if strings.HasSuffix(r.URL.Path, "/delete") {
			if record.OfficialSkill != nil && record.OfficialSkill.Protected {
				err = problem(403, "OFFICIAL_SKILL_PROTECTED", "Official built-in skills cannot be deleted; disable Node sync instead.")
				return
			}
			var input struct {
				ExpectedVersion int `json:"expectedVersion"`
			}
			if err = decodeBody(raw, &input); err != nil {
				return
			}
			if err = resources.VersionMatches(record, input.ExpectedVersion); err != nil {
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
		record = resources.Record{ID: id, OwnerID: owner, Version: 0, CreatedAt: s.now().UTC()}
	}
	var content []byte
	if assets {
		if record.Version == 0 {
			if !resources.ValidFilename(upload.Name) {
				err = invalid("Asset names must be safe filenames without paths or control characters.")
				return
			}
			if len(upload.ContentBase64) > int((s.resources.Limits().MaxAssetBytes+2)/3*4) {
				err = problem(413, "RESOURCE_TOO_LARGE", "Asset content exceeds the configured byte limit.")
				return
			}
			content, err = base64.StdEncoding.Strict().DecodeString(upload.ContentBase64)
			if err != nil {
				err = invalid("contentBase64 must contain valid standard Base64 file data.")
				return
			}
			if int64(len(content)) > s.resources.Limits().MaxAssetBytes {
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
			if err = resources.VersionMatches(record, input.ExpectedVersion); err != nil {
				return
			}
			if !resources.ValidFilename(input.Name) {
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
			if err = resources.VersionMatches(record, input.ExpectedVersion); err != nil {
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
		} else if !resources.ValidCategory(resources.Category(record), record.Kind) {
			// Older clients cannot send category. Keep their existing format switch
			// working, while explicit category selections remain strictly validated.
			record.Category = ""
			record.Category = resources.Category(record)
		} else if record.Category == "" {
			record.Category = resources.Category(record)
		}
		if err = resources.ValidateConfiguration(record, input.Content, s.resources.Limits().MaxConfigurationBytes); err != nil {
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
		if record.OfficialSkill != nil && record.OfficialSkill.SyncedHash != "" && digest(content) != record.OfficialSkill.SyncedHash {
			meta := resources.CloneOfficialSkillMeta(record.OfficialSkill)
			meta.AutoUpdate = false
			record.OfficialSkill = meta
		}
		if record.Kind == "skill" {
			record.SkillBundle = false
			slug, desc, files := resources.InferSkillMeta(resources.Record{ID: record.ID, Name: record.Name, Kind: "skill"}, content)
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
		if err = s.resources.CheckQuota(*next, record); err != nil {
			return
		}
		newBlob, err = newID("blob_")
		if err != nil {
			return
		}
		record.BlobID = newBlob
		if err = s.resources.WriteBlob(newBlob, content); err != nil {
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
		next.MarkIntegrationSeeded(owner, record.IntegrationKey)
	}
	key := "configuration"
	if assets {
		key = "asset"
	}
	status = 200
	if record.Version == 1 {
		status = 201
	}
	return status, map[string]any{key: resources.DTO(record, nil)}, newBlob, retiredBlob, nil
}

// These are connection profiles, not Node registrations. They never advertise
// presence or execution capacity and are not eligible for opening sessions.
// Subscription metadata is public to its owner; credential envelopes live only in encrypted blobs.
func (s *Handler) readInventoryResource(w http.ResponseWriter, r *http.Request, owner, kind string) {
	id := r.PathValue("id")
	if id == "" {
		items := []resources.Record{}
		for _, record := range s.resources.Current().Records {
			if record.OwnerID == owner && record.Kind == kind {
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
			result = append(result, resources.InventoryDTO(record, nil))
		}
		writeJSON(w, 200, map[string]any{resources.InventoryResponseKey(kind, true): result, "limits": s.resources.Limits()})
		return
	}
	record, ok := s.resources.Current().Records[id]
	if !safeID(id) || !ok || record.Kind != kind || record.OwnerID != owner {
		writeError(w, missing())
		return
	}
	content, err := s.resources.ReadInventoryContent(record)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{resources.InventoryResponseKey(kind, false): resources.InventoryDTO(record, &content)})
}

func (s *Handler) revealCredential(w http.ResponseWriter, r *http.Request, raw []byte, owner string) {
	var input struct {
		ExpectedVersion int `json:"expectedVersion"`
	}
	if err := decodeBody(raw, &input); err != nil {
		writeError(w, err)
		return
	}
	record, ok := s.resources.Current().Records[r.PathValue("id")]
	if !safeID(record.ID) || !ok || record.Kind != "credential" || record.OwnerID != owner {
		writeError(w, missing())
		return
	}
	if err := resources.VersionMatches(record, input.ExpectedVersion); err != nil {
		writeError(w, err)
		return
	}
	content, err := s.resources.ReadInventoryContent(record)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, 200, map[string]string{"secret": content.Secret})
}

func (s *Handler) mutateInventoryResource(next *resources.State, r *http.Request, raw []byte, owner, kind string) (status int, response any, newBlob, retiredBlob string, err error) {
	id := r.PathValue("id")
	record := next.Records[id]
	if id != "" {
		if !safeID(id) || record.ID == "" || record.OwnerID != owner || record.Kind != kind {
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
			if err = resources.VersionMatches(record, input.ExpectedVersion); err != nil {
				return
			}
			if kind == "credential" {
				for _, device := range next.Records {
					if device.Kind == "device_resource" && device.OwnerID == owner && device.Connection.CredentialID == id {
						err = problem(409, "CREDENTIAL_IN_USE", "This credential is referenced by a device resource; unlink it before deleting.")
						return
					}
				}
			}
			if kind == "subscription_account" {
				resources.RemovePoolAccount(next, owner, id, s.now())
			}
			delete(next.Records, id)
			return 200, map[string]bool{"ok": true}, "", record.BlobID, nil
		}
		retiredBlob = record.BlobID
	} else {
		id, err = newID("resource_")
		if err != nil {
			return
		}
		record = resources.Record{ID: id, OwnerID: owner, Kind: kind, CreatedAt: s.now().UTC()}
	}
	content := resources.InventoryContent{}
	var expectedVersion int
	if kind == "device_resource" {
		var input struct {
			resources.DeviceConnection
			Name            string `json:"name"`
			Notes           string `json:"notes,omitempty"`
			ExpectedVersion int    `json:"expectedVersion,omitempty"`
		}
		if err = decodeBody(raw, &input); err != nil {
			return
		}
		record.Name, record.Connection = input.Name, &input.DeviceConnection
		content.Notes, expectedVersion = input.Notes, input.ExpectedVersion
		if input.CredentialID != "" {
			credential := next.Records[input.CredentialID]
			if credential.ID == "" || credential.OwnerID != owner || credential.Kind != "credential" {
				err = missing()
				return
			}
		}
	} else if kind == "subscription_account" {
		var input struct {
			Name            string                            `json:"name"`
			Provider        string                            `json:"provider"`
			Email           string                            `json:"email,omitempty"`
			Plan            string                            `json:"plan,omitempty"`
			AuthKind        string                            `json:"authKind,omitempty"`
			Pool            string                            `json:"pool,omitempty"`
			Tags            []string                          `json:"tags,omitempty"`
			Notes           string                            `json:"notes,omitempty"`
			AccountPayload  *resources.AccountPayloadEnvelope `json:"accountPayload,omitempty"`
			CredentialInput *resources.AccountCredentialInput `json:"credentialInput,omitempty"`
			ClearCredential bool                              `json:"clearCredential,omitempty"`
			ExpectedVersion int                               `json:"expectedVersion,omitempty"`
		}
		if api.DecodeJSON(raw, &input) != nil {
			err = invalid("Invalid cloud account JSON.")
			return
		}
		if input.AuthKind != "" && !resources.ValidAccountAuthKind(input.AuthKind) {
			err = invalid("Unsupported authKind.")
			return
		}
		if input.ClearCredential && (input.CredentialInput != nil || input.AccountPayload != nil) || input.CredentialInput != nil && input.AccountPayload != nil {
			err = invalid("Choose credentialInput or clearCredential.")
			return
		}
		meta := resources.SubscriptionAccount{Provider: input.Provider, Email: input.Email, Plan: input.Plan, Pool: input.Pool, Tags: input.Tags}
		if record.Version > 0 {
			if err = resources.VersionMatches(record, input.ExpectedVersion); err != nil {
				return
			}
			content, err = s.resources.ReadInventoryContent(record)
			if err != nil {
				return
			}
			previous := *record.Subscription
			previous.Provider, previous.Email, previous.Plan, previous.Pool, previous.Tags = input.Provider, input.Email, input.Plan, input.Pool, input.Tags
			meta = previous
			if content.AccountPayload != nil && input.Provider != content.AccountPayload.Vendor && !input.ClearCredential && input.CredentialInput == nil && input.AccountPayload == nil {
				err = invalid("Changing provider requires replacement credentials or clearCredential.")
				return
			}
		}
		if input.ClearCredential {
			content.AccountPayload = nil
			s.control.ClearPayloadMetadata(&meta)
		}
		if input.CredentialInput != nil {
			content.AccountPayload, err = s.control.CredentialPayload(input.Provider, *input.CredentialInput)
			if err != nil {
				return
			}
			if err = s.control.SetPayloadMetadata(&meta, content.AccountPayload); err != nil {
				return
			}
			delete(next.AccountHealth, id)
			meta.SourceKind = "manual"
			meta.SourceMachineID, meta.SourceHarnessID, meta.PulledAt = "", "", nil
		}
		if input.AccountPayload != nil {
			if input.AccountPayload.Vendor != input.Provider {
				err = invalid("Account payload vendor must match provider.")
				return
			}
			content.AccountPayload = input.AccountPayload
			if err = s.control.SetPayloadMetadata(&meta, content.AccountPayload); err != nil {
				return
			}
			delete(next.AccountHealth, id)
			meta.SourceKind = "manual"
			meta.SourceMachineID, meta.SourceHarnessID, meta.PulledAt = "", "", nil
		}
		if !meta.HasPayload || record.Subscription != nil && record.Subscription.Provider != input.Provider {
			resources.RemovePoolAccount(next, owner, id, s.now())
		}
		if content.AccountPayload == nil {
			s.control.ClearPayloadMetadata(&meta)
		}
		record.Name, record.Subscription = input.Name, &meta
		content.Notes, expectedVersion = input.Notes, input.ExpectedVersion
	} else {
		var input struct {
			Name            string  `json:"name"`
			Type            string  `json:"type"`
			Username        string  `json:"username,omitempty"`
			Notes           string  `json:"notes,omitempty"`
			Secret          *string `json:"secret,omitempty"`
			ExpectedVersion int     `json:"expectedVersion,omitempty"`
		}
		if err = decodeBody(raw, &input); err != nil {
			return
		}
		if record.Version > 0 && record.CredentialType != input.Type && input.Secret == nil {
			err = invalid("Changing credential type requires a replacement secret.")
			return
		}
		record.Name, record.CredentialType, record.Username = input.Name, input.Type, input.Username
		expectedVersion = input.ExpectedVersion
		if input.Secret == nil && record.Version > 0 {
			content, err = s.resources.ReadInventoryContent(next.Records[id])
			if err != nil {
				return
			}
		} else if input.Secret != nil {
			content.Secret = *input.Secret
		}
		content.Notes = input.Notes
	}
	if record.Version > 0 {
		if err = resources.VersionMatches(record, expectedVersion); err != nil {
			return
		}
	} else if expectedVersion != 0 {
		err = invalid("New private resources must not specify expectedVersion.")
		return
	}
	if err = resources.ValidateInventoryMetadata(record); err != nil {
		return
	}
	if err = resources.ValidateInventoryContent(content, kind == "credential", s.resources.Limits().MaxConfigurationBytes); err != nil {
		return
	}
	var bytes []byte
	bytes, err = json.Marshal(content)
	if err != nil {
		return
	}
	record.Size, record.Hash = int64(len(bytes)), digest(bytes)
	if err = s.resources.CheckQuota(*next, record); err != nil {
		return
	}
	if record.Version >= 1<<53-1 {
		err = conflict("This resource version cannot be incremented; recreate it before editing.")
		return
	}
	newBlob, err = newID("blob_")
	if err != nil {
		return
	}
	record.BlobID = newBlob
	if err = s.resources.WriteBlob(newBlob, bytes); err != nil {
		return
	}
	record.Version++
	record.UpdatedAt = s.now().UTC()
	next.Records[id] = record
	status = 200
	if record.Version == 1 {
		status = 201
	}
	return status, map[string]any{resources.InventoryResponseKey(kind, false): resources.InventoryDTO(record, nil)}, newBlob, retiredBlob, nil
}
