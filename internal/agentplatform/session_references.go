package agentplatform

import (
	"context"
	"encoding/json"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

func projectHasDevice(st *state, projectID, deviceID string) bool {
	p := st.Projects[projectID]
	if p == nil {
		return false
	}
	for _, b := range p.BoundDevices {
		if b.DeviceID == deviceID {
			return true
		}
	}
	return false
}
func (s *Server) resolveReferences(st *state, userID string, record *sessionRecord, refs []ResourceReference, grant bool) ([]ResourceReference, error) {
	events, err := s.loadEventReferences(st, userID, record.Session.ProjectID, refs)
	if err != nil {
		return nil, err
	}
	out := []ResourceReference{}
	seen := map[string]bool{}
	for _, input := range refs {
		if input.Kind == "file" {
			path, err := normalizeFileReference(input.ID)
			if err != nil {
				return nil, err
			}
			input.ID = path
		} else if input.Kind == "drive_file" {
			volume, p, err := parseDriveFileReference(input.ID)
			if err != nil {
				return nil, err
			}
			input.ID = volume + ":" + p
		} else if !safeID(input.ID) {
			return nil, invalid("References require safe resource IDs.")
		}
		key := input.Kind + ":" + input.ID
		if seen[key] {
			continue
		}
		seen[key] = true
		ref := ResourceReference{Kind: input.Kind, ID: input.ID}
		switch input.Kind {
		case "file":
			ref.Label, ref.Sublabel = input.ID, "file"
			if input.Sublabel == "dir" {
				ref.Sublabel = "dir"
			}
		case "drive_file":
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			_, entry, err := s.resolveDriveFile(ctx, st, userID, input.ID)
			cancel()
			if err != nil {
				return nil, err
			}
			ref.Label, ref.Sublabel = entry.Name, entry.MediaType
		case "session":
			target := st.Sessions[input.ID]
			if target == nil || !s.canReadSession(st, userID, target.Session) {
				return nil, missing()
			}
			ref.Label, ref.Sublabel = target.Session.Title, target.Session.HarnessID
		case "machine":
			if !canReadMachine(st, userID, input.ID) {
				return nil, missing()
			}
			m := st.Machines[input.ID].Machine
			ref.Label, ref.Sublabel = m.Name, m.OS
		case "memory":
			s.memories.mu.Lock()
			item, ok := s.memories.state.Items[input.ID]
			s.memories.mu.Unlock()
			if !ok || item.Scope == "global" && item.OwnerID != userID || item.Scope == "project" && projectRole(st, userID, item.ProjectID) == "" || item.Scope == "library" && item.OwnerID != userID && !canReadMemoryLibrary(st, userID, item.LibraryID) {
				return nil, missing()
			}
			ref.Label, ref.Sublabel = item.Title, item.Summary
		case "event":
			checked, ok := events[input.ID]
			if !ok {
				return nil, missing()
			}
			ref = checked
		case "table":
			if s.tables == nil {
				return nil, tablesUnconfigured()
			}
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			table, err := loadTable(ctx, s.tables.pg, input.ID, false)
			project := record.Session.ProjectID
			a := tableActor{userID: userID, roles: tableProjectRoles(st, userID), runtimeProject: &project}
			if err == nil {
				err = a.authorize(table, "read")
			}
			if err == nil {
				table.Columns, err = loadTableColumns(ctx, s.tables.pg, table.ID)
			}
			cancel()
			if err != nil {
				return nil, tableDBError(err)
			}
			columns := make([]string, 0, len(table.Columns))
			for _, column := range table.Columns {
				columns = append(columns, column.Name+" ("+column.Type+")")
			}
			ref.Label = table.Name
			ref.Sublabel, _ = truncateUTF8Bytes(strings.Join(columns, ", "), 1024)
		case "device":
			s.resources.mu.Lock()
			d, ok := s.resources.state.Records[input.ID]
			s.resources.mu.Unlock()
			bound := manageable(projectRole(st, d.OwnerID, record.Session.ProjectID)) && projectHasDevice(st, record.Session.ProjectID, input.ID)
			if !ok || d.Kind != "device_resource" || d.OwnerID != userID && !bound {
				return nil, missing()
			}
			if !bound && d.OwnerID == userID {
				if record.Session.OwnerID != userID {
					return nil, missing()
				}
				if grant {
					if record.TempDeviceGrants == nil {
						record.TempDeviceGrants = map[string]string{}
					}
					record.TempDeviceGrants[input.ID] = "ask"
				} else if record.TempDeviceGrants[input.ID] == "" {
					return nil, missing()
				}
			}
			ref.Label = d.Name
			if d.Connection != nil {
				ref.Sublabel = d.Connection.Type
			}
		default:
			return nil, invalid("Reference kind must be session, memory, device, machine, file, drive_file, table or event.")
		}
		out = append(out, ref)
	}
	return out, nil
}
func (s *Server) loadEventReferences(st *state, user, project string, refs []ResourceReference) (map[string]ResourceReference, error) {
	var ids []string
	for _, ref := range refs {
		if ref.Kind == "event" {
			ids = append(ids, ref.ID)
		}
	}
	if len(ids) == 0 || s.messages == nil {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	rows, err := s.messages.pg.Query(ctx, `SELECT e.id,e.summary,s.name,s.owner_id,s.project_id
		FROM aib_events e JOIN aib_event_sources s ON s.id=e.source_id WHERE e.id=ANY($1)`, ids)
	if err != nil {
		return nil, messageDBError(err)
	}
	defer rows.Close()
	a := moduleIdentity{userID: user, project: &project}
	out := map[string]ResourceReference{}
	for rows.Next() {
		var ref ResourceReference
		var owner, sourceProject string
		if err = rows.Scan(&ref.ID, &ref.Label, &ref.Sublabel, &owner, &sourceProject); err != nil {
			return nil, messageDBError(err)
		}
		if a.scriptRole(st, owner, sourceProject) != "" {
			ref.Kind = "event"
			ref.Label, _ = truncateUTF8Bytes(ref.Label, 2048)
			out[ref.ID] = ref
		}
	}
	return out, messageDBError(rows.Err())
}

func (s *Server) referencePrompt(st *state, userID string, refs []ResourceReference) string {
	if len(refs) == 0 {
		return ""
	}
	inlineBudget := 8192
	var b strings.Builder
	b.WriteString("<referenced_resources>\n")
	for _, r := range refs {
		entry := map[string]any{"kind": r.Kind, "id": r.ID, "label": r.Label, "summary": r.Sublabel}
		switch r.Kind {
		case "file":
			entry = map[string]any{"kind": "file", "path": r.ID, "type": r.Sublabel}
		case "drive_file":
			if st == nil {
				continue
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			details, used := s.driveFileGrounding(ctx, st, userID, r.ID, inlineBudget)
			cancel()
			if details == nil {
				continue
			}
			entry = details
			inlineBudget -= used
		case "session":
			entry["shellCommand"] = "aib session read " + r.ID
			if st != nil {
				if target := st.Sessions[r.ID]; target != nil {
					target = s.sessionRecordFor(st, userID, target)
					if target == nil {
						continue
					}
					turns := extractSessionTurns(target)
					entry["status"] = target.Session.Status
					entry["totalTurns"] = len(turns)
					if len(turns) > 0 && inlineBudget > 256 {
						last := turns[len(turns)-1]
						uText, uTrunc := truncateRunes(last.User, 400)
						maxAssist := 2048
						if inlineBudget-len(uText) < maxAssist {
							maxAssist = inlineBudget - len(uText)
						}
						if maxAssist < 128 {
							maxAssist = 128
						}
						aText, aTrunc := truncateUTF8Bytes(last.Assistant, maxAssist)
						latest := map[string]any{"turn": last.Turn, "status": last.Status}
						if uText != "" {
							latest["user"] = uText
						}
						if aText != "" {
							latest["assistant"] = aText
						}
						if last.Error != "" {
							eText, _ := truncateRunes(last.Error, 300)
							latest["error"] = eText
						}
						if uTrunc || aTrunc {
							latest["truncated"] = true
						}
						entry["latestTurn"] = latest
						used := len(uText) + len(aText)
						if used > inlineBudget {
							inlineBudget = 0
						} else {
							inlineBudget -= used
						}
					}
				}
			}
		case "memory":
			inlined := false
			if s.memories != nil {
				s.memories.mu.Lock()
				item, ok := s.memories.state.Items[r.ID]
				body := s.memories.content[r.ID]
				s.memories.mu.Unlock()
				if ok && item.Status == "active" && len(body) > 0 && len(body) <= 4096 && len(body) <= inlineBudget {
					entry["content"] = body
					inlineBudget -= len(body)
					inlined = true
				}
			}
			if !inlined {
				entry["shellCommand"] = "aib memory read " + r.ID
			}
		case "event":
			entry["shellCommand"] = "aib event read " + r.ID
		case "table":
			entry["shellCommand"] = "aib table query " + r.ID
		case "device":
			entry["shellCommand"] = "aib device list"
		default:
			entry["shellCommand"] = "aib status"
		}
		row, _ := json.Marshal(entry)
		b.Write(row)
		b.WriteByte('\n')
	}
	b.WriteString("</referenced_resources>\n\n")
	return b.String()
}

func canReadMemoryLibrary(st *state, userID, libraryID string) bool {
	for _, p := range st.Projects {
		if p.Members[userID].Role != "" && containsMemoryLibrary(p.Project.MemoryLibraryIDs, libraryID) {
			return true
		}
	}
	return false
}

func normalizeFileReference(value string) (string, error) {
	if !utf8.ValidString(value) || utf8.RuneCountInString(value) > 512 || strings.ContainsFunc(value, unicode.IsControl) {
		return "", invalid("File references require a safe relative path of 1..512 characters.")
	}
	value = strings.TrimSuffix(strings.ReplaceAll(value, `\`, "/"), "/")
	if value == "" || strings.HasPrefix(value, "/") || strings.Contains(value, ":") {
		return "", invalid("File references must be relative workspace paths.")
	}
	for _, part := range strings.Split(value, "/") {
		if part == "" || part == "." || part == ".." {
			return "", invalid("File references cannot contain empty, . or .. path segments.")
		}
	}
	return value, nil
}
func fileReferences(refs []ResourceReference) []string {
	var files []string
	seen := map[string]bool{}
	for _, ref := range refs {
		if ref.Kind == "file" && !seen[ref.ID] {
			files = append(files, ref.ID)
			seen[ref.ID] = true
		}
	}
	return files
}
