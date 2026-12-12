package tableshttp

import (
	"encoding/json"
	"net/http"

	"github.com/ai-builder/controller/internal/capabilities/tables"
)

type publicTableInput struct {
	VisitorID   string `json:"visitorId"`
	VisitorName string `json:"visitorName,omitempty"`
	ViewToken   string `json:"viewToken,omitempty"`
}

func splitPublicTableInput(raw []byte) (publicTableInput, []byte, error) {
	var input publicTableInput
	var fields map[string]json.RawMessage
	if err := decodeBody(raw, &fields); err != nil {
		return input, nil, err
	}
	keys := map[string]*string{"visitorId": &input.VisitorID, "visitorName": &input.VisitorName, "viewToken": &input.ViewToken}
	for key, destination := range keys {
		if value, ok := fields[key]; ok {
			if json.Unmarshal(value, destination) != nil {
				return input, nil, invalid("Use string visitorId, visitorName and viewToken.")
			}
			delete(fields, key)
		}
	}
	if !safeID(input.VisitorID) || !tables.ValidVisitorName(input.VisitorName) {
		return input, nil, invalid("Provide a safe visitorId and an optional visitorName.")
	}
	rest, err := json.Marshal(fields)
	return input, rest, err
}

func (s *Handler) PublicTable(w http.ResponseWriter, r *http.Request, action string) {
	w.Header().Set("Referrer-Policy", "no-referrer")
	if s.tables == nil {
		writeError(w, TablesUnconfigured())
		return
	}
	if r.Header.Get("Origin") != "" {
		if err := s.control.Browser(r); err != nil {
			writeError(w, err)
			return
		}
	}
	raw, err := ReadBody(w, r)
	if err != nil {
		writeError(w, err)
		return
	}
	input, body, err := splitPublicTableInput(raw)
	if err != nil {
		writeError(w, err)
		return
	}
	secret := r.PathValue("token")
	if !tables.TableIDs([]string{secret}, "tsharetok_") {
		writeError(w, shareExpired())
		return
	}
	ctx := r.Context()
	share, err := s.tables.PublicShare(ctx, secret)
	if err != nil {
		writeError(w, tables.Error(err))
		return
	}
	viewer := "public:" + input.VisitorID
	a := tables.Actor{UserID: viewer, Share: &share}
	if action != "open" {
		Token := input.ViewToken
		if header := r.Header.Get("X-Share-View-Token"); header != "" {
			Token = header
		}
		if !s.tables.ValidateView(share, Token, viewer) {
			writeError(w, tables.TableViewRequired())
			return
		}
	}
	needCols := action == "query" || action == "open" && share.ContentMode == "live"
	t, err := s.tables.Schema(ctx, share.TableID, needCols)
	if err != nil {
		writeError(w, tables.Error(err))
		return
	}
	var result any
	status := 200
	switch action {
	case "open":
		var focus tables.TablePresenceInput
		if err = decodeBody(body, &focus); err != nil {
			break
		}
		share, err = s.tables.CountView(ctx, share)
		if err != nil {
			break
		}
		t, err = s.tables.PublicSchema(ctx, a, t)
		if err != nil {
			break
		}
		share.OwnerID, t.OwnerID, t.ProjectID = "", "", ""
		result = map[string]any{"table": t, "share": share, "viewToken": s.control.Sign(share.ID, t.ID, viewer), "permissions": a.Permissions(t)}
	case "query":
		var q tables.TableQuery
		if err = decodeBody(body, &q); err != nil {
			break
		}
		var page tables.TablePage
		page, err = s.tables.QueryTable(ctx, a, t, q)
		for i := range page.Rows {
			page.Rows[i].UpdatedBy, page.Rows[i].ClaimedBy, page.Rows[i].LeaseUntil = "", "", nil
		}
		result = page
	case "presence":
		var focus tables.TablePresenceInput
		if err = decodeBody(body, &focus); err != nil {
			break
		}
		roomID := t.ID
		permLabel := "read"
		if share.ContentMode == "snapshot" {
			roomID = "snapshot:" + share.ID
		} else if share.Permission == "write" {
			permLabel = "write"
		}
		result, err = s.tables.TableViewers(roomID, t.ID, viewer, input.VisitorName, permLabel, true, true, &focus, s.now())
	default:
		var rows tables.TableRowsInput
		rows, err = tables.DecodeTableRowsInput(body)
		if err != nil {
			break
		}
		if action == "append" {
			rows.AppendKey, err = readTableAppendKey(r, raw)
			if err != nil {
				break
			}
		}
		status, result, err = s.tables.WriteRows(ctx, a, t.ID, action, rows)
	}
	writeTableResult(w, status, result, err)
}

func (s *Handler) PublicAsset(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Referrer-Policy", "no-referrer")
	if s.tables == nil {
		writeError(w, TablesUnconfigured())
		return
	}
	secret := r.PathValue("token")
	assetID := r.PathValue("assetId")
	query := r.URL.Query()
	visitorID := query.Get("visitorId")
	viewToken := query.Get("viewToken")
	rowID := query.Get("rowId")
	if !tables.TableIDs([]string{secret}, "tsharetok_") || !tables.TableIDs([]string{assetID}, "asset_") || !tables.TableIDs([]string{rowID}, "row_") || !safeID(visitorID) {
		writeError(w, missing())
		return
	}
	ctx := r.Context()
	share, err := s.tables.PublicShare(ctx, secret)
	if err != nil {
		writeError(w, tables.Error(err))
		return
	}
	if !s.tables.ValidateView(share, viewToken, "public:"+visitorID) {
		writeError(w, tables.TableViewRequired())
		return
	}
	if err := s.tables.AuthorizeSharedAsset(ctx, share, rowID, assetID); err != nil {
		writeError(w, tables.Error(err))
		return
	}

	s.control.Attachment(w, assetID, query.Get("preview") == "1")
}
