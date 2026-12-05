package agentplatform

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
)

type tableQuery struct {
	Filter        *tableFilter `json:"filter,omitempty"`
	Sort          []tableSort  `json:"sort,omitempty"`
	SelectColumns *[]string    `json:"selectColumns,omitempty"`
	Cursor        string       `json:"cursor,omitempty"`
	Offset        int64        `json:"offset,omitempty"`
	Limit         int          `json:"limit,omitempty"`
	MinRevision   int64        `json:"minRevision,omitempty"`
}

const gridRelationPreviewLimit = 12
const drawerRelationPreviewLimit = 100
const tableSampleSize = 500

func resolveSelectedColumns(t TableSummary, requested *[]string) (map[string]bool, []string, []string, error) {
	var selectedSet map[string]bool
	if requested != nil {
		selectedSet = make(map[string]bool, len(*requested))
		for _, key := range *requested {
			idx, err := t.column(key)
			if err != nil {
				return nil, nil, nil, err
			}
			selectedSet[t.Columns[idx].ID] = true
		}
	}
	totalStored := 0
	storedColIDs := make([]string, 0, len(t.Columns))
	relNeededSet := map[string]bool{}
	for _, c := range t.Columns {
		if c.Type != "relation" && c.Type != "lookup" {
			totalStored++
		}
		if selectedSet != nil && !selectedSet[c.ID] {
			continue
		}
		switch c.Type {
		case "relation":
			relNeededSet[c.ID] = true
		case "lookup":
			if c.Config.RelationColID != "" {
				relNeededSet[c.Config.RelationColID] = true
			}
		default:
			storedColIDs = append(storedColIDs, c.ID)
		}
	}
	relColIDs := make([]string, 0, len(relNeededSet))
	for cid := range relNeededSet {
		relColIDs = append(relColIDs, cid)
	}
	slices.Sort(relColIDs)
	if len(storedColIDs) == totalStored {
		storedColIDs = nil
	}
	return selectedSet, storedColIDs, relColIDs, nil
}

type tableSort struct {
	ColumnID  string `json:"columnId,omitempty"`
	Column    string `json:"column,omitempty"`
	Direction string `json:"direction,omitempty"`
	Order     string `json:"order,omitempty"`
}

func (s tableSort) key() string {
	if s.ColumnID != "" {
		return s.ColumnID
	}
	return s.Column
}

type tableFilter struct {
	Logic      string        `json:"logic,omitempty"`
	Conditions []tableFilter `json:"conditions,omitempty"`
	ColumnID   string        `json:"columnId,omitempty"`
	Column     string        `json:"column,omitempty"`
	Op         string        `json:"op,omitempty"`
	Operator   string        `json:"operator,omitempty"`
	Value      any           `json:"value,omitempty"`
	Values     []any         `json:"values,omitempty"`
}

type tablePage struct {
	Rows       []TableRow    `json:"rows"`
	NextCursor string        `json:"nextCursor"`
	HasMore    bool          `json:"hasMore"`
	Total      int64         `json:"total"`
	TotalExact bool          `json:"totalExact"`
	Revision   int64         `json:"revision"`
	Columns    []TableColumn `json:"columns,omitempty"`
}

type tableSearchStatus struct {
	TimedOut bool `json:"timed_out"`
	Shards   struct {
		Failed int `json:"failed"`
	} `json:"_shards"`
}

func (s *tableSearchStatus) checkSearchResult() error {
	if s.TimedOut || s.Shards.Failed > 0 {
		return errors.New("Elasticsearch returned incomplete search results")
	}
	return nil
}

type tableSearchHit struct {
	Source struct {
		ID string `json:"row_id"`
	} `json:"_source"`
	Fields struct {
		RowID []string `json:"row_id"`
	} `json:"fields"`
	Sort []json.RawMessage `json:"sort"`
}

func (h tableSearchHit) rowID() string {
	if len(h.Fields.RowID) > 0 && h.Fields.RowID[0] != "" {
		return h.Fields.RowID[0]
	}
	return h.Source.ID
}

type tableSearchResult struct {
	tableSearchStatus
	Hits struct {
		Total struct {
			Value    int64  `json:"value"`
			Relation string `json:"relation"`
		} `json:"total"`
		Rows []tableSearchHit `json:"hits"`
	} `json:"hits"`
}

func tableQueryLimit(limit int) (int, error) {
	if limit == 0 {
		return 100, nil
	}
	if limit < 1 || limit > 1000 {
		return 0, invalid("Query limit must be between 1 and 1000.")
	}
	return limit, nil
}

func esTerm(field string, value any) map[string]any {
	return map[string]any{"term": map[string]any{field: value}}
}

func esBool(key string, clauses ...any) map[string]any {
	return map[string]any{"bool": map[string]any{key: clauses}}
}

var tableWildcardEscape = strings.NewReplacer("\\", "\\\\", "*", "\\*", "?", "\\?")

// ES 7's case-insensitive term only folds ASCII. For singleton values (which
// have no bigrams), also recognize Unicode spellings with the same lowercase.
var tableUnicodeLowerVariants = func() map[rune][]rune {
	m := make(map[rune][]rune)
	for _, cr := range unicode.CaseRanges {
		for r := rune(cr.Lo); r <= rune(cr.Hi); r++ {
			lower := unicode.ToLower(r)
			if r > unicode.MaxASCII && r != lower {
				m[lower] = append(m[lower], r)
			}
		}
	}
	return m
}()

func esContains(field, word string) map[string]any {
	if utf8.RuneCountInString(word) == 1 {
		r, _ := utf8.DecodeRuneInString(word)
		lower := unicode.ToLower(r)
		// Every rune in a multi-rune value appears at one end of a bigram.
		// Only single-rune values need the keyword field (which has ignore_above).
		should := []any{
			map[string]any{"prefix": map[string]any{field: string(lower)}},
			map[string]any{"wildcard": map[string]any{field: "?" + tableWildcardEscape.Replace(string(lower))}},
			esTerm(field+".raw", map[string]any{"value": word, "case_insensitive": true}),
		}
		if r > unicode.MaxASCII && r != lower {
			var value any = string(lower)
			if lower <= unicode.MaxASCII {
				value = map[string]any{"value": value, "case_insensitive": true}
			}
			should = append(should, esTerm(field+".raw", value))
		}
		for _, alt := range tableUnicodeLowerVariants[lower] {
			if alt != r {
				should = append(should, esTerm(field+".raw", string(alt)))
			}
		}
		return map[string]any{"bool": map[string]any{"should": should, "minimum_should_match": 1}}
	}
	return map[string]any{"match_phrase": map[string]any{field: map[string]any{"query": word, "slop": 0}}}
}

func tableSearchField(c TableColumn) string {
	if prefix, _ := tableSlotPrefix(c.Type); prefix == "txt" {
		return c.ESSlot + ".raw"
	}
	return c.ESSlot
}

func tableFilterOperand(c TableColumn, value any) (any, error) {
	switch c.Type {
	case "date", "datetime":
		if dt, ok := tableDate(c.Type, value); ok {
			return dt.UnixMilli(), nil
		}
	case "multi_select":
		if label, ok := value.(string); ok {
			return tableSelection(&c, label, false)
		}
	case "relation":
		if id, ok := value.(string); ok && tableIDs([]string{id}, "row_") {
			return id, nil
		}
	case "attachment", "image", "json", "lookup":
		return nil, invalid("Use is_empty or is_not_empty on this column.")
	case "number", "boolean", "single_select":
		if !tableEmpty(value) {
			return normalizeTableCell(&c, value, false)
		}
	default:
		if text, ok := value.(string); ok && text != "" {
			return text, nil
		}
	}
	return nil, invalid("Invalid filter value for column " + c.Name + ".")
}

func (d *tableStore) compileTableFilter(ctx context.Context, t TableSummary, targets map[string]TableSummary, f *tableFilter) (any, error) {
	if f == nil {
		return nil, nil
	}
	if f.ColumnID == "" && f.Column == "" {
		logic := f.Logic
		if logic == "" {
			logic = f.Op
		}
		if logic == "" {
			logic = "and"
		}
		var conditions []any
		for i := range f.Conditions {
			clause, err := d.compileTableFilter(ctx, t, targets, &f.Conditions[i])
			if err != nil {
				return nil, err
			}
			if clause != nil {
				conditions = append(conditions, clause)
			}
		}
		if logic != "and" && logic != "or" {
			return nil, invalid("Filter groups use and or or.")
		}
		if len(conditions) == 0 {
			return nil, nil
		}
		if logic == "and" {
			return esBool("filter", conditions...), nil
		}
		return esBool("should", conditions...), nil
	}
	key := f.ColumnID
	if key == "" {
		key = f.Column
	}
	i, err := t.column(key)
	if err != nil {
		return nil, err
	}
	c := t.Columns[i]
	op := f.Op
	if op == "" {
		op = f.Operator
	}
	target, err := requireTableColumnTarget(t, c, targets)
	if err != nil {
		return nil, err
	}
	field := tableSearchField(c)
	if field == "" {
		return nil, invalid("Computed lookup columns cannot be searched.")
	}
	if op == "is_empty" || op == "is_not_empty" {
		exists := map[string]any{"exists": map[string]any{"field": c.ESSlot}}
		if op == "is_empty" {
			return esBool("must_not", exists), nil
		}
		return exists, nil
	}
	if c.Type == "relation" && op == "linked_title_contains" {
		word, ok := f.Value.(string)
		if !ok || word == "" {
			return nil, invalid("linked_title_contains requires text.")
		}
		return d.linkedTitles(ctx, target, field, word)
	}
	switch op {
	case "contains", "not_contains", "starts_with":
		word, ok := f.Value.(string)
		if !ok || word == "" || field != c.ESSlot+".raw" {
			return nil, invalid(op + " requires a nonempty text value and a text column.")
		}
		if op == "starts_with" {
			return map[string]any{"prefix": map[string]any{field: word}}, nil
		}
		clause := esContains(c.ESSlot, word)
		if op == "not_contains" {
			return esBool("must_not", clause), nil
		}
		return clause, nil
	case "eq", "neq":
		value, err := tableFilterOperand(c, f.Value)
		if err != nil {
			return nil, err
		}
		term := esTerm(field, value)
		if op == "neq" {
			return esBool("must_not", term), nil
		}
		return term, nil
	case "between", "gt", "gte", "lt", "lte":
		if c.Type != "number" && c.Type != "date" && c.Type != "datetime" {
			return nil, invalid("Ranges require a number, date or datetime column.")
		}
		if op == "between" {
			values, err := tableFilterValues(c, f)
			if err != nil {
				return nil, err
			}
			if len(values) != 2 {
				return nil, invalid("between requires two bounds.")
			}
			return map[string]any{"range": map[string]any{field: map[string]any{"gte": values[0], "lte": values[1]}}}, nil
		}
		value, err := tableFilterOperand(c, f.Value)
		if err != nil {
			return nil, err
		}
		return map[string]any{"range": map[string]any{field: map[string]any{op: value}}}, nil
	case "in", "has_any", "has_all", "links_to":
		if op == "links_to" && c.Type != "relation" || (op == "has_any" || op == "has_all") && c.Type != "multi_select" && c.Type != "relation" {
			return nil, invalid("Use links_to on a relation, and has_any or has_all on a multi-select or relation.")
		}
		values, err := tableFilterValues(c, f)
		if err != nil {
			return nil, err
		}
		if len(values) == 0 {
			return nil, invalid(op + " requires at least one value.")
		}
		if op == "has_all" {
			clauses := make([]any, 0, len(values))
			for _, v := range values {
				clauses = append(clauses, esTerm(field, v))
			}
			return esBool("filter", clauses...), nil
		}
		return map[string]any{"terms": map[string]any{field: values}}, nil
	default:
		return nil, invalid("Unsupported table query operator.")
	}
}

func tableFilterValues(c TableColumn, f *tableFilter) ([]any, error) {
	values := f.Values
	if len(values) == 0 {
		switch value := f.Value.(type) {
		case []any:
			values = value
		case nil:
		default:
			values = []any{value}
		}
	}
	result := make([]any, 0, len(values))
	for _, v := range values {
		value, err := tableFilterOperand(c, v)
		if err != nil {
			return nil, err
		}
		result = append(result, value)
	}
	return result, nil
}

func (d *tableStore) linkedTitles(ctx context.Context, target TableSummary, field, word string) (any, error) {
	// target comes exclusively from this request's ACL-checked metadata.
	cacheKey := tableTitleKey{target.ID, digest([]byte(word)), target.Revision}
	canCache := d.isTableESRevisionVisible(target.ID, target.Revision)
	if canCache {
		if ids, ok := d.titleCache.get(cacheKey); ok {
			return linkedTitleClause(field, ids), nil
		}
	}
	query := esBool("filter", esTerm("table_id", target.ID), esBool("must_not", esTerm("deleted", true)), esContains("txt_0", word))
	body := map[string]any{"query": query, "sort": []string{"row_seq"}, "size": 10000, "_source": []string{"row_id"}, "track_total_hits": false}
	var matches [][]string
	var size int
	for len(matches) < 6 {
		res, err := d.searchTableIndex(ctx, target, 0, body, false)
		if err != nil {
			return nil, err
		}
		if len(res.Hits.Rows) == 0 {
			break
		}
		ids := make([]string, 0, len(res.Hits.Rows))
		for _, hit := range res.Hits.Rows {
			ids = append(ids, hit.rowID())
		}
		matches = append(matches, ids)
		size += len(ids)
		if len(res.Hits.Rows) < 10000 {
			break
		}
		body["search_after"] = res.Hits.Rows[len(res.Hits.Rows)-1].Sort
	}
	if canCache && size <= tableTitleCacheMaxIDs && d.isTableESRevisionVisible(target.ID, target.Revision) {
		d.titleCache.put(cacheKey, matches, tableTitleCacheLimit)
	}
	return linkedTitleClause(field, matches), nil
}

func linkedTitleClause(field string, matches [][]string) any {
	if len(matches) == 0 {
		return map[string]any{"match_none": map[string]any{}}
	}
	clauses := make([]any, 0, len(matches))
	for _, ids := range matches {
		clauses = append(clauses, map[string]any{"terms": map[string]any{field: ids}})
	}
	return esBool("should", clauses...)
}

func (d *tableStore) searchTableIndex(ctx context.Context, t TableSummary, minRev int64, body any, requestCache bool) (tableSearchResult, error) {
	pair, err := d.searchTablePageAndCount(ctx, t, minRev, body, nil, requestCache)
	return pair.page, err
}

func (d *tableStore) searchTablePageAndCount(ctx context.Context, t TableSummary, minRev int64, pageBody, countBody any, requestCache bool) (tableSearchPair, error) {
	page, err := json.Marshal(pageBody)
	if err != nil {
		return tableSearchPair{}, err
	}
	var count []byte
	if countBody != nil {
		count, err = json.Marshal(countBody)
		if err != nil {
			return tableSearchPair{}, err
		}
	}
	path := tableSearchPath(t.ID)
	if requestCache {
		path += "&request_cache=true"
	}
	heavy := t.RowEstimate >= tableHeavySearchRows
	key := fmt.Sprintf("%s|%d|%t|%s|%s", path, minRev, heavy, digest(page), digest(count))
	return d.searchFlight.do(ctx, key, func(ctx context.Context) (tableSearchPair, error) {
		if heavy {
			release, err := d.enterHeavySearch(ctx)
			if err != nil {
				return tableSearchPair{}, err
			}
			defer release()
		}
		ctx, cancel := context.WithTimeout(ctx, tableSearchTimeout)
		defer cancel()
		search := func(raw []byte, result *tableSearchResult) error {
			if err := d.esRequest(ctx, "POST", path, "application/json", raw, result); err != nil {
				return err
			}
			return result.checkSearchResult()
		}
		var pair tableSearchPair
		var wg sync.WaitGroup
		var countErr error
		if count != nil {
			wg.Go(func() {
				countErr = search(count, &pair.count)
				if countErr != nil {
					cancel()
				}
			})
		}
		pageErr := search(page, &pair.page)
		if pageErr != nil {
			cancel()
		}
		wg.Wait()
		return pair, errors.Join(pageErr, countErr)
	})
}

func tableSearchPath(id string) string {
	return "/" + tableIndex + "/_search?routing=" + url.QueryEscape(id)
}

func (d *tableStore) searchTableJSON(ctx context.Context, t TableSummary, body any, result interface{ checkSearchResult() error }) error {
	if t.RowEstimate >= tableHeavySearchRows {
		release, err := d.enterHeavySearch(ctx)
		if err != nil {
			return err
		}
		defer release()
	}
	if err := d.esJSON(ctx, "POST", tableSearchPath(t.ID), body, result); err != nil {
		return err
	}
	return result.checkSearchResult()
}

func encodeTableCursor(values []json.RawMessage) string {
	raw, _ := json.Marshal(values)
	return base64.RawURLEncoding.EncodeToString(raw)
}

func decodeTableCursor(value string, n int) ([]json.RawMessage, error) {
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	var values []json.RawMessage
	if err != nil || json.Unmarshal(decoded, &values) != nil || len(values) != n {
		return nil, invalid("Invalid table cursor for this sort order.")
	}
	var tie int64
	if json.Unmarshal(values[n-1], &tie) != nil || tie < 1 {
		return nil, invalid("The table cursor must end in a row sequence.")
	}
	return values, nil
}

func compileTableSort(t TableSummary, targets map[string]TableSummary, spec []tableSort) ([]any, error) {
	result := make([]any, 0, len(spec)+1)
	tie := "asc"
	for _, sort := range spec {
		key := sort.key()
		direction := sort.Direction
		if direction == "" {
			direction = sort.Order
		}
		if direction == "" {
			direction = "asc"
		}
		if direction != "asc" && direction != "desc" {
			return nil, invalid("Sort direction must be asc or desc.")
		}
		if key == "_seq" || key == "row_seq" {
			tie = direction
			continue
		}
		i, err := t.column(key)
		if err != nil {
			return nil, err
		}
		c := t.Columns[i]
		if _, err := requireTableColumnTarget(t, c, targets); err != nil {
			return nil, err
		}
		if c.ESSlot == "" {
			return nil, invalid("Computed lookup columns cannot be sorted.")
		}
		prefix, _ := tableSlotPrefix(c.Type)
		unmapped := "keyword"
		switch prefix {
		case "num":
			unmapped = "double"
		case "ts":
			unmapped = "long"
		case "bool", "has":
			unmapped = "boolean"
		}
		result = append(result, map[string]any{tableSearchField(c): map[string]any{"order": direction, "missing": "_last", "unmapped_type": unmapped}})
	}
	return append(result, map[string]any{"row_seq": tie}), nil
}

func (d *tableStore) queryTable(ctx context.Context, a tableActor, t TableSummary, q tableQuery) (tablePage, error) {
	limit, err := tableQueryLimit(q.Limit)
	if err != nil {
		return tablePage{}, err
	}
	if q.Offset < 0 {
		return tablePage{}, invalid("Query offset must be nonnegative.")
	}
	if q.Offset > 0 && q.Cursor != "" {
		return tablePage{}, invalid("Provide either cursor or offset, not both.")
	}
	live := a.share == nil || a.share.ContentMode != "snapshot"
	if live && q.Filter == nil && !slices.ContainsFunc(q.Sort, func(s tableSort) bool {
		key := s.key()
		return key != "_seq" && key != "row_seq"
	}) {
		sorts, err := compileTableSort(t, nil, q.Sort)
		if err != nil {
			return tablePage{}, err
		}
		if field, tieDir := extractSortEntry(sorts[0]); len(sorts) == 1 && field == "row_seq" && (tieDir == "asc" || tieDir == "desc") {
			page, handled, err := d.queryTableByRowSeq(ctx, a, t, q, limit, tieDir)
			if handled || err != nil {
				return page, err
			}
		}
	}
	if q.MinRevision > t.Revision {
		// A client may have received a newer revision from another Controller.
		var err error
		t, err = d.cachedTableAtRevision(ctx, t.ID, true, q.MinRevision)
		if err != nil {
			return tablePage{}, err
		}
		if q.MinRevision > t.Revision {
			return tablePage{}, invalid("minRevision exceeds the current table revision.")
		}
	}
	selectedSet, storedColIDs, neededRelColIDs, err := resolveSelectedColumns(t, q.SelectColumns)
	if err != nil {
		return tablePage{}, err
	}
	if !live {
		return d.queryTableSnapshot(ctx, *a.share, q, limit)
	}
	if err = d.waitTableRevision(ctx, t.ID, q.MinRevision); err != nil {
		return tablePage{}, err
	}
	targets, err := d.visibleTableTargets(ctx, d.pg, a, t)
	if err != nil {
		return tablePage{}, err
	}
	filter, err := d.compileTableFilter(ctx, t, targets, q.Filter)
	if err != nil {
		return tablePage{}, err
	}
	sorts, err := compileTableSort(t, targets, q.Sort)
	if err != nil {
		return tablePage{}, err
	}
	clauses := []any{esTerm("table_id", t.ID), esBool("must_not", esTerm("deleted", true))}
	if filter != nil {
		clauses = append(clauses, filter)
	}
	var knownTotal int64
	var knownExact bool
	var useKnownTotal bool
	query := esBool("filter", clauses...)
	body := map[string]any{
		"query": query, "sort": sorts, "size": limit + 1, "track_total_hits": q.Cursor == "",
		"_source": false, "stored_fields": "_none_", "docvalue_fields": []string{"row_id"},
	}
	if q.Cursor != "" {
		cursor, err := decodeTableCursor(q.Cursor, len(sorts))
		if err != nil {
			return tablePage{}, err
		}
		body["search_after"] = cursor
	} else if q.Offset > 0 {
		if q.Offset <= 10000-int64(limit)-1 {
			body["from"] = q.Offset
		} else {
			deepTotal, deepExact, searchAfter, empty, err := d.resolveDeepOffset(ctx, t, q.MinRevision, clauses, sorts, q.Offset)
			if err != nil {
				return tablePage{}, err
			}
			if empty {
				return tablePage{Rows: []TableRow{}, Total: deepTotal, TotalExact: deepExact, Revision: t.Revision, Columns: safeTableColumnsFromTargets(t, targets)}, nil
			}
			knownTotal, knownExact, useKnownTotal = deepTotal, deepExact, true
			body["track_total_hits"] = false
			if len(searchAfter) > 0 {
				body["search_after"] = searchAfter
			}
		}
	}
	primaryField, _ := extractSortEntry(sorts[0])
	useRowEstimate := filter == nil && q.Cursor == "" && !useKnownTotal &&
		primaryField != "row_seq" && d.isTableESRevisionVisible(t.ID, t.Revision)
	if useRowEstimate {
		// Live tables update this count in the same PG transaction as the
		// rows and revision. Snapshots return above with their own count.
		knownTotal, knownExact, useKnownTotal = t.RowEstimate, true, true
		body["track_total_hits"] = false
	}
	// The compiled filter includes the resolved IDs for linked-title
	// predicates, not a caller's untrusted filter or permission decision.
	countKey, countCacheable := d.tableCountCacheKey(t, query, q.Cursor == "" && !useKnownTotal)
	var cachedCount bool
	if countCacheable {
		if total, ok := d.countCache.get(countKey); ok {
			knownTotal, knownExact, useKnownTotal = total, true, true
			body["track_total_hits"] = false
			cachedCount = true
		}
	}
	splitCount := q.Cursor == "" && !useKnownTotal &&
		(primaryField == "row_seq" || strings.HasPrefix(primaryField, "num_") || strings.HasPrefix(primaryField, "ts_"))
	var countBody any
	if splitCount {
		body["track_total_hits"] = false
		countBody = map[string]any{"query": query, "size": 0, "track_total_hits": true}
	}
	pair, err := d.searchTablePageAndCount(ctx, t, q.MinRevision, body, countBody, splitCount)
	if err != nil {
		return tablePage{}, err
	}
	res := pair.page
	if splitCount {
		knownTotal, knownExact = pair.count.Hits.Total.Value, pair.count.Hits.Total.Relation == "eq"
	}
	hits := res.Hits.Rows
	pageTotal := res.Hits.Total.Value
	pageExact := res.Hits.Total.Relation == "eq"
	if useKnownTotal || splitCount {
		pageTotal, pageExact = knownTotal, knownExact
	}
	consistentWindow := int64(len(hits)) == min(int64(limit+1), max(0, pageTotal-q.Offset))
	if (useRowEstimate || cachedCount) && !consistentWindow {
		// ES is not a revision-pinned snapshot. A concurrent write (or a
		// permanently rejected document) can make the hit window disagree.
		pageExact = false
	}
	if countCacheable && !cachedCount && pageExact && consistentWindow && d.isTableESRevisionVisible(t.ID, t.Revision) {
		d.countCache.put(countKey, pageTotal, tableCountCacheLimit)
	}
	result := tablePage{Rows: []TableRow{}, HasMore: len(hits) > limit, Total: pageTotal, TotalExact: pageExact, Revision: t.Revision}
	if result.HasMore {
		hits = hits[:limit]
		result.NextCursor = encodeTableCursor(hits[len(hits)-1].Sort)
	}
	ids := make([]string, 0, len(hits))
	for _, hit := range hits {
		ids = append(ids, hit.rowID())
	}
	hasLinkedCols := slices.ContainsFunc(t.Columns, func(c TableColumn) bool {
		if selectedSet != nil && !selectedSet[c.ID] {
			return false
		}
		return c.Type == "relation" || c.Type == "lookup"
	})
	var (
		rows       []TableRow
		rowsErr    error
		links      map[string]map[string][]tableLink
		linkCounts map[string]map[string]int
		linksErr   error
		postWG     sync.WaitGroup
	)
	postWG.Add(1)
	go func() {
		defer postWG.Done()
		rows, rowsErr = fetchTableRowsProjected(ctx, d.pg, t.ID, ids, storedColIDs)
	}()
	if len(ids) > 0 && hasLinkedCols && len(targets) > 0 {
		postWG.Add(1)
		go func() {
			defer postWG.Done()
			links, linkCounts, linksErr = loadTableLinksBounded(ctx, d.pg, t.ID, ids, neededRelColIDs, gridRelationPreviewLimit, 0)
		}()
	}
	postWG.Wait()
	if rowsErr != nil {
		return result, rowsErr
	}
	if linksErr != nil {
		return result, linksErr
	}
	if len(rows) > 0 && (hasLinkedCols || storedColIDs == nil && selectedSet != nil) {
		if err = d.hydrateTableRowsWithTargetsBounded(ctx, d.pg, t, rows, targets, links, linkCounts, selectedSet); err != nil {
			return result, err
		}
	}
	byID := make(map[string]TableRow, len(rows))
	for _, row := range rows {
		byID[row.ID] = row
	}
	for _, id := range ids {
		if row, ok := byID[id]; ok {
			result.Rows = append(result.Rows, row)
		}
	}
	if len(result.Rows) != len(ids) {
		result.TotalExact = false
	}
	result.Columns = safeTableColumnsFromTargets(t, targets)
	return result, nil
}

func (d *tableStore) queryTableByRowSeq(ctx context.Context, a tableActor, t TableSummary, q tableQuery, limit int, order string) (tablePage, bool, error) {
	tx, err := d.pg.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return tablePage{}, false, err
	}
	defer tx.Rollback(ctx)
	var revision, rowEst, nextSeq, schemaVersion int64
	err = tx.QueryRow(ctx, `SELECT revision, row_estimate, next_row_seq, schema_version
		FROM aib_data_tables WHERE id=$1`, t.ID).Scan(&revision, &rowEst, &nextSeq, &schemaVersion)
	if errors.Is(err, pgx.ErrNoRows) {
		return tablePage{}, false, missing()
	}
	if err != nil {
		return tablePage{}, false, err
	}
	if q.MinRevision > revision {
		if err := tx.Rollback(ctx); err != nil {
			return tablePage{}, false, err
		}
		latest, err := loadTable(ctx, d.pg, t.ID, false)
		if err != nil {
			return tablePage{}, false, err
		}
		if q.MinRevision > latest.Revision {
			return tablePage{}, false, invalid("minRevision exceeds the current table revision.")
		}
		return d.queryTableByRowSeq(ctx, a, t, q, limit, order)
	}
	if q.Offset > 10000 && (rowEst <= 0 || rowEst != nextSeq-1) {
		return tablePage{}, false, nil
	}
	if t.SchemaVersion != schemaVersion {
		t.Columns, err = loadTableColumns(ctx, tx, t.ID)
		if err != nil {
			return tablePage{}, false, err
		}
	}
	t.Revision, t.RowEstimate, t.nextSeq, t.SchemaVersion = revision, rowEst, nextSeq, schemaVersion
	selected, stored, relCols, err := resolveSelectedColumns(t, q.SelectColumns)
	if err != nil {
		return tablePage{}, false, err
	}
	result := tablePage{Rows: []TableRow{}, Total: rowEst, TotalExact: true, Revision: revision}
	if q.Offset < rowEst || q.Cursor != "" {
		var tieSeq int64
		offset := q.Offset
		if q.Cursor != "" {
			cursor, err := decodeTableCursor(q.Cursor, 1)
			if err != nil {
				return tablePage{}, false, err
			}
			// decodeTableCursor validates that the last sort value is a positive int64.
			tieSeq, _ = strconv.ParseInt(string(cursor[0]), 10, 64)
		} else if q.Offset > 0 && rowEst > 0 && rowEst == nextSeq-1 {
			tieSeq, offset = q.Offset, 0
			if order == "desc" {
				tieSeq = rowEst - q.Offset + 1
			}
		}
		args := []any{t.ID, limit + 1, offset}
		where := "table_id=$1"
		if tieSeq > 0 {
			comparison := ">"
			if order == "desc" {
				comparison = "<"
			}
			where += " AND row_seq" + comparison + "$4"
			args = append(args, tieSeq)
		}
		fields, args := projectTableRowFields(args, stored)
		rows, err := tx.Query(ctx, "SELECT "+fields+" FROM aib_data_rows WHERE "+where+" ORDER BY row_seq "+order+" LIMIT $2 OFFSET $3", args...)
		if err != nil {
			return tablePage{}, false, err
		}
		result.Rows, err = pgx.CollectRows(rows, scanTableRow)
		if err != nil {
			return tablePage{}, false, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return tablePage{}, false, err
	}
	d.refreshCachedTableRows(t)
	if len(result.Rows) > limit {
		result.HasMore = true
		result.Rows = result.Rows[:limit]
		result.NextCursor = encodeTableCursor([]json.RawMessage{strconv.AppendInt(nil, result.Rows[limit-1].RowSeq, 10)})
	}
	targets, err := d.visibleTableTargets(ctx, d.pg, a, t)
	if err != nil {
		return tablePage{}, false, err
	}
	if len(result.Rows) > 0 && (len(relCols) > 0 || stored == nil && selected != nil) {
		var links map[string]map[string][]tableLink
		var counts map[string]map[string]int
		if len(relCols) > 0 && len(targets) > 0 {
			ids := make([]string, len(result.Rows))
			for i, row := range result.Rows {
				ids[i] = row.ID
			}
			links, counts, err = loadTableLinksBounded(ctx, d.pg, t.ID, ids, relCols, gridRelationPreviewLimit, 0)
			if err != nil {
				return tablePage{}, false, err
			}
		}
		if err := d.hydrateTableRowsWithTargetsBounded(ctx, d.pg, t, result.Rows, targets, links, counts, selected); err != nil {
			return tablePage{}, false, err
		}
	}
	result.Columns = safeTableColumnsFromTargets(t, targets)
	return result, true, nil
}

// The target comes from the schema, so an empty cell and a populated cell
// follow the same permission check.
func tableColumnTarget(t TableSummary, c TableColumn) (string, bool) {
	switch c.Type {
	case "relation":
		return c.Config.TargetTableID, true
	case "lookup":
		i, err := t.column(c.Config.RelationColID)
		if err == nil && t.Columns[i].Type == "relation" {
			return t.Columns[i].Config.TargetTableID, true
		}
		return "", true
	default:
		return "", false
	}
}

func (d *tableStore) readTableTarget(ctx context.Context, db tableDB, a tableActor, id string) (TableSummary, bool, error) {
	if id == "" {
		return TableSummary{}, false, nil
	}
	// A different Controller may have committed a newer target revision.
	target, err := loadTable(ctx, db, id, false)
	if err != nil {
		var api *apiError
		if errors.As(err, &api) && api.status == 404 {
			return TableSummary{}, false, nil
		}
		return TableSummary{}, false, err
	}
	return target, a.canRead(target), nil
}

func requireTableColumnTarget(t TableSummary, c TableColumn, targets map[string]TableSummary) (TableSummary, error) {
	id, linked := tableColumnTarget(t, c)
	if !linked {
		return TableSummary{}, nil
	}
	target, visible := targets[id]
	if !visible {
		return TableSummary{}, tableTargetForbidden()
	}
	return target, nil
}

func (d *tableStore) visibleTableTargets(ctx context.Context, db tableDB, a tableActor, t TableSummary) (map[string]TableSummary, error) {
	var ids []string
	seen := map[string]bool{}
	for _, c := range t.Columns {
		if id, linked := tableColumnTarget(t, c); linked && id != "" && !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	targets := map[string]TableSummary{}
	if len(ids) == 0 {
		return targets, nil
	}
	rows, err := db.Query(ctx, "SELECT "+tableFields+" FROM aib_data_tables WHERE id = ANY($1)", ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		target, err := scanTable(rows)
		if err != nil {
			return nil, err
		}
		if a.canRead(target) {
			targets[target.ID] = target
		}
	}
	return targets, rows.Err()
}

func (d *tableStore) safeTableColumns(ctx context.Context, db tableDB, a tableActor, t TableSummary) ([]TableColumn, error) {
	targets, err := d.visibleTableTargets(ctx, db, a, t)
	if err != nil {
		return nil, err
	}
	return safeTableColumnsFromTargets(t, targets), nil
}

func safeTableColumnsFromTargets(t TableSummary, targets map[string]TableSummary) []TableColumn {
	cols := slices.Clone(t.Columns)
	for i, c := range t.Columns {
		id, linked := tableColumnTarget(t, c)
		if _, visible := targets[id]; linked && !visible {
			cols[i].Config.TargetTableID = ""
			cols[i].Config.TargetColumnID = ""
		}
	}
	return cols
}

func redactTableCell(row *TableRow, c TableColumn) {
	if c.Type == "relation" {
		if row.Cells == nil {
			row.Cells = map[string]any{}
		}
		row.Cells[c.ID] = []tableLink{{Title: "受限关联", Restricted: true}}
	} else {
		delete(row.Cells, c.ID)
	}
}

func (d *tableStore) hydrateTableRows(ctx context.Context, db tableDB, a tableActor, t TableSummary, rows []TableRow) error {
	if len(rows) == 0 || !slices.ContainsFunc(t.Columns, func(c TableColumn) bool {
		return c.Type == "relation" || c.Type == "lookup"
	}) {
		return nil
	}
	targets, err := d.visibleTableTargets(ctx, db, a, t)
	if err != nil {
		return err
	}
	var links map[string]map[string][]tableLink
	if len(targets) > 0 {
		ids := make([]string, 0, len(rows))
		for _, row := range rows {
			ids = append(ids, row.ID)
		}
		links, err = loadTableLinks(ctx, db, t.ID, ids)
		if err != nil {
			return err
		}
	}
	return d.hydrateTableRowsWithTargetsBounded(ctx, db, t, rows, targets, links, nil, nil)
}

func (d *tableStore) fetchTableTargetRows(ctx context.Context, db tableDB, target TableSummary, ids, projected []string) ([]TableRow, error) {
	if d == nil || db != d.pg {
		return fetchTableRowsProjected(ctx, db, target.ID, ids, projected)
	}
	rows, missing := d.readCachedTargetRows(target, ids)
	if len(missing) == 0 {
		return rows, nil
	}
	tx, err := d.pg.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	var revision int64
	err = tx.QueryRow(ctx, "SELECT revision FROM aib_data_tables WHERE id=$1", target.ID).Scan(&revision)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	// A miss must not store newer cells under an older revision or mix revisions
	// with cached hits. The row read and the revision share a PG snapshot.
	if revision != target.Revision {
		return fetchTableRowsProjected(ctx, tx, target.ID, ids, projected)
	}
	fetched, err := fetchTableRows(ctx, tx, target.ID, missing)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	d.cacheTargetRows(target, fetched)
	return append(rows, fetched...), nil
}

func cloneTableLookupValue(value any) any {
	switch v := value.(type) {
	case map[string]any:
		copy := make(map[string]any, len(v))
		for key, cell := range v {
			copy[key] = cloneTableLookupValue(cell)
		}
		return copy
	case []any:
		copy := make([]any, len(v))
		for i, cell := range v {
			copy[i] = cloneTableLookupValue(cell)
		}
		return copy
	default:
		return value
	}
}

func (d *tableStore) hydrateTableRowsWithTargetsBounded(ctx context.Context, db tableDB, t TableSummary, rows []TableRow, targets map[string]TableSummary, links map[string]map[string][]tableLink, linkCounts map[string]map[string]int, selectedSet map[string]bool) error {
	targetIDs := map[string]map[string]bool{}
	for _, columns := range links {
		for _, values := range columns {
			for _, link := range values {
				if _, visible := targets[link.TableID]; !visible {
					continue
				}
				if targetIDs[link.TableID] == nil {
					targetIDs[link.TableID] = map[string]bool{}
				}
				targetIDs[link.TableID][link.RowID] = true
			}
		}
	}
	neededTargetCols := map[string]map[string]bool{}
	for id, target := range targets {
		neededTargetCols[id] = map[string]bool{}
		if target.PrimaryColID != "" {
			neededTargetCols[id][target.PrimaryColID] = true
		}
	}
	for _, c := range t.Columns {
		if selectedSet != nil && !selectedSet[c.ID] {
			continue
		}
		if c.Type == "lookup" && c.Config.TargetColumnID != "" {
			if id, linked := tableColumnTarget(t, c); linked && neededTargetCols[id] != nil {
				neededTargetCols[id][c.Config.TargetColumnID] = true
			}
		}
	}
	targetRows := map[tableOutboxKey]TableRow{}
	var mu sync.Mutex
	load := func(id string, set map[string]bool) error {
		values, err := d.fetchTableTargetRows(ctx, db, targets[id], sortedKeys(set), sortedKeys(neededTargetCols[id]))
		if err != nil {
			return err
		}
		mu.Lock()
		defer mu.Unlock()
		for _, row := range values {
			targetRows[tableOutboxKey{id, row.ID}] = row
		}
		return nil
	}
	if _, isTx := db.(pgx.Tx); isTx || len(targetIDs) <= 1 {
		for id, set := range targetIDs {
			if err := load(id, set); err != nil {
				return err
			}
		}
	} else {
		var firstErr error
		var wg sync.WaitGroup
		for id, set := range targetIDs {
			wg.Go(func() {
				if err := load(id, set); err != nil {
					mu.Lock()
					if firstErr == nil {
						firstErr = err
					}
					mu.Unlock()
				}
			})
		}
		wg.Wait()
		if firstErr != nil {
			return firstErr
		}
	}
	for i := range rows {
		row := &rows[i]
		for _, c := range t.Columns {
			if selectedSet != nil && !selectedSet[c.ID] {
				delete(row.Cells, c.ID)
				continue
			}
			id, linked := tableColumnTarget(t, c)
			if !linked {
				continue
			}
			target, visible := targets[id]
			if !visible {
				redactTableCell(row, c)
				continue
			}
			delete(row.Cells, c.ID)
			switch c.Type {
			case "relation":
				var refs []tableLink
				for _, link := range links[row.ID][c.ID] {
					value, exists := targetRows[tableOutboxKey{id, link.RowID}]
					if link.TableID == id && exists {
						link.Title, _ = value.Cells[target.PrimaryColID].(string)
						refs = append(refs, link)
					}
				}
				if len(refs) > 0 {
					row.Cells[c.ID] = refs
				}
				if totalCnt := linkCounts[row.ID][c.ID]; totalCnt > len(refs) {
					if row.RelationCounts == nil {
						row.RelationCounts = map[string]int{}
					}
					row.RelationCounts[c.ID] = totalCnt
				}
			case "lookup":
				var values []any
				for _, link := range links[row.ID][c.Config.RelationColID] {
					if value, ok := targetRows[tableOutboxKey{id, link.RowID}]; link.TableID == id && ok {
						values = append(values, cloneTableLookupValue(value.Cells[c.Config.TargetColumnID]))
					}
				}
				if len(values) > 0 {
					row.Cells[c.ID] = values
				}
				if totalCnt := linkCounts[row.ID][c.Config.RelationColID]; totalCnt > len(values) {
					if row.RelationCounts == nil {
						row.RelationCounts = map[string]int{}
					}
					row.RelationCounts[c.ID] = totalCnt
				}
			}
		}
	}
	return nil
}

type tableBacklink struct {
	TableID   string `json:"tableId"`
	TableName string `json:"tableName"`
	RowID     string `json:"rowId"`
	ColumnID  string `json:"columnId"`
	Title     string `json:"title"`
}

func (d *tableStore) tableBacklinks(ctx context.Context, db tableDB, a tableActor, table, row string) ([]tableBacklink, int64, error) {
	pgRows, err := db.Query(ctx, `WITH RECURSIVE distinct_src(src_table) AS (
		(SELECT src_table FROM aib_data_relations WHERE dst_table=$1 AND dst_row=$2 ORDER BY src_table LIMIT 1)
		UNION ALL
		SELECT (
			SELECT r.src_table FROM aib_data_relations r
			WHERE r.dst_table=$1 AND r.dst_row=$2 AND r.src_table > distinct_src.src_table
			ORDER BY r.src_table LIMIT 1
		)
		FROM distinct_src WHERE distinct_src.src_table IS NOT NULL
	)
	SELECT src_table FROM distinct_src WHERE src_table IS NOT NULL`, table, row)
	if err != nil {
		return nil, 0, err
	}
	ids, err := pgx.CollectRows(pgRows, pgx.RowTo[string])
	if err != nil {
		return nil, 0, err
	}
	allowed := make([]string, 0, len(ids))
	for _, id := range ids {
		_, visible, err := d.readTableTarget(ctx, db, a, id)
		if err != nil {
			return nil, 0, err
		}
		if visible {
			allowed = append(allowed, id)
		}
	}
	if len(allowed) == 0 {
		return []tableBacklink{}, 0, nil
	}
	perTableLimit := max(50, 200/len(allowed))
	var (
		links    []tableBacklink
		linksErr error
		total    int64
		countErr error
	)
	runPreview := func() {
		pRows, qErr := db.Query(ctx, `WITH matched AS (
			SELECT l.src_table, l.src_row, l.col_id
			FROM unnest($3::text[]) AS st(table_id)
			CROSS JOIN LATERAL (
				SELECT src_table, src_row, col_id
				FROM aib_data_relations
				WHERE dst_table=$1 AND dst_row=$2 AND src_table=st.table_id
				ORDER BY col_id, src_row
				LIMIT $4
			) l
			LIMIT 200
		)
		SELECT m.src_table,t.name,m.src_row,m.col_id,COALESCE(r.cells->>t.primary_col_id,'')
			FROM matched m JOIN aib_data_tables t ON t.id=m.src_table
			JOIN aib_data_rows r ON r.table_id=m.src_table AND r.row_id=m.src_row
			ORDER BY m.src_table,m.col_id,r.row_seq`, table, row, allowed, perTableLimit)
		if qErr != nil {
			linksErr = qErr
			return
		}
		links, linksErr = pgx.CollectRows(pRows, func(r pgx.CollectableRow) (link tableBacklink, err error) {
			err = r.Scan(&link.TableID, &link.TableName, &link.RowID, &link.ColumnID, &link.Title)
			return
		})
	}
	runCount := func() {
		countErr = db.QueryRow(ctx, `SELECT count(*) FROM (
			SELECT 1 FROM aib_data_relations
			WHERE dst_table=$1 AND dst_row=$2 AND src_table=ANY($3)
			LIMIT 100001
		) sub`, table, row, allowed).Scan(&total)
	}
	if _, isTx := db.(pgx.Tx); isTx {
		runPreview()
		runCount()
	} else {
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); runPreview() }()
		go func() { defer wg.Done(); runCount() }()
		wg.Wait()
	}
	if linksErr != nil {
		return nil, 0, linksErr
	}
	if countErr != nil {
		return nil, 0, countErr
	}
	return links, total, nil
}

func tablePercentGrid() []float64 {
	grid := make([]float64, 101)
	for i := range grid {
		grid[i] = float64(i)
	}
	return grid
}

func parsePercentileGrid(values map[string]*float64) ([]float64, bool) {
	out := make([]float64, 101)
	found := false
	var last float64
	for i := 0; i <= 100; i++ {
		for _, key := range []string{fmt.Sprintf("%d.0", i), strconv.Itoa(i)} {
			if ptr, ok := values[key]; ok && ptr != nil && !math.IsNaN(*ptr) && !math.IsInf(*ptr, 0) {
				last = *ptr
				found = true
				break
			}
		}
		out[i] = last
	}
	return out, found
}

func interpolatePercentileGrid(grid []float64, pct float64) (val float64, plateauLo, plateauHi float64) {
	if pct <= 0 {
		val = grid[0]
	} else if pct >= 100 {
		val = grid[100]
	} else {
		lo := int(math.Floor(pct))
		hi := min(100, lo+1)
		frac := pct - float64(lo)
		val = grid[lo] + (grid[hi]-grid[lo])*frac
	}
	loIdx, hiIdx := 0, 100
	const eps = 1e-9
	for i := 0; i <= 100; i++ {
		if math.Abs(grid[i]-val) <= eps {
			loIdx = i
			break
		}
	}
	for i := 100; i >= 0; i-- {
		if math.Abs(grid[i]-val) <= eps {
			hiIdx = i
			break
		}
	}
	return val, float64(loIdx), float64(hiIdx)
}

func extractSortEntry(entry any) (field, dir string) {
	m, ok := entry.(map[string]any)
	if !ok {
		return "", "asc"
	}
	for k, v := range m {
		switch spec := v.(type) {
		case string:
			return k, spec
		case map[string]any:
			d, _ := spec["order"].(string)
			if d == "" {
				d = "asc"
			}
			return k, d
		}
	}
	return "", "asc"
}

func (d *tableStore) interpolateRowSeqCursor(ctx context.Context, t TableSummary, clauses []any, tieDir string, offset, total int64) (int64, error) {
	if total <= 0 {
		return 0, nil
	}
	pct := float64(offset) * 100.0 / float64(total)
	if tieDir == "desc" {
		pct = (1.0 - float64(offset)/float64(total)) * 100.0
	}
	body := map[string]any{
		"query":            esBool("filter", clauses...),
		"size":             0,
		"track_total_hits": false,
		"aggs": map[string]any{
			"cdf": map[string]any{
				"percentiles": map[string]any{
					"field":    "row_seq",
					"percents": tablePercentGrid(),
					"tdigest":  map[string]any{"compression": 300},
				},
			},
		},
	}
	var res struct {
		tableSearchStatus
		Aggs struct {
			CDF struct {
				Values map[string]*float64 `json:"values"`
			} `json:"cdf"`
		} `json:"aggregations"`
	}
	if err := d.searchTableJSON(ctx, t, body, &res); err != nil {
		return 0, err
	}
	grid, ok := parsePercentileGrid(res.Aggs.CDF.Values)
	if !ok {
		if tieDir == "desc" {
			return math.MaxInt64, nil
		}
		return 0, nil
	}
	val, _, _ := interpolatePercentileGrid(grid, pct)
	if tieDir == "desc" {
		return int64(math.Ceil(val)) + 1, nil
	}
	return max(int64(0), int64(math.Floor(val))-1), nil
}

func (d *tableStore) tableCountCacheKey(t TableSummary, query any, eligible bool) (tableCountKey, bool) {
	if !eligible || !d.isTableESRevisionVisible(t.ID, t.Revision) {
		return tableCountKey{}, false
	}
	raw, err := json.Marshal(query)
	if err != nil {
		return tableCountKey{}, false
	}
	return tableCountKey{t.ID, digest(raw), t.Revision}, true
}

func (d *tableStore) resolveDeepOffset(ctx context.Context, t TableSummary, minRev int64, clauses []any, sorts []any, offset int64) (int64, bool, []any, bool, error) {
	ctx, cancel := context.WithTimeout(ctx, tableSearchTimeout)
	defer cancel()
	countKey, cacheable := d.tableCountCacheKey(t, esBool("filter", clauses...), true)
	var key tableAnchorKey
	if cacheable {
		raw, err := json.Marshal(sorts)
		cacheable = err == nil
		if cacheable {
			key = tableAnchorKey{countKey, digest(raw), offset}
			if anchor, ok := d.anchorCache.get(key); ok {
				return anchor.total, anchor.exact, anchor.after, anchor.empty, nil
			}
		}
	}
	total, exact, after, empty, err := d.findDeepOffset(ctx, t, minRev, clauses, sorts, offset)
	// Avoid memoizing a fallback that did not produce an anchor, or a
	// client-supplied arbitrarily large sort key.
	if err == nil && cacheable && exact && (empty || len(after) > 0) && d.isTableESRevisionVisible(t.ID, t.Revision) {
		if raw, err := json.Marshal(after); err == nil && len(raw) <= 8192 {
			d.anchorCache.put(key, tableAnchor{total, exact, empty, after}, tableAnchorCacheLimit)
			d.countCache.put(countKey, total, tableCountCacheLimit)
		}
	}
	return total, exact, after, empty, err
}

func (d *tableStore) findDeepOffset(ctx context.Context, t TableSummary, minRev int64, clauses []any, sorts []any, offset int64) (total int64, exact bool, searchAfter []any, empty bool, err error) {
	_, tieDir := extractSortEntry(sorts[len(sorts)-1])

	// Case 1: Primary sort is row_seq (filtered or table has deleted gaps).
	if len(sorts) == 1 {
		body := map[string]any{
			"query":            esBool("filter", clauses...),
			"size":             0,
			"track_total_hits": true,
			"aggs": map[string]any{
				"cdf": map[string]any{
					"percentiles": map[string]any{
						"field":    "row_seq",
						"percents": tablePercentGrid(),
						"tdigest":  map[string]any{"compression": 300},
					},
				},
			},
		}
		var res struct {
			tableSearchResult
			Aggs struct {
				CDF struct {
					Values map[string]*float64 `json:"values"`
				} `json:"cdf"`
			} `json:"aggregations"`
		}
		if err := d.searchTableJSON(ctx, t, body, &res); err != nil {
			return 0, false, nil, false, err
		}
		total, exact = res.Hits.Total.Value, res.Hits.Total.Relation == "eq"
		if offset >= total {
			return total, exact, nil, true, nil
		}
		grid, ok := parsePercentileGrid(res.Aggs.CDF.Values)
		if !ok {
			return total, exact, nil, false, nil
		}
		pct := float64(offset) * 100.0 / float64(total)
		if tieDir == "desc" {
			pct = (1.0 - float64(offset)/float64(total)) * 100.0
		}
		val, _, _ := interpolatePercentileGrid(grid, pct)
		if tieDir == "desc" {
			return total, exact, []any{int64(math.Ceil(val)) + 1}, false, nil
		}
		return total, exact, []any{max(int64(0), int64(math.Floor(val))-1)}, false, nil
	}

	primaryField, primaryDir := extractSortEntry(sorts[0])
	isNumeric := strings.HasPrefix(primaryField, "num_") || strings.HasPrefix(primaryField, "ts_")

	// Case 2: Primary sort is numeric or timestamp (`num_*` or `ts_*`).
	if isNumeric {
		body := map[string]any{
			"query":            esBool("filter", clauses...),
			"size":             0,
			"track_total_hits": true,
			"aggs": map[string]any{
				"present": map[string]any{
					"filter": map[string]any{"exists": map[string]any{"field": primaryField}},
					"aggs": map[string]any{
						"cdf": map[string]any{
							"percentiles": map[string]any{
								"field":    primaryField,
								"percents": tablePercentGrid(),
								"tdigest":  map[string]any{"compression": 300},
							},
						},
					},
				},
				"missing_head": map[string]any{
					"filter": esBool("must_not", map[string]any{"exists": map[string]any{"field": primaryField}}),
					"aggs": map[string]any{
						"first": map[string]any{"top_hits": map[string]any{"size": 1, "sort": sorts, "_source": false}},
					},
				},
			},
		}
		var res struct {
			tableSearchResult
			Aggs struct {
				Present struct {
					DocCount int64 `json:"doc_count"`
					CDF      struct {
						Values map[string]*float64 `json:"values"`
					} `json:"cdf"`
				} `json:"present"`
				MissingHead struct {
					DocCount int64 `json:"doc_count"`
					First    struct {
						Hits struct {
							Hits []struct {
								Sort []json.RawMessage `json:"sort"`
							} `json:"hits"`
						} `json:"hits"`
					} `json:"first"`
				} `json:"missing_head"`
			} `json:"aggregations"`
		}
		if err := d.searchTableJSON(ctx, t, body, &res); err != nil {
			return 0, false, nil, false, err
		}
		total, exact = res.Hits.Total.Value, res.Hits.Total.Relation == "eq"
		if offset >= total {
			return total, exact, nil, true, nil
		}
		presentCount := res.Aggs.Present.DocCount
		if offset < presentCount && presentCount > 0 {
			grid, ok := parsePercentileGrid(res.Aggs.Present.CDF.Values)
			if ok {
				pct := float64(offset) * 100.0 / float64(presentCount)
				if primaryDir == "desc" {
					pct = (1.0 - float64(offset)/float64(presentCount)) * 100.0
				}
				val, pLo, pHi := interpolatePercentileGrid(grid, pct)
				var pivotAny any = val
				if strings.HasPrefix(primaryField, "ts_") {
					pivotAny = int64(math.Round(val))
				}
				tieStart := int64(0)
				if tieDir == "desc" {
					tieStart = math.MaxInt64
				}
				// If pivot sits on a large duplicate-value plateau, advance row_seq proportionally inside the plateau.
				if pHi-pLo >= 2.0 && len(sorts) == 2 {
					plateauCount := max(int64(1), int64(float64(presentCount)*(pHi-pLo)/100.0))
					var plateauOffset int64
					if primaryDir == "desc" {
						plateauOffset = int64(float64(presentCount) * max(0, pHi-pct) / 100.0)
					} else {
						plateauOffset = int64(float64(presentCount) * max(0, pct-pLo) / 100.0)
					}
					subClauses := append(slices.Clone(clauses), esTerm(primaryField, pivotAny))
					var err error
					tieStart, err = d.interpolateRowSeqCursor(ctx, t, subClauses, tieDir, min(plateauOffset, plateauCount-1), plateauCount)
					if err != nil {
						return 0, false, nil, false, err
					}
				}
				if len(sorts) == 2 {
					return total, exact, []any{pivotAny, tieStart}, false, nil
				}
				op := "gte"
				if primaryDir == "desc" {
					op = "lte"
				}
				boundClauses := append(slices.Clone(clauses), map[string]any{"range": map[string]any{primaryField: map[string]any{op: pivotAny}}})
				cur, err := d.firstSortCursor(ctx, t, minRev, boundClauses, sorts, tieStart)
				if err != nil {
					return 0, false, nil, false, err
				}
				if len(cur) == len(sorts) {
					return total, exact, cur, false, nil
				}
			}
		}
		if len(res.Aggs.MissingHead.First.Hits.Hits) > 0 {
			rawSort := res.Aggs.MissingHead.First.Hits.Hits[0].Sort
			rem := offset - presentCount
			missingClauses := append(slices.Clone(clauses), esBool("must_not", map[string]any{"exists": map[string]any{"field": primaryField}}))
			seqCur, err := d.interpolateRowSeqCursor(ctx, t, missingClauses, tieDir, rem, res.Aggs.MissingHead.DocCount)
			if err != nil {
				return 0, false, nil, false, err
			}
			return total, exact, replaceSortTieBreaker(rawSort, seqCur), false, nil
		}
		return total, exact, nil, false, nil
	}

	// Case 3: Primary sort is keyword / text / boolean / relation.
	body := map[string]any{
		"query":            esBool("filter", clauses...),
		"size":             0,
		"track_total_hits": true,
		"aggs": map[string]any{
			"buckets": map[string]any{
				"terms": map[string]any{
					"field": primaryField,
					"size":  1000,
					"order": map[string]any{"_key": primaryDir},
				},
				"aggs": map[string]any{
					"head": map[string]any{"top_hits": map[string]any{"size": 1, "sort": sorts, "_source": false}},
				},
			},
			"missing_head": map[string]any{
				"filter": esBool("must_not", map[string]any{"exists": map[string]any{"field": primaryField}}),
				"aggs": map[string]any{
					"first": map[string]any{"top_hits": map[string]any{"size": 1, "sort": sorts, "_source": false}},
				},
			},
		},
	}
	var res struct {
		tableSearchResult
		Aggs struct {
			Buckets struct {
				Buckets []struct {
					Key      any   `json:"key"`
					DocCount int64 `json:"doc_count"`
					Head     struct {
						Hits struct {
							Hits []struct {
								Sort []json.RawMessage `json:"sort"`
							} `json:"hits"`
						} `json:"hits"`
					} `json:"head"`
				} `json:"buckets"`
			} `json:"buckets"`
			MissingHead struct {
				DocCount int64 `json:"doc_count"`
				First    struct {
					Hits struct {
						Hits []struct {
							Sort []json.RawMessage `json:"sort"`
						} `json:"hits"`
					} `json:"hits"`
				} `json:"first"`
			} `json:"missing_head"`
		} `json:"aggregations"`
	}
	if err := d.searchTableJSON(ctx, t, body, &res); err != nil {
		return 0, false, nil, false, err
	}
	total, exact = res.Hits.Total.Value, res.Hits.Total.Relation == "eq"
	if offset >= total {
		return total, exact, nil, true, nil
	}
	var cum int64
	for _, b := range res.Aggs.Buckets.Buckets {
		if offset < cum+b.DocCount {
			if len(b.Head.Hits.Hits) == 0 {
				break
			}
			rawSort := b.Head.Hits.Hits[0].Sort
			rem := offset - cum
			if rem == 0 {
				tieBefore := int64(0)
				if tieDir == "desc" {
					tieBefore = math.MaxInt64
				}
				return total, exact, replaceSortTieBreaker(rawSort, tieBefore), false, nil
			}
			subClauses := append(slices.Clone(clauses), esTerm(primaryField, b.Key))
			seqCur, err := d.interpolateRowSeqCursor(ctx, t, subClauses, tieDir, rem, b.DocCount)
			if err != nil {
				return 0, false, nil, false, err
			}
			return total, exact, replaceSortTieBreaker(rawSort, seqCur), false, nil
		}
		cum += b.DocCount
	}
	nonMissing := total - res.Aggs.MissingHead.DocCount
	if offset < nonMissing && nonMissing > 0 {
		sampBody := map[string]any{
			"query":            esBool("filter", append(slices.Clone(clauses), map[string]any{"exists": map[string]any{"field": primaryField}})...),
			"size":             0,
			"track_total_hits": false,
			"aggs": map[string]any{
				"s": map[string]any{
					"sampler": map[string]any{"shard_size": 5000},
					"aggs": map[string]any{
						"top": map[string]any{"top_hits": map[string]any{"size": tableSampleSize, "sort": sorts, "_source": false}},
					},
				},
			},
		}
		var sampRes struct {
			tableSearchStatus
			Aggs struct {
				S struct {
					Top struct {
						Hits struct {
							Hits []struct {
								Sort []json.RawMessage `json:"sort"`
							} `json:"hits"`
						} `json:"hits"`
					} `json:"top"`
				} `json:"s"`
			} `json:"aggregations"`
		}
		if err := d.searchTableJSON(ctx, t, sampBody, &sampRes); err != nil {
			return 0, false, nil, false, err
		}
		hits := sampRes.Aggs.S.Top.Hits.Hits
		if len(hits) > 0 {
			idx := min(len(hits)-1, max(0, int(float64(len(hits))*float64(offset)/float64(nonMissing))))
			tieBefore := int64(0)
			if tieDir == "desc" {
				tieBefore = math.MaxInt64
			}
			return total, exact, replaceSortTieBreaker(hits[idx].Sort, tieBefore), false, nil
		}
	}
	if len(res.Aggs.MissingHead.First.Hits.Hits) > 0 && offset >= nonMissing {
		rawSort := res.Aggs.MissingHead.First.Hits.Hits[0].Sort
		rem := offset - nonMissing
		missingClauses := append(slices.Clone(clauses), esBool("must_not", map[string]any{"exists": map[string]any{"field": primaryField}}))
		seqCur, err := d.interpolateRowSeqCursor(ctx, t, missingClauses, tieDir, rem, res.Aggs.MissingHead.DocCount)
		if err != nil {
			return 0, false, nil, false, err
		}
		return total, exact, replaceSortTieBreaker(rawSort, seqCur), false, nil
	}
	return total, exact, nil, false, nil
}

func replaceSortTieBreaker(rawSort []json.RawMessage, tieSeq int64) []any {
	out := make([]any, len(rawSort))
	for i := range rawSort {
		if i == len(rawSort)-1 {
			out[i] = tieSeq
		} else {
			out[i] = rawSort[i]
		}
	}
	return out
}

func (d *tableStore) firstSortCursor(ctx context.Context, t TableSummary, minRev int64, clauses []any, sorts []any, tieSeq int64) ([]any, error) {
	res, err := d.searchTableIndex(ctx, t, minRev, map[string]any{
		"query":            esBool("filter", clauses...),
		"sort":             sorts,
		"size":             1,
		"track_total_hits": false,
		"_source":          false,
	}, false)
	if err != nil || len(res.Hits.Rows) == 0 {
		return nil, err
	}
	return replaceSortTieBreaker(res.Hits.Rows[0].Sort, tieSeq), nil
}
