package tables

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const DefaultIndex = "aib_rows_v1"
const SampleSize = 500

type Index struct {
	Name           string
	URL            string
	Client         *http.Client
	user, password string
}

func NewIndex(endpoint, user, password, name string) (Index, error) {
	u, err := url.Parse(endpoint)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return Index{}, errors.New("configure an HTTP(S) Elasticsearch endpoint without embedded credentials")
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.MaxIdleConns = 128
	transport.MaxIdleConnsPerHost = 128
	return Index{Name: name, URL: strings.TrimRight(u.String(), "/"), user: user, password: password,
		Client: &http.Client{Transport: transport, Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}},
	}, nil
}

type SearchStatus struct {
	Status int
	Kind   string
}

func (e *SearchStatus) Error() string {
	return fmt.Sprintf("Elasticsearch status %d (%s)", e.Status, e.Kind)
}

func (d *Index) Request(ctx context.Context, method, path, contentType string, body []byte, result any) error {
	req, err := http.NewRequestWithContext(ctx, method, d.URL+path, bytes.NewReader(body))
	if err != nil {
		return errors.New("invalid Elasticsearch request")
	}
	if body != nil {
		req.Header.Set("Content-Type", contentType)
	}
	if d.user != "" || d.password != "" {
		req.SetBasicAuth(d.user, d.password)
	}
	res, err := d.Client.Do(req)
	if err != nil {
		return errors.New("Elasticsearch request failed")
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		var failure struct {
			Error struct {
				Type string `json:"type"`
			} `json:"error"`
		}
		_ = json.NewDecoder(res.Body).Decode(&failure)
		// Avoid exposing server error payloads. They can contain user cells or credentials.
		kind := ""
		if failure.Error.Type == "resource_already_exists_exception" {
			kind = failure.Error.Type
		}
		return &SearchStatus{res.StatusCode, kind}
	}
	if result == nil {
		_, err = io.Copy(io.Discard, res.Body)
		return err
	}
	return json.NewDecoder(res.Body).Decode(result)
}

func (d *Index) JSON(ctx context.Context, method, path string, value, result any) error {
	var body []byte
	if value != nil {
		var err error
		body, err = json.Marshal(value)
		if err != nil {
			return err
		}
	}
	return d.Request(ctx, method, path, "application/json", body, result)
}

func (d *Index) Ensure(ctx context.Context) error {
	err := d.Request(ctx, "HEAD", "/"+d.Name, "", nil, nil)
	if err == nil {
		return d.ensureTableSampleWindow(ctx)
	}
	var status *SearchStatus
	if !errors.As(err, &status) || status.Status != 404 {
		return err
	}
	mapping := fmt.Sprintf(`{
		"settings": {
			"number_of_shards":4,"number_of_replicas":0,"refresh_interval":"1s",
			"index.mapping.total_fields.limit":4000,
			"index.max_inner_result_window":%d,
			"analysis":{
				"tokenizer":{"bigram_substr":{"type":"ngram","min_gram":2,"max_gram":2}},
				"analyzer":{"bigram_substr":{"type":"custom","tokenizer":"bigram_substr","filter":["lowercase"]}}
			}
		},
		"mappings":{
			"_routing":{"required":true},
			"properties":{"table_id":{"type":"keyword"},"row_id":{"type":"keyword"},"row_seq":{"type":"long"},"deleted":{"type":"boolean"}},
			"dynamic_templates":[
				{"text_slots":{"match":"txt_*","mapping":{"type":"text","analyzer":"bigram_substr","search_analyzer":"bigram_substr","fields":{"raw":{"type":"keyword","ignore_above":2048}}}}},
				{"keyword_slots":{"match":"kw_*","mapping":{"type":"keyword","ignore_above":2048}}},
				{"number_slots":{"match":"num_*","mapping":{"type":"double"}}},
				{"timestamp_slots":{"match":"ts_*","mapping":{"type":"long"}}},
				{"boolean_slots":{"match":"bool_*","mapping":{"type":"boolean"}}},
				{"relation_slots":{"match":"rel_*","mapping":{"type":"keyword"}}},
				{"presence_slots":{"match":"has_*","mapping":{"type":"boolean"}}}
			]
		}
	}`, SampleSize)
	err = d.Request(ctx, "PUT", "/"+d.Name, "application/json", []byte(mapping), nil)
	if errors.As(err, &status) && status.Kind == "resource_already_exists_exception" {
		return d.ensureTableSampleWindow(ctx)
	}
	return err
}

func (d *Index) ensureTableSampleWindow(ctx context.Context) error {
	const key = "index.max_inner_result_window"
	path := "/" + d.Name + "/_settings"
	var indexes map[string]struct{ Settings map[string]string }
	if err := d.JSON(ctx, "GET", path+"/"+key+"?flat_settings=true", nil, &indexes); err != nil {
		return err
	}
	if value := indexes[d.Name].Settings[key]; value != "" {
		window, err := strconv.Atoi(value)
		if err != nil {
			return fmt.Errorf("invalid Elasticsearch %s: %w", key, err)
		}
		if window >= SampleSize {
			return nil
		}
	}
	return d.JSON(ctx, "PUT", path, map[string]int{key: SampleSize}, nil)
}
