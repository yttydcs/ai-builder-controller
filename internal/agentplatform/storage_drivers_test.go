package agentplatform

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func mapStorageInput(t *testing.T, raw string) map[string]json.RawMessage {
	t.Helper()
	var data map[string]json.RawMessage
	if err := json.Unmarshal([]byte(raw), &data); err != nil {
		t.Fatal(err)
	}
	return data
}

func testStorageDevice(t *testing.T, s *storageStore, kind string, config map[string]any) StorageInstance {
	t.Helper()
	s.mu.Lock()
	id := "dev_" + kind
	meta := storageOwnership{ID: id, Scope: storageGlobal, Name: kind}
	driver := s.drivers[kind]
	if err := driver.ValidateConfig(config); err != nil {
		s.mu.Unlock()
		t.Fatal(err)
	}
	d, err := s.protectDevice(StorageDevice{storageOwnership: meta, Driver: kind}, config)
	if err == nil {
		next := s.registry.clone()
		next.Devices[id] = d
		err = s.saveRegistry(next)
	}
	s.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	inst, err := s.instance(id)
	if err != nil {
		t.Fatal(err)
	}
	return inst
}

type storageZeros struct{}

func (storageZeros) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

func TestStorageS3PathStyleRangeAndMultipart(t *testing.T) {
	ctx := context.Background()
	s := newStorageEngineTest(t, testStorageState())
	var data string
	var parts []int64
	var mu sync.Mutex
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=demo/") || r.Header.Get("X-Amz-Content-Sha256") == "" {
			t.Error("unsigned S3 request")
		}
		if !strings.HasPrefix(r.URL.Path, "/bucket") {
			t.Errorf("expected path-style bucket, got %s", r.URL.Path)
		}
		q := r.URL.Query()
		switch {
		case r.Method == "POST" && q.Has("uploads"):
			fmt.Fprint(w, "<InitiateMultipartUploadResult><UploadId>upload</UploadId></InitiateMultipartUploadResult>")
		case r.Method == "PUT" && q.Has("partNumber"):
			n, err := io.Copy(io.Discard, r.Body)
			if err != nil {
				t.Error(err)
			}
			parts = append(parts, n)
			w.Header().Set("ETag", fmt.Sprintf(`"part-%d"`, len(parts)))
		case r.Method == "POST" && q.Has("uploadId"):
			raw, _ := io.ReadAll(r.Body)
			if !strings.Contains(string(raw), "<PartNumber>2</PartNumber>") {
				t.Error("missing second multipart part")
			}
			fmt.Fprint(w, `<CompleteMultipartUploadResult><ETag>"complete"</ETag></CompleteMultipartUploadResult>`)
		case r.Method == "HEAD" && r.URL.Path == "/bucket/root/hello.txt" && data != "":
			w.Header().Set("Content-Length", strconv.Itoa(len(data)))
		case r.Method == "HEAD":
			w.WriteHeader(404)
		case r.Method == "PUT" && r.URL.Path == "/bucket/root/hello.txt":
			raw, _ := io.ReadAll(r.Body)
			data = string(raw)
			w.Header().Set("ETag", `"s3etag"`)
		case r.Method == "GET" && q.Get("list-type") == "2":
			if q.Get("delimiter") == "/" && q.Get("prefix") != "root/" {
				t.Errorf("list prefix %s", q.Get("prefix"))
			}
			if data == "" {
				fmt.Fprint(w, "<ListBucketResult/>")
			} else {
				fmt.Fprintf(w, "<ListBucketResult><Contents><Key>root/hello.txt</Key><Size>%d</Size></Contents><CommonPrefixes><Prefix>root/sub/</Prefix></CommonPrefixes></ListBucketResult>", len(data))
			}
		case r.Method == "GET" && r.URL.Path == "/bucket/root/hello.txt":
			if r.Header.Get("Range") != "bytes=2-5" {
				t.Errorf("unexpected range: %s", r.Header.Get("Range"))
			}
			w.Header().Set("Content-Range", fmt.Sprintf("bytes 2-5/%d", len(data)))
			w.WriteHeader(206)
			fmt.Fprint(w, data[2:6])
		default:
			t.Errorf("unexpected S3 operation %s %s", r.Method, r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	defer upstream.Close()
	cfg := map[string]any{"endpoint": upstream.URL, "bucket": "bucket", "accessKeyId": "demo", "secretAccessKey": "secret-s3-key", "rootPrefix": "root", "transferMode": "redirect"}
	d := testStorageDevice(t, s, "s3", cfg)
	if info, err := d.PutStream(ctx, "/hello.txt", strings.NewReader("0123456789"), false); err != nil || info.Size != 10 {
		t.Fatalf("S3 upload: %+v %v", info, err)
	}
	list, err := d.ReadDir(ctx, "/")
	if err != nil || len(list) != 2 {
		t.Fatalf("S3 list: %+v %v", list, err)
	}
	body, metadata, _, err := d.OpenRange(ctx, "/hello.txt", 2, 4)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(body)
	body.Close()
	if err != nil || string(raw) != "2345" || metadata.Size != 10 {
		t.Fatalf("S3 range: %q %+v %v", raw, metadata, err)
	}
	_, _, redirect, err := d.OpenRange(context.WithValue(ctx, storageRedirectKey{}, true), "/hello.txt", 0, -1)
	if err != nil || !strings.Contains(redirect, "X-Amz-Signature=") || strings.Contains(redirect, "secret-s3-key") {
		t.Fatalf("invalid presigned URL: %v", err)
	}
	if _, err := d.PutStream(ctx, "/large.bin", io.LimitReader(storageZeros{}, s3PartBytes+121), true); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	if len(parts) != 2 || parts[0] != s3PartBytes || parts[1] != 121 {
		t.Errorf("unexpected multipart sizes %v", parts)
	}
	mu.Unlock()
	raw, err = os.ReadFile(filepath.Join(s.directory, "registry.json"))
	if err != nil || strings.Contains(string(raw), "secret-s3-key") || !strings.Contains(string(raw), "secretCipher") {
		t.Fatalf("credential encryption missing: %v", err)
	}
}

func TestStorageGoogleDriveRefreshQuotaResumableAndRange(t *testing.T) {
	ctx := context.Background()
	s := newStorageEngineTest(t, testStorageState())
	var refreshes atomic.Int32
	var mu sync.Mutex
	var data string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.URL.Path == "/token" {
			refreshes.Add(1)
			if err := r.ParseForm(); err != nil || r.Form.Get("refresh_token") != "initial-google-refresh" {
				t.Error("incorrect token request")
			}
			fmt.Fprint(w, `{"access_token":"live-google-access","refresh_token":"rotated-google-refresh","expires_in":3600}`)
			return
		}
		if r.Header.Get("Authorization") != "Bearer live-google-access" {
			t.Error("incorrect Google access token")
		}
		switch {
		case r.URL.Path == "/drive/v3/about":
			fmt.Fprint(w, `{"storageQuota":{"limit":"32985348833280","usage":"64"}}`)
		case r.URL.Path == "/drive/v3/files" && r.Method == "GET":
			query := r.URL.Query().Get("q")
			if strings.Contains(query, "AIBuilder-Storage") {
				fmt.Fprint(w, `{"files":[{"id":"folder","name":"AIBuilder-Storage","mimeType":"application/vnd.google-apps.folder"}]}`)
			} else if data != "" {
				fmt.Fprintf(w, `{"files":[{"id":"file","name":"hello.txt","mimeType":"text/plain","size":"%d"}]}`, len(data))
			} else {
				fmt.Fprint(w, `{"files":[]}`)
			}
		case r.URL.Path == "/upload/drive/v3/files" && r.URL.Query().Get("uploadType") == "resumable":
			w.Header().Set("Location", "/resumable")
		case r.URL.Path == "/resumable" && r.Method == "PUT":
			if r.Header.Get("Content-Range") != "bytes 0-9/10" {
				t.Errorf("bad upload range %s", r.Header.Get("Content-Range"))
			}
			raw, _ := io.ReadAll(r.Body)
			data = string(raw)
			fmt.Fprintf(w, `{"id":"file","name":"hello.txt","mimeType":"text/plain","size":"%d"}`, len(data))
		case r.URL.Path == "/drive/v3/files/file" && r.URL.Query().Get("alt") == "media":
			if r.Header.Get("Range") != "bytes=4-7" {
				t.Errorf("bad Drive read range %s", r.Header.Get("Range"))
			}
			w.WriteHeader(206)
			fmt.Fprint(w, data[4:8])
		default:
			t.Errorf("unexpected Drive operation %s %s", r.Method, r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	defer upstream.Close()
	s.googleTokenURL, s.googleAPIURL, s.googleUploadURL = upstream.URL+"/token", upstream.URL+"/drive/v3", upstream.URL+"/upload/drive/v3"
	d := testStorageDevice(t, s, "google_drive", map[string]any{"clientId": "client", "clientSecret": "google-test-secret", "rcloneTokenJson": `{"refresh_token":"initial-google-refresh"}`, "qpsLimit": float64(1000)})
	var wg sync.WaitGroup
	for range 5 {
		wg.Go(func() {
			q, err := d.Quota(ctx)
			if err != nil || q.TotalBytes != 30<<40 || q.FreeBytes != (30<<40)-64 {
				t.Errorf("Drive quota: %+v %v", q, err)
			}
		})
	}
	wg.Wait()
	if refreshes.Load() != 1 {
		t.Fatalf("token refresh count %d", refreshes.Load())
	}
	if entry, err := d.PutStream(ctx, "/hello.txt", strings.NewReader("0123456789"), false); err != nil || entry.Size != 10 {
		t.Fatalf("resumable upload: %+v %v", entry, err)
	}
	body, _, _, err := d.OpenRange(ctx, "/hello.txt", 4, 4)
	if err != nil {
		t.Fatal(err)
	}
	dataRange, err := io.ReadAll(body)
	body.Close()
	if err != nil || string(dataRange) != "4567" {
		t.Fatalf("Drive range: %q %v", dataRange, err)
	}
	onDisk, err := os.ReadFile(filepath.Join(s.directory, "registry.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"google-test-secret", "initial-google-refresh", "rotated-google-refresh", "live-google-access"} {
		if strings.Contains(string(onDisk), secret) {
			t.Fatal("Google credential was visible in registry")
		}
	}
	s.mu.Lock()
	config, err := s.deviceConfig("dev_google_drive", s.registry.Devices["dev_google_drive"])
	s.mu.Unlock()
	if err != nil || config["refreshToken"] != "rotated-google-refresh" || config["accessToken"] != "live-google-access" {
		t.Fatalf("rotated tokens not persisted: %v", err)
	}
}
