package agentplatform

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"image"
	"image/jpeg"
	"image/png"
	"net/http/httptest"
	"strings"
	"testing"
)

func testAvatars(t *testing.T) map[string]string {
	t.Helper()
	avatars := map[string]string{
		"webp": "data:image/webp;base64,UklGRiIAAABXRUJQVlA4IBYAAAAwAQCdASoBAAEADsD+JaQAA3AAAAAA",
	}
	img := image.NewRGBA(image.Rect(0, 0, 1, 1))
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatal(err)
	}
	avatars["png"] = "data:image/png;base64," + base64.StdEncoding.EncodeToString(buf.Bytes())
	buf.Reset()
	if err := jpeg.Encode(&buf, img, nil); err != nil {
		t.Fatal(err)
	}
	avatars["jpeg"] = "data:image/jpeg;base64," + base64.StdEncoding.EncodeToString(buf.Bytes())
	return avatars
}

func expectAvatar(t *testing.T, user map[string]any, want string) {
	t.Helper()
	got, present := user["avatar"]
	if want == "" {
		if present {
			t.Fatal("cleared avatar must be omitted")
		}
	} else if got != want {
		t.Fatal("avatar did not match")
	}
}

func TestAccountAvatarSetReplaceClearAndRestart(t *testing.T) {
	f := setup(t)
	owner := newAccount(f, "owner@example.test", "bootstrap", "")
	project := owner.project("Avatars")
	viewer := newAccount(f, "viewer@example.test", "register", owner.invite(project, "viewer", ""))
	avatars := testAvatars(t)
	for _, format := range []string{"png", "jpeg", "webp", "clear"} {
		t.Run(format, func(t *testing.T) {
			avatar := avatars[format]
			status, value := owner.request("POST", "/api/v1/auth/avatar", map[string]any{"avatar": avatar})
			expect(t, status, 200, value)
			expectAvatar(t, value["user"].(map[string]any), avatar)
			if value["csrfToken"] != owner.csrf {
				t.Fatal("avatar update changed the CSRF token")
			}
			for restart := 0; restart < 2; restart++ {
				if restart == 1 {
					f.restart()
				}
				if f.server.store.state.Version != 3 {
					t.Fatal("avatar update changed the state schema version")
				}
				status, value = owner.request("GET", "/api/v1/auth/me", nil)
				expect(t, status, 200, value)
				expectAvatar(t, value["user"].(map[string]any), avatar)
				status, value = viewer.request("GET", "/api/v1/projects/"+project, nil)
				expect(t, status, 200, value)
				found := false
				for _, member := range value["members"].([]any) {
					user := member.(map[string]any)["user"].(map[string]any)
					if user["id"] == owner.userID {
						expectAvatar(t, user, avatar)
						found = true
					} else {
						expectAvatar(t, user, "")
					}
				}
				if !found {
					t.Fatal("project response omitted the avatar owner")
				}
			}
			status, value, _ = accountRequest(f, "POST", "/api/v1/auth/login", map[string]any{"email": "owner@example.test", "password": testPassword}, nil, "", "", "", "http://localhost:5173")
			expect(t, status, 200, value)
			expectAvatar(t, value["user"].(map[string]any), avatar)
		})
	}
}

func TestValidateAvatar(t *testing.T) {
	avatars := testAvatars(t)
	pngData, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(avatars["png"], "data:image/png;base64,"))
	if err != nil {
		t.Fatal(err)
	}
	atLimit := append(pngData, make([]byte, 128*1024-len(pngData))...)
	for _, avatar := range []string{"", avatars["png"], avatars["jpeg"], avatars["webp"], "data:image/png;base64," + base64.StdEncoding.EncodeToString(atLimit)} {
		if err := validateAvatar(avatar); err != nil {
			t.Fatalf("valid avatar rejected: %v", err)
		}
	}
	for name, avatar := range map[string]string{
		"invalid MIME":   "data:image/gif;base64,R0lGODlh",
		"SVG":            "data:image/svg+xml;base64," + base64.StdEncoding.EncodeToString([]byte(`<svg xmlns="http://www.w3.org/2000/svg"/>`)),
		"mismatch":       strings.Replace(avatars["png"], "image/png", "image/jpeg", 1),
		"non-image":      "data:image/png;base64," + base64.StdEncoding.EncodeToString([]byte("not an image")),
		"empty":          "data:image/png;base64,",
		"invalid base64": "data:image/png;base64,!!!!",
		"missing comma":  "data:image/png;base64",
		"URL":            "https://example.test/avatar.png",
		"oversized":      "data:image/png;base64," + base64.StdEncoding.EncodeToString(append(atLimit, 0)),
	} {
		t.Run(name, func(t *testing.T) {
			if validateAvatar(avatar) == nil {
				t.Fatal("invalid avatar accepted")
			}
		})
	}
	for _, whitespace := range []string{"\r", "\n", " ", "\t"} {
		if validateAvatar(avatars["png"]+whitespace) == nil {
			t.Fatalf("base64 whitespace %q accepted", whitespace)
		}
	}
}

func TestAccountAvatarRejectsInvalidRequests(t *testing.T) {
	f := setup(t)
	owner := newAccount(f, "owner@example.test", "bootstrap", "")
	avatar := testAvatars(t)["png"]
	status, value := owner.request("POST", "/api/v1/auth/avatar", map[string]any{"avatar": avatar})
	expect(t, status, 200, value)
	body, err := json.Marshal(map[string]string{"avatar": avatar})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, body, bearer, contentType       string
		anonymous, missingCSRF, missingOrigin bool
		status                                int
		code                                  string
	}{
		{name: "invalid MIME", body: `{"avatar":"data:image/gif;base64,R0lGODlh"}`, status: 400},
		{name: "SVG", body: `{"avatar":"data:image/svg+xml;base64,PHN2Zy8+"}`, status: 400},
		{name: "mismatched magic", body: strings.Replace(string(body), "image/png", "image/webp", 1), status: 400},
		{name: "invalid base64", body: `{"avatar":"data:image/png;base64,!!!!"}`, status: 400},
		{name: "oversized image", body: `{"avatar":"data:image/png;base64,` + base64.StdEncoding.EncodeToString(make([]byte, 128*1024+1)) + `"}`, status: 400},
		{name: "oversized body", body: `{"avatar":"` + strings.Repeat("a", 256<<10) + `"}`, status: 413, code: "BODY_TOO_LARGE"},
		{name: "oversized trailing whitespace", body: string(body) + strings.Repeat(" ", 256<<10), status: 413, code: "BODY_TOO_LARGE"},
		{name: "malformed", body: `{"avatar":`, status: 400},
		{name: "extra JSON", body: string(body) + `{}`, status: 400},
		{name: "unknown field", body: `{"avatar":"","extra":true}`, status: 400},
		{name: "array", body: `[]`, status: 400},
		{name: "null object", body: `null`, status: 400},
		{name: "missing avatar", body: `{}`, status: 400},
		{name: "null avatar", body: `{"avatar":null}`, status: 400},
		{name: "non-string avatar", body: `{"avatar":1}`, status: 400},
		{name: "missing CSRF", body: string(body), missingCSRF: true, status: 403, code: "CSRF_INVALID"},
		{name: "legacy bearer", body: string(body), bearer: ownerToken, anonymous: true, status: 403, code: "ACCOUNT_REQUIRED"},
		{name: "unauthenticated", body: string(body), anonymous: true, status: 401, code: "UNAUTHORIZED"},
		{name: "missing origin", body: string(body), missingOrigin: true, status: 403, code: "ORIGIN_DENIED"},
		{name: "non-JSON", body: string(body), contentType: "text/plain", status: 415},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("POST", "http://controller/api/v1/auth/avatar", strings.NewReader(tc.body))
			if !tc.missingOrigin {
				r.Header.Set("Origin", "http://localhost:5173")
			}
			contentType := "application/json"
			if tc.contentType != "" {
				contentType = tc.contentType
			}
			r.Header.Set("Content-Type", contentType)
			if !tc.anonymous {
				r.AddCookie(owner.cookie)
				if !tc.missingCSRF {
					r.Header.Set("X-CSRF-Token", owner.csrf)
				}
			}
			if tc.bearer != "" {
				r.Header.Set("Authorization", "Bearer "+tc.bearer)
			}
			w := httptest.NewRecorder()
			f.server.ServeHTTP(w, r)
			var value map[string]any
			if err := json.Unmarshal(w.Body.Bytes(), &value); err != nil {
				t.Fatal(err)
			}
			expect(t, w.Code, tc.status, value)
			if tc.code != "" && value["error"].(map[string]any)["code"] != tc.code {
				t.Fatalf("unexpected error: %v", value)
			}
		})
	}
	f.restart()
	status, value = owner.request("GET", "/api/v1/auth/me", nil)
	expect(t, status, 200, value)
	expectAvatar(t, value["user"].(map[string]any), avatar)
	next, err := cloneState(f.server.store.state)
	if err != nil {
		t.Fatal(err)
	}
	next.Users[owner.userID].User.Avatar = "invalid"
	if validateState(next) == nil {
		t.Fatal("state validation accepted an invalid persisted avatar")
	}
}
