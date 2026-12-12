package api

import (
	"crypto/subtle"
	"net/http"
	"strings"
)

func CheckBrowser(r *http.Request, allowsOrigin func(*http.Request, string) bool, requireHeader, skipJSON bool) error {
	if !allowsOrigin(r, r.Header.Get("Origin")) {
		return problem(403, "ORIGIN_DENIED", "This browser origin is not allowed.")
	}
	if strings.HasPrefix(r.Header.Get("Sec-Fetch-Site"), "cross-site") {
		return problem(403, "ORIGIN_DENIED", "Cross-site account requests are not supported.")
	}
	if !skipJSON && !strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "application/json") {
		return problem(415, "UNSUPPORTED_MEDIA_TYPE", "Send a JSON request body.")
	}
	if requireHeader {
		return RequireBrowserHeader(r)
	}
	return nil
}

func RequireBrowserHeader(r *http.Request) error {
	if r.Header.Get("X-AIBuilder-Request") != "1" {
		return problem(403, "BROWSER_HEADER_REQUIRED", "Send X-AIBuilder-Request: 1 from the application.")
	}
	return nil
}

func CheckCSRF(r *http.Request, expected string) error {
	if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-CSRF-Token")), []byte(expected)) != 1 {
		return problem(403, "CSRF_INVALID", "Refresh the application before retrying this action.")
	}
	return nil
}
