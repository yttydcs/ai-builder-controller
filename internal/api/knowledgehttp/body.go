package knowledgehttp

import (
	"net/http"
	"strings"

	"github.com/ai-builder/controller/internal/api"
)

func Mutates(pattern string) bool {
	switch pattern {
	case "POST /api/v1/memory/search", "POST /api/v1/memory/items/batch-read", "POST /api/v1/memory/items/list":
		return false
	}
	return strings.HasPrefix(pattern, "POST ")
}

func ReadBody(w http.ResponseWriter, r *http.Request, limit int64) ([]byte, error) {
	if r.Method != "POST" {
		return nil, nil
	}
	return api.ReadJSON(w, r, api.BodyPolicy{
		Limit: limit, LimitMessage: "The memory request body exceeds the allowed size.",
		ReadError: "Unable to read the JSON request body.",
	})
}
