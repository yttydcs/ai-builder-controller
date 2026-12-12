package tableshttp

import (
	"net/http"

	"github.com/ai-builder/controller/internal/api"
)

func ReadBody(w http.ResponseWriter, r *http.Request) ([]byte, error) {
	if r.Method != "POST" {
		return nil, nil
	}
	return ReadEncodedBody(w, r, 64<<20)
}

func ReadEncodedBody(w http.ResponseWriter, r *http.Request, limit int64) ([]byte, error) {
	return api.ReadJSON(w, r, api.BodyPolicy{
		Limit: limit, AllowGzip: true, EmptyObject: true,
		LimitMessage: "The table request exceeds 64 MiB.", ReadError: "Unable to read the table request body.",
	})
}
