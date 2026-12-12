package storagehttp

import (
	"net/http"
	"strings"

	"github.com/ai-builder/controller/internal/api"
	"github.com/ai-builder/controller/internal/contract"
)

const TextLimit = 2 << 20

func ReadJSON(w http.ResponseWriter, r *http.Request, out any) error {
	maxBytes := int64(1 << 20)
	if strings.HasSuffix(r.URL.Path, "/text") {
		maxBytes = 6*TextLimit + (1 << 16)
	}
	body, err := api.ReadJSON(w, r, api.BodyPolicy{
		Limit: maxBytes, SkipContentType: true, EmptyObject: true,
		LimitMessage: "Storage JSON metadata is too large.", ReadError: "Could not read storage JSON.",
	})
	if err != nil {
		return err
	}
	if err := api.DecodeJSON(body, out); err != nil {
		return contract.NewProblem(400, "INVALID_ARGUMENT", "Invalid storage JSON or unsupported field.")
	}
	return nil
}
