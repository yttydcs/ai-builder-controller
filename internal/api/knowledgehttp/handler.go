package knowledgehttp

import (
	"github.com/ai-builder/controller/internal/capabilities/knowledge"
	"github.com/ai-builder/controller/internal/contract"
)

type Handler struct{ service *knowledge.Service }

func NewHandler(service *knowledge.Service) Handler { return Handler{service: service} }

func problem(status int, code contract.ErrorCode, message string) error {
	return contract.NewProblem(status, code, message)
}
func invalid(message string) error { return problem(400, "INVALID_ARGUMENT", message) }
func missing() error               { return problem(404, "NOT_FOUND", "The requested resource does not exist.") }
func validID(value string) bool    { return contract.EntityID(value).Valid() }
