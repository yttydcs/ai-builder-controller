package resourceshttp

import (
	"net/http"

	"github.com/ai-builder/controller/internal/api"
)

type Routes struct {
	Personal       http.HandlerFunc
	RefreshQuota   http.HandlerFunc
	CloudSkills    http.HandlerFunc
	ParseSkillZip  http.HandlerFunc
	CheckOfficial  http.HandlerFunc
	ManageOfficial http.HandlerFunc
	CommandSkill   http.HandlerFunc
}

func Register(r api.Registrar, handlers Routes) {
	r.HandleHTTP("GET /api/v1/preferences/model-pins", handlers.Personal)
	r.HandleHTTP("POST /api/v1/preferences/model-pins", handlers.Personal)
	for _, category := range []string{"assets", "configurations", "device-resources", "credentials", "subscription-accounts"} {
		for _, method := range []string{"GET", "POST"} {
			r.HandleHTTP(method+" /api/v1/"+category, handlers.Personal)
			r.HandleHTTP(method+" /api/v1/"+category+"/{id}", handlers.Personal)
		}
		r.HandleHTTP("POST /api/v1/"+category+"/{id}/delete", handlers.Personal)
	}
	r.HandleHTTP("GET /api/v1/assets/{id}/content", handlers.Personal)
	r.HandleHTTP("GET /api/v1/configurations/{id}/export", handlers.Personal)
	r.HandleHTTP("POST /api/v1/credentials/{id}/reveal", handlers.Personal)
	r.HandleHTTP("POST /api/v1/subscription-accounts/{id}/refresh-quota", handlers.RefreshQuota)
	r.HandleHTTP("GET /api/v1/cloud-skills", handlers.CloudSkills)
	r.HandleHTTP("POST /api/v1/cloud-skills", handlers.CloudSkills)
	r.HandleHTTP("POST /api/v1/cloud-skills/parse-zip", handlers.ParseSkillZip)
	r.HandleHTTP("POST /api/v1/cloud-skills/official/check", handlers.CheckOfficial)
	r.HandleHTTP("GET /api/v1/cloud-skills/{id}", handlers.CloudSkills)
	r.HandleHTTP("POST /api/v1/cloud-skills/{id}", handlers.CloudSkills)
	r.HandleHTTP("POST /api/v1/cloud-skills/{id}/official", handlers.ManageOfficial)
	r.HandleHTTP("POST /api/v1/cloud-skills/{id}/delete", handlers.CloudSkills)
	r.HandleHTTP("GET /api/v1/cloud-skills/{id}/export", handlers.CloudSkills)
	r.HandleHTTP("GET /api/v1/node/commands/{commandId}/cloud-skills/{skillId}", handlers.CommandSkill)
}
