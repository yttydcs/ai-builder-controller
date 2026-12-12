package identity

import (
	"context"
	"strings"

	"github.com/ai-builder/controller/internal/contract"
	"github.com/jackc/pgx/v5"
	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
)

type VisibleProject struct {
	ProjectID string `json:"projectId"`
	Name      string `json:"name"`
	Writable  bool   `json:"writable"`
}

func projectKey(s string) string { return norm.NFC.String(cases.Fold().String(strings.TrimSpace(s))) }

func (r *Repository) ListProjects(ctx context.Context, user, query string) ([]VisibleProject, error) {
	projects, err := r.Projects(ctx, user)
	if err != nil {
		return nil, err
	}
	key := projectKey(query)
	out := []VisibleProject{}
	for _, p := range projects {
		match := key == "" || key == projectKey(p.ID) || key == projectKey(p.Name)
		for _, alias := range p.Aliases {
			if projectKey(alias) == key {
				match = true
				break
			}
		}
		if match {
			out = append(out, VisibleProject{p.ID, p.Name, rank(p.MyRole) >= rank(Editor)})
		}
	}
	return out, nil
}

// user is the authenticated Resident owner or verified personal sender.
func (r *Repository) AuthorizeProjectWriteTx(ctx context.Context, tx pgx.Tx, user, project string) error {
	role, err := authorizeProject(ctx, tx, user, project, Viewer)
	if err != nil {
		return err
	}
	if rank(role) < rank(Editor) {
		return contract.NewProblem(403, "PROJECT_WRITE_REQUIRED", "Delegation requires project write access.")
	}
	return nil
}

func validProjectAliases(aliases []string) bool {
	seen := map[string]bool{}
	for _, alias := range aliases {
		key := projectKey(alias)
		if key == "" || len(alias) > 256 || seen[key] {
			return false
		}
		seen[key] = true
	}
	return true
}
