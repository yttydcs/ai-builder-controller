package contract

type EntityID string

func (s EntityID) Valid() bool {
	if s == "" || len(s) > 128 || s == "." || s == ".." {
		return false
	}
	for _, r := range s {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' || r == '.') {
			return false
		}
	}
	return true
}

// Subject is the authenticated account carried by an HTTP adapter.
type Subject struct {
	ID             EntityID
	BrowserSession bool
}

type ResourceActivity struct {
	Kind, Action, ID, Title, Scope, ProjectID string
	Meta                                      map[string]any
}
