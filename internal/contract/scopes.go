package contract

import "slices"

func AllowsModule(scopes []string, module string) bool {
	return scopes == nil || slices.Contains(scopes, module)
}

// A null scope list preserves account authority. An empty list grants no modules.
func IntersectModuleScopes(a, b []string) []string {
	if a == nil {
		return b
	}
	if b == nil {
		return a
	}
	out := []string{}
	for _, scope := range a {
		if slices.Contains(b, scope) {
			out = append(out, scope)
		}
	}
	return out
}
