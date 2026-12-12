package storage

import (
	"maps"
	"path"
	"strings"

	"golang.org/x/net/webdav"
)

func (s *Store) MoveDAVProperties(fromID, from, toID, to string) error {
	s.Mu.Lock()
	defer s.Mu.Unlock()
	old := s.Registry.DAVProperties[fromID]
	if len(old) == 0 {
		return nil
	}
	next := s.Registry.Clone()
	source := maps.Clone(old)
	target := source
	if toID != fromID && toID != "" {
		target = maps.Clone(next.DAVProperties[toID])
		if target == nil {
			target = map[string][]webdav.Property{}
		}
	}
	changed := false
	for p, props := range old {
		if Within(from, p) {
			delete(source, p)
			if toID != "" {
				target[path.Join(to, strings.TrimPrefix(p, from))] = props
			}
			changed = true
		}
	}
	if !changed {
		return nil
	}
	next.DAVProperties[fromID] = source
	if toID != "" {
		next.DAVProperties[toID] = target
	}
	return s.SaveRegistry(next)
}
