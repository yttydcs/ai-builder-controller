package resourceshttp

import (
	"encoding/json"
	"errors"
	"slices"

	"github.com/ai-builder/controller/internal/capabilities/resources"
)

// Provision across separate store transactions; no store locks may be nested here.
func (s *Handler) EnsureBuiltinMemoryToken(owner string) (err error) {
	if !s.control.KnowledgeEnabled {
		return nil
	}
	done, err := func() (bool, error) {
		s.resources.Lock()
		defer s.resources.Unlock()
		if slices.Contains(s.resources.Current().SeededIntegrations[owner], "ai-builder-memory-token") {
			return true, nil
		}
		for _, variable := range s.resources.Current().ConfigVariables[owner].Variables {
			if variable.Name == "memory_token" {
				next := s.resources.Current()
				next.SeededIntegrations = resources.CloneSeededIntegrations(next.SeededIntegrations)
				next.MarkIntegrationSeeded(owner, "ai-builder-memory-token")
				return true, s.resources.Save(next)
			}
		}
		return false, nil
	}()
	if done || err != nil {
		return err
	}

	tokenID, secret, err := s.control.ProvisionKnowledgeToken(owner)
	if err != nil || tokenID == "" {
		return err
	}
	keepToken := false
	defer func() {
		if !keepToken {
			err = errors.Join(err, s.control.DiscardKnowledgeToken(tokenID))
		}
	}()

	s.resources.Lock()
	defer s.resources.Unlock()
	if slices.Contains(s.resources.Current().SeededIntegrations[owner], "ai-builder-memory-token") {
		return nil
	}
	previous := s.resources.Current().ConfigVariables[owner]
	for _, variable := range previous.Variables {
		if variable.Name == "memory_token" {
			return nil
		}
	}
	if previous.Version >= 1<<53-1 || len(previous.Variables) >= 64 {
		return conflict("Configuration variables cannot accommodate the built-in memory token.")
	}
	payload, err := s.resources.ReadConfigurationSecrets(previous)
	if err != nil {
		return err
	}
	if payload.Values == nil {
		payload.Values = map[string]string{}
	}
	payload.Values["memory_token"] = secret
	content, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	now := s.now().UTC()
	set := previous
	set.Variables = append(slices.Clone(previous.Variables), resources.Variable{Name: "memory_token", Secret: true, HasValue: true})
	set.Version, set.UpdatedAt = previous.Version+1, &now
	set.SecretBlobID, err = newID("blob_")
	if err != nil {
		return err
	}
	set.SecretSize, set.SecretHash = int64(len(content)), digest(content)
	if err := s.resources.WriteBlob(set.SecretBlobID, content); err != nil {
		s.resources.RemoveUnreferenced(set.SecretBlobID)
		return err
	}
	next := s.resources.Current()
	next.ConfigVariables = resources.CloneVariables(next.ConfigVariables)
	next.ConfigVariables[owner] = set
	next.SeededIntegrations = resources.CloneSeededIntegrations(next.SeededIntegrations)
	next.MarkIntegrationSeeded(owner, "ai-builder-memory-token")
	if err := s.resources.Save(next); err != nil {
		s.resources.RemoveUnreferenced(set.SecretBlobID)
		return err
	}
	keepToken = true
	s.resources.RemoveUnreferenced(previous.SecretBlobID)
	s.control.InvalidateRemote()
	return nil
}
