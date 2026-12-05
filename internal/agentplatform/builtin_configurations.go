package agentplatform

import (
	_ "embed"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
)

// Provision across separate store transactions; no store locks may be nested here.
func (s *Server) ensureBuiltinMemoryToken(owner string) (err error) {
	done, err := func() (bool, error) {
		s.resources.mu.Lock()
		defer s.resources.mu.Unlock()
		if slices.Contains(s.resources.state.SeededIntegrations[owner], "ai-builder-memory-token") {
			return true, nil
		}
		for _, variable := range s.resources.state.ConfigVariables[owner].Variables {
			if variable.Name == "memory_token" {
				next := s.resources.state
				next.SeededIntegrations = cloneSeededIntegrations(next.SeededIntegrations)
				next.markIntegrationSeeded(owner, "ai-builder-memory-token")
				return true, s.resources.save(next)
			}
		}
		return false, nil
	}()
	if done || err != nil {
		return err
	}

	var tokenID, secret string
	err = func() error {
		s.memories.mu.Lock()
		defer s.memories.mu.Unlock()
		active := 0
		for _, record := range s.memories.state.Tokens {
			if record.OwnerID == owner && record.Token.RevokedAt == nil {
				active++
			}
		}
		if active >= s.memories.limits.MaxTokensPerUser {
			return nil
		}
		id, err := newID("memtok_")
		if err != nil {
			return err
		}
		secret, err = newID("amem_")
		if err != nil {
			return err
		}
		token := MemoryToken{ID: id, Name: "平台内置共享记忆", Prefix: secret[:memoryTokenPrefixLength], Mode: "write", Scopes: []string{"memory"}, AllowDelete: false, AllScopes: true, IncludeGlobal: true, ProjectIDs: []string{}, CreatedAt: s.now().UTC()}
		next := cloneMemoryState(s.memories.state)
		next.Tokens[id] = memoryTokenRecord{Token: token, OwnerID: owner, Hash: digest([]byte(secret))}
		if _, err := s.memories.save(next, nil, false); err != nil {
			return err
		}
		tokenID = id
		return nil
	}()
	if err != nil || tokenID == "" {
		return err
	}
	keepToken := false
	defer func() {
		if !keepToken {
			s.memories.mu.Lock()
			defer s.memories.mu.Unlock()
			next := cloneMemoryState(s.memories.state)
			delete(next.Tokens, tokenID)
			_, cleanupErr := s.memories.save(next, nil, true)
			err = errors.Join(err, cleanupErr)
		}
	}()

	s.resources.mu.Lock()
	defer s.resources.mu.Unlock()
	if slices.Contains(s.resources.state.SeededIntegrations[owner], "ai-builder-memory-token") {
		return nil
	}
	previous := s.resources.state.ConfigVariables[owner]
	for _, variable := range previous.Variables {
		if variable.Name == "memory_token" {
			return nil
		}
	}
	if previous.Version >= 1<<53-1 || len(previous.Variables) >= 64 {
		return conflict("Configuration variables cannot accommodate the built-in memory token.")
	}
	payload, err := s.resources.readConfigurationSecrets(previous)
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
	set.Variables = append(slices.Clone(previous.Variables), configurationVariable{Name: "memory_token", Secret: true, HasValue: true})
	set.Version, set.UpdatedAt = previous.Version+1, &now
	set.SecretBlobID, err = newID("blob_")
	if err != nil {
		return err
	}
	set.SecretSize, set.SecretHash = int64(len(content)), digest(content)
	if err := s.resources.writeBlob(set.SecretBlobID, content); err != nil {
		s.resources.removeUnreferenced(set.SecretBlobID)
		return err
	}
	next := s.resources.state
	next.ConfigVariables = cloneConfigVariables(next.ConfigVariables)
	next.ConfigVariables[owner] = set
	next.SeededIntegrations = cloneSeededIntegrations(next.SeededIntegrations)
	next.markIntegrationSeeded(owner, "ai-builder-memory-token")
	if err := s.resources.save(next); err != nil {
		s.resources.removeUnreferenced(set.SecretBlobID)
		return err
	}
	keepToken = true
	s.resources.removeUnreferenced(previous.SecretBlobID)
	s.remote.invalidate()
	return nil
}

func (s *Server) platformOrigin(r *http.Request) string {
	if s.auth.publicOrigin != "" {
		return s.auth.publicOrigin
	}
	if origin := r.Header.Get("Origin"); origin != "" && s.allowedOrigin(r, origin) {
		return origin
	}
	if r.Host != "" {
		scheme := "http"
		if r.TLS != nil {
			scheme = "https"
		}
		return scheme + "://" + r.Host
	}
	return "http://127.0.0.1:24000"
}

//go:embed ai_builder_skill.md
var builtinAIBuilderSkill string

const builtinMemorySkill = "---\n" +
	"name: ai-builder-memory\n" +
	"description: Read and write shared global and project memories in AI Builder using the ai-builder-memory MCP tools.\n" +
	"---\n" +
	"\n" +
	"# 共享记忆（AI Builder）\n" +
	"\n" +
	"优先使用已接入的 `ai-builder-memory` MCP 工具读写全局与项目共享记忆。\n" +
	"\n" +
	"## 工作流程\n" +
	"1. `memory_list_scopes`：确认可用分区（全局与当前项目）及读写权限。\n" +
	"2. `memory_index`：按 `projectId` 读取目录索引，先看标题与简介再决定读取哪些条目。\n" +
	"3. `memory_read`：按 ID 批量读取需要的完整正文。\n" +
	"4. `memory_search`：按关键词或标签检索记忆与命中片段。\n" +
	"5. `memory_save`：保存或更新记忆；更新已有条目时必须携带 `expectedVersion`。\n" +
	"\n" +
	"## 约束\n" +
	"- 优先直接调用 `ai-builder-memory` MCP 工具，无需硬编码平台地址。\n" +
	"- 若当前环境未接入该 MCP，可通过平台 HTTP 接口 `{{platform.origin}}/api/v1/memory` 访问，并从环境变量 `AIB_MEMORY_MCP_TOKEN` 读取 `Bearer` 令牌（不要将令牌写入仓库或日志）。\n" +
	"- 写入前先检索避免重复；标题与简介保持一句话。\n" +
	"- 项目记忆仅项目成员可见，全局记忆仅所属账户可见；遇到版本冲突时先重读最新版本再合并。\n"
