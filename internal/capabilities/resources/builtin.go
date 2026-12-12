package resources

import (
	_ "embed"
	"strings"
)

//go:embed ai_builder_skill.md
var BuiltinAIBuilderSkill string

func init() {
	BuiltinAIBuilderSkill = strings.ReplaceAll(BuiltinAIBuilderSkill, "\r\n", "\n")
}

const BuiltinMemorySkill = "---\n" +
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
