package kernel

import (
	_ "embed"
	"encoding/json"
	"maps"
	"path"
	"slices"
	"strings"
	"unicode"
)

//go:embed protocol/templates.json
var templates []byte

func Templates() []Protocol {
	var p []Protocol
	if e := json.Unmarshal(templates, &p); e != nil {
		panic(e)
	}
	return p
}

func subset[T comparable](a, b []T) bool {
	for _, v := range a {
		if !slices.Contains(b, v) {
			return false
		}
	}
	return true
}

func access(v string) int { return map[string]int{"none": 0, "read": 1, "write": 2}[v] }

func within(child, parent Settings) bool {
	if child.CanWriteCode && !parent.CanWriteCode || child.CanSpawnChild && !parent.CanSpawnChild || !subset(child.Skills, parent.Skills) || !subset(child.MCP, parent.MCP) || !subset(child.AllowedScripts, parent.AllowedScripts) || !subset(parent.MachineLabels, child.MachineLabels) {
		return false
	}
	for k, v := range child.Capabilities {
		if access(v) > access(parent.Capabilities[k]) {
			return false
		}
	}
	return true
}

func ResolveSettings(base Settings, overrides ...*Override) (Settings, error) {
	for _, o := range overrides {
		if o == nil {
			continue
		}
		n := base
		n.Capabilities = maps.Clone(base.Capabilities)
		maps.Copy(n.Capabilities, o.Capabilities)
		if o.SystemPrompt != "" {
			n.SystemPrompt = o.SystemPrompt
		}
		if o.Preferences != nil {
			n.Preferences = *o.Preferences
		}
		if o.Skills != nil {
			n.Skills = *o.Skills
		}
		if o.MCP != nil {
			n.MCP = *o.MCP
		}
		if o.AllowedScripts != nil {
			n.AllowedScripts = *o.AllowedScripts
		}
		if o.MachineLabels != nil {
			n.MachineLabels = *o.MachineLabels
		}
		if o.CanWriteCode != nil {
			n.CanWriteCode = *o.CanWriteCode
		}
		if o.CanSpawnChild != nil {
			n.CanSpawnChild = *o.CanSpawnChild
		}
		if !within(n, base) {
			return base, bad("Override widens permissions or removes required labels")
		}
		base = n
	}
	base.MachineLabels = slices.Clone(base.MachineLabels)
	base.Skills = slices.Clone(base.Skills)
	base.MCP = slices.Clone(base.MCP)
	base.AllowedScripts = slices.Clone(base.AllowedScripts)
	return base, nil
}

func validPath(s string) bool {
	if s == "" || s == "." || strings.HasPrefix(s, "/") || path.Clean(s) != s || strings.ContainsAny(s, "\\:*?[]{}") || strings.ContainsFunc(s, unicode.IsControl) {
		return false
	}
	for _, p := range strings.Split(s, "/") {
		if strings.TrimRight(p, " .") != p || strings.EqualFold(p, ".git") {
			return false
		}
	}
	return true
}

func protected(paths []string, file string) bool {
	for _, p := range paths {
		if file == p || strings.HasSuffix(p, "/**") && strings.HasPrefix(file, strings.TrimSuffix(p, "**")) {
			return true
		}
	}
	return false
}

func ValidateProtocol(p Protocol) error {
	if e := ValidateSchema("protocol", raw(p)); e != nil {
		return e
	}
	return graph(ProtocolSnapshot{Protocol: p})
}

// Track facts guaranteed on every incoming path. A cycle resets evidence
// at its restart target. A failed check never grants a success proof.
func graph(s ProtocolSnapshot) error {
	p := s.Protocol
	for _, v := range p.JudgePaths {
		if !validPath(strings.TrimSuffix(v, "/**")) {
			return bad("Invalid JudgePaths: " + v)
		}
	}
	color := map[string]int{}
	restart := map[string]bool{}
	var visit func(string) error
	visit = func(id string) error {
		if strings.HasPrefix(id, "$") {
			return nil
		}
		if color[id] == 1 {
			if p.MaxLoops == 0 {
				return bad("Cycle needs maxLoops")
			}
			restart[id] = true
			return nil
		}
		if color[id] == 2 {
			return nil
		}
		n, ok := p.Nodes[id]
		if !ok {
			return bad("Missing node " + id)
		}
		color[id] = 1
		for _, k := range slices.Sorted(maps.Keys(n.Next)) {
			if e := visit(n.Next[k]); e != nil {
				return e
			}
		}
		color[id] = 2
		return nil
	}
	if e := visit(p.Entry); e != nil {
		return e
	}
	if len(color) != len(p.Nodes) {
		return bad("Unreachable nodes")
	}
	ends := map[string]bool{"$failed": true, "$succeeded": true}
	for range p.Nodes {
		for id, n := range p.Nodes {
			for _, dst := range n.Next {
				ends[id] = ends[id] || ends[dst]
			}
		}
	}
	for id := range p.Nodes {
		if !ends[id] {
			return bad("No terminal path from " + id)
		}
	}
	type set = map[string]bool
	incoming := map[string]set{p.Entry: {"$healthy": true}}
	queue := []string{p.Entry}
	for len(queue) > 0 {
		id := queue[0]
		queue = queue[1:]
		n := p.Nodes[id]
		in := incoming[id]
		for _, c := range n.Checks {
			if c.From != "" && (p.Nodes[c.From].Kind != "exec" || !in[c.From]) {
				return bad("Missing dominating exec at " + id)
			}
		}
		if n.RunOn == "workspace" && !in["$worktree"] {
			return bad("Workspace exec " + id + " needs a preceding successful agent or integration worktree in this attempt")
		}
		if s.Scripts[id].Purpose == "scoped_write" && !in["$approved"] {
			return bad("Scoped write requires approval")
		}
		for _, edge := range sorted(n.Next) {
			dst := n.Next[edge]
			out := maps.Clone(in)
			if edge == "reported" {
				out["$worktree"] = true
			}
			if edge == "reported" || edge == "ok" {
				out["$healthy"] = true
			}
			if n.Kind == "agent" || n.Kind == "exec" {
				delete(out, "$passed")
				delete(out, "$git")
				delete(out, "$approved")
				if n.Kind == "exec" {
					out[id] = true
					out["$last:"+id] = true
					for k := range out {
						if strings.HasPrefix(k, "$last:") && k != "$last:"+id {
							delete(out, k)
						}
					}
				}
			}
			if edge == "error" || edge == "reject" || edge == "fail" {
				delete(out, "$healthy")
				delete(out, "$approved")
				delete(out, "$passed")
			}
			if edge == "pass" {
				for _, c := range n.Checks {
					if c.Kind == "childrenIntegrated" && (s.Code || s.Scripts == nil) {
						out["$worktree"] = true
					}
					if c.Kind == "exitCode" && in["$last:"+c.From] {
						out["$passed"] = true
					}
					if c.Kind == "judgePathsUnchanged" {
						out["$git"] = true
					}
				}
			}
			if edge == "approve" {
				out["$approved"] = true
			}
			if edge == "retry" && !strings.HasPrefix(dst, "$") {
				restart[dst] = true
			}
			if dst == "$failed" {
				continue
			}
			if dst == "$succeeded" {
				if !out["$healthy"] || s.Code && (!out["$git"] || !out["$approved"] && (p.Autonomy == "L1" || !out["$passed"])) {
					return bad("Success bypasses required gate at " + id)
				}
				continue
			}
			if restart[dst] {
				out = set{}
			}
			if old, seen := incoming[dst]; seen {
				for k := range out {
					if !old[k] {
						delete(out, k)
					}
				}
				if maps.Equal(old, out) {
					continue
				}
			}
			incoming[dst] = out
			queue = append(queue, dst)
		}
	}
	return nil
}
