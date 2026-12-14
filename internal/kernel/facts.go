package kernel

import (
	"encoding/json"
	"maps"
	"math"
	"regexp"
	"slices"
	"strings"
)

var commit = regexp.MustCompile("^[a-f0-9]{40}([a-f0-9]{24})?$")
var sha = regexp.MustCompile("^[a-f0-9]{64}$")

func (s *State) record(p ProtocolSnapshot, f Fact) error {
	r := f.ExecutionRef
	if r.CaseID != s.ID || r.Attempt != s.Attempt || r.NodeID != f.NodeID || r.LeaseEpoch != s.LeaseEpoch {
		return stale()
	}
	review := s.Execution == nil && f.Kind == "git_diff" && s.Packet != nil && r.NodeID == s.NodeID && r.ExternalID != ""
	if !review && f.Kind != "integration" && (s.Execution == nil || r != *s.Execution) {
		return stale()
	}
	n := p.Protocol.Nodes[f.NodeID]
	key := f.Kind + ":" + f.NodeID
	if f.Kind != "integration" && f.Kind != "git_diff" && (n.Script == nil || f.SubjectCommit != s.Candidate || p.Code && s.Candidate == "") {
		return conflict("Invalid script subject")
	}
	switch f.Kind {
	case "script_exit":
		var v ScriptExit
		if e := Decode(f.Values, &v); e != nil {
			return e
		}
		if v.RunID != r.ExternalID || v.ScriptID != n.Script.ID || v.ScriptVersion != n.Script.Version {
			return stale()
		}
	case "metric":
		var v Metric
		if e := Decode(f.Values, &v); e != nil {
			return e
		}
		if v.RunID != r.ExternalID || math.Abs(v.Value) > 1e15 || !matches(defs["id"].(object), v.Name) {
			return invalid("Invalid metric")
		}
		key += ":" + v.Name
	case "artifact":
		var v Artifact
		if e := Decode(f.Values, &v); e != nil {
			return e
		}
		if v.RunID != r.ExternalID || v.Version <= 0 || v.SizeBytes < 0 || !sha.MatchString(v.SHA256) || v.AssetID == "" || !matches(defs["id"].(object), v.Name) {
			return invalid("Invalid artifact")
		}
		key += ":" + v.Name
	case "git_diff":
		var v GitDiff
		if e := Decode(f.Values, &v); e != nil {
			return e
		}
		if s.BaseCommit == "" || v.BaseCommit != s.BaseCommit || !commit.MatchString(v.HeadCommit) || !sha.MatchString(v.DiffSha256) || f.SubjectCommit != v.HeadCommit {
			return conflict("Invalid Git proof")
		}
		for _, name := range v.ChangedPaths {
			if !validPath(name) || protected(p.Protocol.JudgePaths, name) {
				v.JudgePathsUnchanged = false
			}
		}
		f.Values = raw(v)
		key = "git"
	case "integration":
		var v Integration
		if e := Decode(f.Values, &v); e != nil {
			return e
		}
		c, ok := s.Children[v.ChildID]
		if s.QueueReason != "children" || !s.Frozen || !ok || v.BeforeHead != s.IntegrationHead || !commit.MatchString(v.IntegratedHead) || v.ChildHead != c.Head || c.Status != "waiting_dependencies" {
			return conflict("Invalid integration checkpoint")
		}
		s.IntegrationHead = v.IntegratedHead
		key = "integration:" + v.ChildID
	default:
		return invalid("Unknown Fact kind")
	}
	if _, ok := s.Facts[key]; ok && key != "git" {
		return conflict("Duplicate Fact")
	}
	s.Facts[key] = Evidence{s.LastSeq, f.Kind, key, f.Values}
	return nil
}

func (s State) evidence() []Evidence {
	out := []Evidence{}
	for _, f := range s.Facts {
		out = append(out, f)
	}
	slices.SortFunc(out, func(a, b Evidence) int { return int(a.Seq - b.Seq) })
	return out
}

func (s State) allChildren() bool {
	for _, c := range s.Children {
		if c.Status != "succeeded" {
			return false
		}
	}
	return len(s.Children) > 0
}

func Evaluate(p ProtocolSnapshot, s State) GateResult {
	g := GateResult{s.NodeID, "pass", []int64{}}
	for _, c := range p.Protocol.Nodes[s.NodeID].Checks {
		key := "script_exit:" + c.From
		switch c.Kind {
		case "metric", "artifact":
			key = c.Kind + ":" + c.From + ":" + c.Name
		case "judgePathsUnchanged":
			key = "git"
		case "childrenIntegrated":
			key = ""
			for _, k := range slices.Sorted(maps.Keys(s.Facts)) {
				if strings.HasPrefix(k, "integration:") && s.Facts[k].Seq > s.Facts[key].Seq {
					key = k
				}
			}
		}
		if c.Kind == "childrenIntegrated" && key == "" && s.allChildren() && (!p.Code || s.IntegrationHead != "") {
			continue
		}
		f, ok := s.Facts[key]
		if ok {
			g.FactSeqs = append(g.FactSeqs, f.Seq)
			switch c.Kind {
			case "exitCode":
				var x ScriptExit
				ok = json.Unmarshal(f.Value, &x) == nil && x.ExitCode == 0
			case "metric":
				var x Metric
				ok = json.Unmarshal(f.Value, &x) == nil && (c.Op == "eq" && x.Value == *c.Value || c.Op == "lte" && x.Value <= *c.Value || c.Op == "gte" && x.Value >= *c.Value)
			case "judgePathsUnchanged":
				var x GitDiff
				ok = json.Unmarshal(f.Value, &x) == nil && x.Clean && x.JudgePathsUnchanged && x.HeadCommit == s.Candidate && x.BaseCommit == s.BaseCommit
			case "childrenIntegrated":
				var x Integration
				ok = json.Unmarshal(f.Value, &x) == nil && s.allChildren() && s.IntegrationHead == x.IntegratedHead
			}
		}
		if !ok {
			g.Outcome = "fail"
		}
	}
	return g
}
