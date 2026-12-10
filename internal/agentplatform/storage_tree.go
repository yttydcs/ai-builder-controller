package agentplatform

import (
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path"
	"path/filepath"
	"strings"
)

type virtualNode struct {
	Info     RawEntryInfo      `json:"info"`
	Blob     string            `json:"blob,omitempty"`
	Replicas map[string]string `json:"replicas,omitempty"`
	Children map[string]string `json:"children,omitempty"`
}

type virtualTree struct {
	Nodes map[string]virtualNode `json:"nodes"`
}

const virtualRoot = "root"

func (s *storageStore) virtualTree(id string) (*virtualTree, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if t := s.trees[id]; t != nil {
		return t, nil
	}
	t := &virtualTree{Nodes: map[string]virtualNode{virtualRoot: {Info: RawEntryInfo{Name: "/", IsDir: true}}}}
	if s.pg != nil {
		raw, found, err := s.loadVirtualTreePG(id)
		if err != nil {
			return nil, err
		}
		if found {
			if err := json.Unmarshal(raw, t); err != nil || !t.Nodes[virtualRoot].Info.IsDir {
				return nil, errors.New("invalid virtual storage tree metadata")
			}
		}
	} else {
		raw, err := os.ReadFile(filepath.Join(s.directory, "vdirs", id+".json"))
		switch {
		case err == nil:
			if err := json.Unmarshal(raw, t); err != nil || !t.Nodes[virtualRoot].Info.IsDir {
				return nil, errors.New("invalid virtual storage tree metadata")
			}
		case !errors.Is(err, os.ErrNotExist):
			return nil, err
		}
	}
	s.trees[id] = t
	return t, nil
}

// The per-implementation lock serializes all traversal and commits. A
// directory's name is recorded by its parent's child index only.
func (t *virtualTree) lookup(p string) (string, virtualNode, error) {
	id := virtualRoot
	node := t.Nodes[id]
	for _, part := range strings.Split(relativeStoragePath(p), "/") {
		if part == "" {
			continue
		}
		var ok bool
		id = node.Children[part]
		node, ok = t.Nodes[id]
		if !ok {
			return "", virtualNode{}, missing()
		}
	}
	node.Info.Name = storageName(p)
	return id, node, nil
}

func (t *virtualTree) clone() *virtualTree { return &virtualTree{Nodes: maps.Clone(t.Nodes)} }

func (t *virtualTree) setChild(parentID, name, id string) {
	parent := t.Nodes[parentID]
	parent.Children = maps.Clone(parent.Children)
	if parent.Children == nil {
		parent.Children = map[string]string{}
	}
	if id == "" {
		delete(parent.Children, name)
	} else {
		parent.Children[name] = id
	}
	t.Nodes[parentID] = parent
}

func (s *storageStore) saveVirtualTree(id string, t *virtualTree) error {
	raw, err := json.Marshal(t)
	if err != nil {
		return err
	}
	if s.pg != nil {
		if err := s.saveVirtualTreePG(id, raw); err != nil {
			return err
		}
	} else {
		dir := filepath.Join(s.directory, "vdirs")
		if err := resourceAtomicWrite(dir, filepath.Join(dir, id+".json"), raw); err != nil {
			return err
		}
	}
	s.mu.Lock()
	s.trees[id] = t
	s.mu.Unlock()
	return nil
}

func (s *storageStore) mkdirVirtual(t *virtualTree, p string) error {
	current, id := "", virtualRoot
	for _, part := range strings.Split(relativeStoragePath(p), "/") {
		if part == "" {
			continue
		}
		current += "/" + part
		child := t.Nodes[id].Children[part]
		if child == "" {
			var err error
			child, err = newID("dir_")
			if err != nil {
				return err
			}
			t.Nodes[child] = virtualNode{Info: RawEntryInfo{IsDir: true, ModTimeUnixMS: s.now().UnixMilli()}}
			t.setChild(id, part, child)
		} else if !t.Nodes[child].Info.IsDir {
			return conflict("A file occupies " + current + ".")
		}
		id = child
	}
	return nil
}

func virtualBlobPath(id string) string { return "/blobs/" + id[:2] + "/" + id }

func (t *virtualTree) removeNode(id string, files *[]virtualNode) {
	node := t.Nodes[id]
	for _, child := range node.Children {
		t.removeNode(child, files)
	}
	if node.Blob != "" {
		*files = append(*files, node)
	}
	delete(t.Nodes, id)
}

func unlinkVirtualNode(t *virtualTree, p string, recursive bool) ([]virtualNode, error) {
	id, node, err := t.lookup(p)
	if err != nil {
		return nil, err
	}
	if len(node.Children) > 0 && !recursive {
		return nil, conflict("The directory is not empty.")
	}
	parentID, _, err := t.lookup(path.Dir(p))
	if err != nil {
		return nil, err
	}
	var files []virtualNode
	t.setChild(parentID, path.Base(p), "")
	t.removeNode(id, &files)
	return files, nil
}
