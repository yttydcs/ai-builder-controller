package storage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"mime"
	"net/http"
	"os"
	"path"
	"slices"
	"sort"
	"strings"
	"time"
)

type storageRoute struct {
	Impl   StorageImplementation
	policy StoragePolicy
	P      string
}

func (s *Store) Route(volume StorageVolume, p string) (storageRoute, error) {
	id, root := volume.RootImplID, volume.RootSubpath
	match := "/"
	for _, m := range volume.Mounts {
		if Within(m.MountPath, p) && len(m.MountPath) > len(match) {
			match, id, root = m.MountPath, m.ImplID, m.Subpath
		}
	}
	s.Mu.Lock()
	defer s.Mu.Unlock()
	impl, ok := s.Registry.Implementations[id]
	if !ok {
		return storageRoute{}, missing()
	}
	policy, ok := s.Registry.Policies[impl.PolicyID]
	if !ok {
		return storageRoute{}, missing()
	}
	return storageRoute{impl, policy, path.Join("/", root, strings.TrimPrefix(p, match))}, nil
}

func allocatedStorageContext(ctx context.Context, v StorageVolume, r storageRoute) context.Context {
	if r.Impl.ID == storageGlobalImplementation && (v.Kind == "allocated_home" || v.Kind == "project_shared") {
		return WithAllocation(ctx, v.RootSubpath)
	}
	return ctx
}

func storageEntryAt(p string, raw RawEntryInfo) StorageEntry {
	media, preview, editable := StorageMediaType(p)
	entry := StorageEntry{Name: EntryName(p), Path: p, IsDir: raw.IsDir, Size: raw.Size, PreviewKind: "none"}
	if raw.ModTimeUnixMS != 0 {
		entry.Mtime = time.UnixMilli(raw.ModTimeUnixMS).UTC()
	}
	if !raw.IsDir {
		entry.MediaType, entry.PreviewKind, entry.EditableText = media, preview, editable
		entry.ETag = strings.Trim(raw.ETag, `"`)
		if entry.ETag == "" {
			entry.ETag = fmt.Sprintf("%x-%x", raw.Size, raw.ModTimeUnixMS)
		}
	}
	return entry
}

func StorageMediaType(p string) (string, string, bool) {
	ext := strings.ToLower(path.Ext(p))
	media, _, _ := mime.ParseMediaType(mime.TypeByExtension(ext))
	switch ext {
	case ".md", ".markdown":
		return "text/markdown", "markdown", true
	case ".json":
		return "application/json", "code", true
	case ".yaml", ".yml", ".toml", ".go", ".rs", ".py", ".ts", ".tsx", ".jsx", ".sh", ".ps1", ".sql", ".log", ".ini":
		return "text/plain", "code", true
	}
	switch {
	case media == "application/pdf":
		return media, "pdf", false
	case media == "image/png" || media == "image/jpeg" || media == "image/gif" || media == "image/webp":
		return media, "image", false
	case strings.HasPrefix(media, "audio/"):
		return media, "audio", false
	case strings.HasPrefix(media, "video/"):
		return media, "video", false
	case strings.HasPrefix(media, "text/") || media == "application/xml" || media == "image/svg+xml":
		return media, "code", true
	case media == "":
		media = "application/octet-stream"
	}
	return media, "none", false
}

func storageEntryWithReplicas(p string, n virtualNode) StorageEntry {
	entry := storageEntryAt(p, n.Info)
	if n.Blob != "" {
		summary := ReplicaSummary{Target: len(n.Replicas), Status: "healthy"}
		for _, status := range n.Replicas {
			switch status {
			case "synced":
				summary.Synced++
			case "failed":
				summary.Status = "degraded"
			case "pending":
				if summary.Status == "healthy" {
					summary.Status = "syncing"
				}
			}
		}
		entry.ReplicaSummary = &summary
	}
	return entry
}

func storageMountEntries(v StorageVolume, p string, entries map[string]StorageEntry) {
	for _, m := range v.Mounts {
		if m.MountPath == p || !Within(p, m.MountPath) {
			continue
		}
		suffix := RelativePath(strings.TrimPrefix(m.MountPath, p))
		part, rest, _ := strings.Cut(suffix, "/")
		child := path.Join(p, part)
		entry := storageEntryAt(child, RawEntryInfo{IsDir: true})
		if rest == "" {
			entry.IsMountPoint, entry.MountImplID = true, m.ImplID
		}
		if existing, ok := entries[part]; !ok || entry.IsMountPoint || !existing.IsDir {
			entries[part] = entry
		}
	}
}

func (s *Store) visibleNativeReplica(implID, id, p string) bool {
	s.Mu.Lock()
	defer s.Mu.Unlock()
	for _, job := range s.Registry.Jobs {
		if job.ImplID != implID || job.TargetDeviceID != id {
			continue
		}
		if (job.Operation == "delete" || job.Operation == "rename") && Within(job.ObjectOrPath, p) {
			return false
		}
		if job.Operation == "copy" && job.ObjectOrPath == p {
			return false
		}
	}
	return true
}

func (s *Store) localVFSStat(ctx context.Context, r storageRoute) (RawEntryInfo, error) {
	last := missing()
	for _, id := range s.targetsForRead(r.policy, nil) {
		if !s.visibleNativeReplica(r.Impl.ID, id, r.P) {
			continue
		}
		dev, err := s.Instance(id)
		if err == nil {
			var stat RawEntryInfo
			stat, err = dev.Stat(ctx, r.P)
			if err == nil {
				return stat, nil
			}
		}
		if !IsNotFound(err) {
			last = err
		}
	}
	return RawEntryInfo{}, last
}

func (s *Store) Stat(ctx context.Context, v StorageVolume, p string) (StorageEntry, error) {
	mounts := map[string]StorageEntry{}
	storageMountEntries(v, path.Dir(p), mounts)
	if p != "/" {
		if entry, ok := mounts[path.Base(p)]; ok && entry.Path == p {
			return entry, nil
		}
	}
	r, err := s.Route(v, p)
	if err != nil {
		return StorageEntry{}, err
	}
	if r.Impl.DirMode == "virtual" {
		mu := s.implementationLock(r.Impl.ID)
		mu.Lock()
		defer mu.Unlock()
		t, err := s.VirtualTree(r.Impl.ID)
		if err != nil {
			return StorageEntry{}, err
		}
		_, node, err := t.Lookup(r.P)
		if err != nil {
			return StorageEntry{}, err
		}
		return storageEntryWithReplicas(p, node), nil
	}
	info, err := s.localVFSStat(allocatedStorageContext(ctx, v, r), r)
	return storageEntryAt(p, info), err
}

func (s *Store) List(ctx context.Context, v StorageVolume, p string) ([]StorageEntry, error) {
	r, err := s.Route(v, p)
	if err != nil {
		return nil, err
	}
	ctx = allocatedStorageContext(ctx, v, r)
	entries := map[string]StorageEntry{}
	storageMountEntries(v, p, entries)
	fallback := missing()
	ok := false
	if r.Impl.DirMode == "virtual" {
		mu := s.implementationLock(r.Impl.ID)
		mu.Lock()
		defer mu.Unlock()
		t, err := s.VirtualTree(r.Impl.ID)
		if err != nil {
			return nil, err
		}
		_, node, err := t.Lookup(r.P)
		if err == nil && node.Info.IsDir {
			ok = true
			for name, id := range node.Children {
				if _, exists := entries[name]; !exists {
					entries[name] = storageEntryWithReplicas(path.Join(p, name), t.Nodes[id])
				}
			}
		} else if err != nil {
			fallback = err
		}
	} else {
		for _, id := range s.targetsForRead(r.policy, nil) {
			if !s.visibleNativeReplica(r.Impl.ID, id, r.P) {
				continue
			}
			dev, err := s.Instance(id)
			if err != nil {
				fallback = err
				continue
			}
			items, err := dev.ReadDir(ctx, r.P)
			if err != nil {
				if !IsNotFound(err) {
					fallback = err
				}
				continue
			}
			ok = true
			for _, entry := range items {
				if _, exists := entries[entry.Name]; !exists && PublicEntryName(entry.Name) && s.visibleNativeReplica(r.Impl.ID, id, path.Join(r.P, entry.Name)) {
					entries[entry.Name] = storageEntryAt(path.Join(p, entry.Name), entry)
				}
			}
		}
	}
	if !ok && len(entries) == 0 {
		return nil, fallback
	}
	out := make([]StorageEntry, 0, len(entries))
	for _, entry := range entries {
		out = append(out, entry)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].IsDir != out[j].IsDir {
			return out[i].IsDir
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
}

func (s *Store) Open(ctx context.Context, v StorageVolume, p string, offset, length int64) (io.ReadCloser, StorageEntry, string, error) {
	r, err := s.Route(v, p)
	if err != nil {
		return nil, StorageEntry{}, "", err
	}
	ctx = allocatedStorageContext(ctx, v, r)
	var replicas map[string]string
	bodyPath := r.P
	var virtual *virtualNode
	if r.Impl.DirMode == "virtual" {
		mu := s.implementationLock(r.Impl.ID)
		mu.Lock()
		t, err := s.VirtualTree(r.Impl.ID)
		if err != nil {
			mu.Unlock()
			return nil, StorageEntry{}, "", err
		}
		_, n, err := t.Lookup(r.P)
		mu.Unlock()
		if err != nil {
			return nil, StorageEntry{}, "", err
		}
		if n.Info.IsDir {
			return nil, StorageEntry{}, "", missing()
		}
		virtual = &n
		replicas, bodyPath = n.Replicas, VirtualBlobPath(n.Blob)
	}
	last := missing()
	if replicas != nil {
		last = problem(503, "STORAGE_REPLICA_UNAVAILABLE", "No synced storage replica is online.")
	}
	for _, id := range s.targetsForRead(r.policy, replicas) {
		if virtual == nil && !s.visibleNativeReplica(r.Impl.ID, id, r.P) {
			continue
		}
		dev, err := s.Instance(id)
		if err == nil {
			rc, info, redirect, openErr := dev.OpenRange(ctx, bodyPath, offset, length)
			if openErr == nil && !info.IsDir && (rc != nil || redirect != "") {
				if virtual != nil {
					return rc, storageEntryWithReplicas(p, *virtual), redirect, nil
				}
				return rc, storageEntryAt(p, info), redirect, nil
			}
			if rc != nil {
				rc.Close()
			}
			err = openErr
		}
		if err != nil && !IsNotFound(err) {
			last = err
		}
	}
	return nil, StorageEntry{}, "", last
}

func (s *Store) ProtectedVolumePath(v StorageVolume, p string, children bool) bool {
	if p == "/" {
		return true
	}
	if v.ID == StorageGlobalVolume {
		if p == "/users" || p == "/projects" {
			return true
		}
		s.Mu.Lock()
		defer s.Mu.Unlock()
		for _, vol := range s.Registry.Volumes {
			if (vol.Kind == "allocated_home" || vol.Kind == "project_shared") && p == vol.RootSubpath {
				return true
			}
		}
	}
	for _, m := range v.Mounts {
		if p == m.MountPath || children && Within(p, m.MountPath) {
			return true
		}
	}
	return false
}

func (s *Store) Put(ctx context.Context, v StorageVolume, p string, reader io.Reader, overwrite bool, expected string) (StorageEntry, error) {
	if s.ProtectedVolumePath(v, p, true) {
		return StorageEntry{}, invalid("Cannot replace a volume root or mount directory.")
	}
	r, err := s.Route(v, p)
	if err != nil {
		return StorageEntry{}, err
	}
	ctx = allocatedStorageContext(ctx, v, r)
	mu := s.implementationLock(r.Impl.ID)
	mu.Lock()
	defer mu.Unlock()
	var t *virtualTree
	var previous RawEntryInfo
	if r.Impl.DirMode == "virtual" {
		t, err = s.VirtualTree(r.Impl.ID)
		if err != nil {
			return StorageEntry{}, err
		}
		var n virtualNode
		_, n, err = t.Lookup(r.P)
		previous = n.Info
	} else {
		previous, err = s.localVFSStat(ctx, r)
	}
	exists := err == nil
	if exists {
		if previous.IsDir || !overwrite {
			return StorageEntry{}, conflict("The storage destination already exists.")
		}
	} else if !IsNotFound(err) && expected != "" {
		return StorageEntry{}, err
	}
	if expected != "" && (!exists || storageEntryAt(p, previous).ETag != strings.Trim(expected, `"`)) {
		return StorageEntry{}, problem(412, "ETAG_MISMATCH", "The file has changed. Reload it before saving.")
	}
	targetPath := r.P
	var blob string
	var nextTree *virtualTree
	if t != nil {
		blob, err = newID("")
		if err != nil {
			return StorageEntry{}, err
		}
		targetPath = VirtualBlobPath(blob)
		nextTree = t.clone()
		if err := s.mkdirVirtual(nextTree, path.Dir(r.P)); err != nil {
			return StorageEntry{}, err
		}
	}
	online := s.onlineDevices(ctx, r.policy)
	order := s.placementOrder(r.policy, online)
	// Preserve the device currently holding a native file when there is no
	// explicit backup rule. Pooling new writes must leave a single current path.
	if t == nil && exists {
		for i, id := range order {
			if !s.visibleNativeReplica(r.Impl.ID, id, r.P) {
				continue
			}
			if target, ok := online[id]; ok {
				if info, err := target.instance.Stat(ctx, r.P); err == nil && !info.IsDir {
					order = append([]string{id}, slices.Delete(slices.Clone(order), i, i+1)...)
					break
				}
			}
		}
	}
	chosen, err := planStorageSync(r.policy, order, online, nil)
	if err != nil {
		return StorageEntry{}, err
	}
	writePath := targetPath
	stagedNative := t == nil && len(r.policy.DeviceIDs) > 1
	if stagedNative {
		staging, err := newID(".aib-stage-")
		if err != nil {
			return StorageEntry{}, err
		}
		writePath = path.Join(path.Dir(targetPath), staging)
	}

	h := sha256.New()
	counter := &byteCountingReader{Reader: io.TeeReader(reader, h)}
	var input io.Reader = counter
	var spool *os.File
	if len(r.policy.DeviceIDs) > 1 {
		spool, err = os.CreateTemp(s.Directory, ".storage-upload-*")
		if err != nil {
			return StorageEntry{}, err
		}
		defer os.Remove(spool.Name())
		defer spool.Close()
		if _, err := io.Copy(spool, ContextReader{Context: ctx, Reader: counter}); err != nil {
			return StorageEntry{}, err
		}
		input = spool
	}
	synced := map[string]bool{}
	written := make(map[string]RawEntryInfo)
	for len(chosen) > 0 {
		for _, id := range chosen {
			if spool != nil {
				if _, err := spool.Seek(0, io.SeekStart); err != nil {
					return StorageEntry{}, err
				}
			}
			target := online[id]
			putInfo, putErr := target.instance.PutStream(ctx, writePath, input, overwrite && !stagedNative && t == nil)
			if putErr != nil {
				if len(r.policy.DeviceIDs) == 1 {
					return StorageEntry{}, putErr
				}
				delete(online, id)
				continue
			}
			synced[id] = true
			written[id] = putInfo
		}
		chosen, err = planStorageSync(r.policy, order, online, synced)
		if err != nil {
			if t != nil || stagedNative || !exists {
				s.queueStorageCleanup(r.Impl.ID, writePath, synced)
			}
			return StorageEntry{}, err
		}
	}
	if stagedNative {
		err := s.commitNativeStorageWrites(ctx, r, online, order, synced, writePath, overwrite)
		if err != nil {
			s.queueStorageCleanup(r.Impl.ID, writePath, synced)
			return StorageEntry{}, err
		}
	}
	replicas := map[string]string{}
	for id := range synced {
		replicas[id] = "synced"
	}
	source := ""
	for _, id := range s.targetsForRead(r.policy, replicas) {
		source = id
		break
	}
	if source == "" {
		for _, id := range order {
			if synced[id] {
				source = id
				break
			}
		}
	}
	info := written[source]
	if stagedNative {
		if current, statErr := online[source].instance.Stat(ctx, targetPath); statErr == nil {
			info = current
		}
	}
	info.Size, info.SHA256 = counter.n, hex.EncodeToString(h.Sum(nil))
	if info.ModTimeUnixMS == 0 {
		info.ModTimeUnixMS = s.now().UnixMilli()
	}
	if t != nil {
		info.ETag = info.SHA256
	}
	backup := planStorageBackups(r.policy, order, synced)
	if t == nil && exists {
		for _, id := range r.policy.DeviceIDs {
			if !synced[id] && !slices.Contains(backup, id) {
				if target, ok := online[id]; !ok {
					backup = append(backup, id)
				} else if _, err := target.instance.Stat(ctx, r.P); err == nil {
					backup = append(backup, id)
				}
			}
		}
	}
	for _, id := range backup {
		replicas[id] = "pending"
	}
	jobs := make([]ReplicaJob, 0, len(backup))
	for _, id := range backup {
		jobs = append(jobs, ReplicaJob{ImplID: r.Impl.ID, SourceDeviceID: source, TargetDeviceID: id, ObjectOrPath: targetPath, Operation: "copy", ExpectedSHA256: info.SHA256, Size: info.Size})
	}
	node := virtualNode{Info: info, Blob: blob, Replicas: replicas}
	var retired []virtualNode
	if t != nil {
		if exists {
			retired, err = unlinkVirtualNode(nextTree, r.P, false)
			if err != nil {
				return StorageEntry{}, err
			}
		}
		parent, _, err := nextTree.Lookup(path.Dir(r.P))
		if err != nil {
			return StorageEntry{}, err
		}
		nextTree.Nodes[blob] = node
		nextTree.setChild(parent, path.Base(r.P), blob)
		if err := s.saveVirtualTree(r.Impl.ID, nextTree); err != nil {
			s.queueStorageCleanup(r.Impl.ID, targetPath, synced)
			return StorageEntry{}, err
		}
	}
	jobs = append(jobs, virtualCleanupJobs(r.Impl.ID, retired)...)
	if err := s.enqueueReplicaJobs(r.Impl.ID, targetPath, synced, jobs); err != nil {
		return StorageEntry{}, err
	}
	return storageEntryWithReplicas(p, node), nil
}

// Publish native replicas only after the required devices have accepted the
// complete body. Move old versions aside until all synchronous renames finish.
func (s *Store) commitNativeStorageWrites(ctx context.Context, r storageRoute, targets map[string]storageTarget, order []string, staged map[string]bool, temporary string, overwrite bool) error {
	type commit struct {
		id                 string
		backedUp, promoted bool
	}
	backup := temporary + "-previous"
	commits := make([]commit, 0, len(staged))
	var failure error
	for _, id := range order {
		if !staged[id] {
			continue
		}
		d := targets[id].instance
		old, err := d.Stat(ctx, r.P)
		if err == nil && (!overwrite || old.IsDir) {
			failure = conflict("The storage destination already exists.")
			break
		}
		if err != nil && !IsNotFound(err) {
			failure = err
			break
		}
		commits = append(commits, commit{id: id})
		current := &commits[len(commits)-1]
		if err == nil {
			if failure = d.Rename(ctx, r.P, backup); failure != nil {
				break
			}
			current.backedUp = true
		}
		if failure = d.Rename(ctx, temporary, r.P); failure != nil {
			break
		}
		current.promoted = true
	}
	if failure != nil {
		rollback, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		rollbackFailed := false
		for _, current := range slices.Backward(commits) {
			d := targets[current.id].instance
			var err error
			if current.backedUp {
				err = d.Rename(rollback, backup, r.P)
			} else if current.promoted {
				err = d.Delete(rollback, r.P, false)
			}
			if err != nil && !IsNotFound(err) {
				rollbackFailed = true
			}
		}
		if rollbackFailed {
			return problem(503, "STORAGE_QUORUM_UNAVAILABLE", "Publishing storage replicas failed and an earlier version could not be restored.")
		}
		if StorageStatus(failure) == http.StatusConflict {
			return failure
		}
		return problem(503, "STORAGE_QUORUM_UNAVAILABLE", "The synchronous storage replicas could not be published.")
	}
	remove := map[string]bool{}
	for _, current := range commits {
		if current.backedUp {
			remove[current.id] = true
		}
	}
	s.queueStorageCleanup(r.Impl.ID, backup, remove)
	return nil
}

func (s *Store) Mkdir(ctx context.Context, v StorageVolume, p string) error {
	if p == "/" {
		return nil
	}
	r, err := s.Route(v, p)
	if err != nil {
		return err
	}
	ctx = allocatedStorageContext(ctx, v, r)
	mu := s.implementationLock(r.Impl.ID)
	mu.Lock()
	defer mu.Unlock()
	if r.Impl.DirMode == "virtual" {
		t, err := s.VirtualTree(r.Impl.ID)
		if err != nil {
			return err
		}
		next := t.clone()
		if err := s.mkdirVirtual(next, r.P); err != nil {
			return err
		}
		return s.saveVirtualTree(r.Impl.ID, next)
	}
	return s.nativeMutation(ctx, r, ReplicaJob{Operation: "mkdir", ObjectOrPath: r.P})
}

func (s *Store) Delete(ctx context.Context, v StorageVolume, p string, recursive bool) error {
	if s.ProtectedVolumePath(v, p, true) {
		return invalid("Cannot delete a volume root, allocation or mount directory.")
	}
	r, err := s.Route(v, p)
	if err != nil {
		return err
	}
	ctx = allocatedStorageContext(ctx, v, r)
	mu := s.implementationLock(r.Impl.ID)
	mu.Lock()
	defer mu.Unlock()
	if r.Impl.DirMode == "virtual" {
		t, err := s.VirtualTree(r.Impl.ID)
		if err != nil {
			return err
		}
		next := t.clone()
		files, err := unlinkVirtualNode(next, r.P, recursive)
		if err != nil {
			return err
		}
		if err := s.saveVirtualTree(r.Impl.ID, next); err != nil {
			return err
		}
		return s.enqueueReplicaJobs(r.Impl.ID, "", nil, virtualCleanupJobs(r.Impl.ID, files))
	}
	info, err := s.localVFSStat(ctx, r)
	if err != nil {
		return err
	}
	if info.IsDir && !recursive {
		entries, err := s.List(ctx, v, p)
		if err == nil && len(entries) > 0 {
			return conflict("The directory is not empty.")
		}
		if err != nil && !IsNotFound(err) {
			return err
		}
	}
	return s.nativeMutation(ctx, r, ReplicaJob{Operation: "delete", ObjectOrPath: r.P, Recursive: recursive})
}

func (s *Store) Move(ctx context.Context, v StorageVolume, from, to string, copyOnly, overwrite bool) error {
	if from == to {
		return nil
	}
	if s.ProtectedVolumePath(v, from, true) || s.ProtectedVolumePath(v, to, true) || Within(from, to) || Within(to, from) {
		return invalid("Cannot move or copy a storage root, mount, or directory into an overlapping path.")
	}
	source, err := s.Route(v, from)
	if err != nil {
		return err
	}
	target, err := s.Route(v, to)
	if err != nil {
		return err
	}
	if copyOnly || source.Impl.ID != target.Impl.ID {
		if err := s.copyVolumeEntry(ctx, v, from, to, overwrite); err != nil {
			return err
		}
		if copyOnly {
			return nil
		}
		return s.Delete(ctx, v, from, true)
	}
	if Within(source.P, target.P) || Within(target.P, source.P) {
		return invalid("Storage mount paths overlap at the move destination.")
	}
	mu := s.implementationLock(source.Impl.ID)
	mu.Lock()
	defer mu.Unlock()
	if source.Impl.DirMode == "virtual" {
		t, err := s.VirtualTree(source.Impl.ID)
		if err != nil {
			return err
		}
		next := t.clone()
		id, src, err := next.Lookup(source.P)
		if err != nil {
			return err
		}
		var retired []virtualNode
		if _, dest, err := next.Lookup(target.P); err == nil {
			if !overwrite || dest.Info.IsDir != src.Info.IsDir {
				return conflict("The storage destination already exists.")
			}
			retired, err = unlinkVirtualNode(next, target.P, false)
			if err != nil {
				return err
			}
		}
		if err := s.mkdirVirtual(next, path.Dir(target.P)); err != nil {
			return err
		}
		toParent, _, err := next.Lookup(path.Dir(target.P))
		if err != nil {
			return err
		}
		fromParent, _, err := next.Lookup(path.Dir(source.P))
		if err != nil {
			return err
		}
		next.setChild(fromParent, path.Base(source.P), "")
		next.setChild(toParent, path.Base(target.P), id)
		if err := s.saveVirtualTree(source.Impl.ID, next); err != nil {
			return err
		}
		return s.enqueueReplicaJobs(source.Impl.ID, "", nil, virtualCleanupJobs(source.Impl.ID, retired))
	}
	ctx = allocatedStorageContext(ctx, v, source)
	src, err := s.localVFSStat(ctx, source)
	if err != nil {
		return err
	}
	if dest, err := s.localVFSStat(ctx, target); err == nil {
		if !overwrite || dest.IsDir != src.IsDir {
			return conflict("The storage destination already exists.")
		}
	} else if !IsNotFound(err) {
		return err
	}
	return s.nativeMutation(ctx, source, ReplicaJob{Operation: "rename", ObjectOrPath: source.P, ToPath: target.P, Recursive: src.IsDir})
}

func (s *Store) copyVolumeEntry(ctx context.Context, v StorageVolume, from, to string, overwrite bool) error {
	return s.CopyBetweenVolumes(ctx, v, from, v, to, overwrite)
}

func (s *Store) CopyBetweenVolumes(ctx context.Context, fromVolume StorageVolume, from string, toVolume StorageVolume, to string, overwrite bool) error {
	source, err := s.Route(fromVolume, from)
	if err != nil {
		return err
	}
	target, err := s.Route(toVolume, to)
	if err != nil {
		return err
	}
	if source.Impl.ID == target.Impl.ID && (Within(source.P, target.P) || Within(target.P, source.P)) {
		return invalid("The source and destination resolve to overlapping storage paths.")
	}
	return s.copyVolumeTree(ctx, fromVolume, from, toVolume, to, overwrite)
}

func (s *Store) copyVolumeTree(ctx context.Context, fromVolume StorageVolume, from string, toVolume StorageVolume, to string, overwrite bool) error {
	info, err := s.Stat(ctx, fromVolume, from)
	if err != nil {
		return err
	}
	if !info.IsDir {
		body, _, _, err := s.Open(ctx, fromVolume, from, 0, -1)
		if err != nil {
			return err
		}
		defer body.Close()
		_, err = s.Put(ctx, toVolume, to, body, overwrite, "")
		return err
	}
	if _, err := s.Stat(ctx, toVolume, to); err == nil && !overwrite {
		return conflict("The storage destination already exists.")
	}
	children, err := s.List(ctx, fromVolume, from)
	if err != nil {
		return err
	}
	if err := s.Mkdir(ctx, toVolume, to); err != nil {
		return err
	}
	for _, entry := range children {
		if err := s.copyVolumeTree(ctx, fromVolume, entry.Path, toVolume, path.Join(to, entry.Name), overwrite); err != nil {
			return err
		}
	}
	return nil
}

func StorageRangeProblem() error {
	return problem(http.StatusRequestedRangeNotSatisfiable, "INVALID_RANGE", "The requested byte range is not available.")
}
