package runtime

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// ContainerIndexEntry stores lightweight container identity and runtime metadata
// in memory so allocation, name uniqueness checks, and lookups run in O(1) without
// scanning every container.json or /proc/<pid>/stat on disk.
type ContainerIndexEntry struct {
	ID        string
	Name      string
	Created   time.Time
	PID       int
	PIDStart  int64
	Isolation string
	pending   bool
}

type indexDiskMeta struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Created   time.Time `json:"created"`
	PID       int       `json:"pid,omitempty"`
	PIDStart  int64     `json:"pidStart,omitempty"`
	Isolation string    `json:"isolation,omitempty"`
}

// ContainerIndex is a thread-safe in-memory index over one containers directory.
type ContainerIndex struct {
	dir string

	mu       sync.RWMutex
	hydrated bool
	byID     map[string]ContainerIndexEntry
	byName   map[string]string
}

// NewContainerIndex constructs an empty lazy-hydrated ContainerIndex for containersDir.
func NewContainerIndex(containersDir string) *ContainerIndex {
	return &ContainerIndex{
		dir:    containersDir,
		byID:   make(map[string]ContainerIndexEntry),
		byName: make(map[string]string),
	}
}

// Hydrate populates the index from disk if not already hydrated. It reads only
// lightweight metadata from each container.json without probing /proc/<pid>/stat.
func (idx *ContainerIndex) Hydrate() error {
	idx.mu.Lock()
	defer idx.mu.Unlock()
	if idx.hydrated {
		return nil
	}
	return idx.hydrateLocked()
}

// Refresh re-scans the containers directory to discover containers created by
// external processes, preserving any in-flight pending reservations.
func (idx *ContainerIndex) Refresh() error {
	idx.mu.Lock()
	defer idx.mu.Unlock()
	return idx.hydrateLocked()
}

func (idx *ContainerIndex) hydrateLocked() error {
	entries, err := os.ReadDir(idx.dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			for id, cur := range idx.byID {
				if !cur.pending {
					idx.deleteLocked(id)
				}
			}
			idx.hydrated = true
			return nil
		}
		return err
	}
	seen := make(map[string]struct{}, len(entries))
	for _, e := range entries {
		if !e.IsDir() || !idRE.MatchString(e.Name()) {
			continue
		}
		id := e.Name()
		if cur, exists := idx.byID[id]; exists && cur.pending {
			seen[id] = struct{}{}
			continue
		}
		meta, err := readIndexDiskMeta(filepath.Join(idx.dir, id, "container.json"))
		if err != nil || meta.ID != id || !ValidName(meta.Name) {
			continue
		}
		seen[id] = struct{}{}
		idx.upsertLocked(ContainerIndexEntry{
			ID:        meta.ID,
			Name:      meta.Name,
			Created:   meta.Created,
			PID:       meta.PID,
			PIDStart:  meta.PIDStart,
			Isolation: meta.Isolation,
		})
	}
	for id, cur := range idx.byID {
		if cur.pending {
			continue
		}
		if _, ok := seen[id]; !ok {
			idx.deleteLocked(id)
		}
	}
	idx.hydrated = true
	return nil
}

func readIndexDiskMeta(path string) (indexDiskMeta, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return indexDiskMeta{}, err
	}
	var meta indexDiskMeta
	if err := json.Unmarshal(b, &meta); err != nil {
		return indexDiskMeta{}, err
	}
	return meta, nil
}

func (idx *ContainerIndex) upsertLocked(entry ContainerIndexEntry) {
	if old, ok := idx.byID[entry.ID]; ok && old.Name != "" && old.Name != entry.Name {
		if idx.byName[old.Name] == entry.ID {
			delete(idx.byName, old.Name)
		}
	}
	idx.byID[entry.ID] = entry
	if entry.Name != "" {
		idx.byName[entry.Name] = entry.ID
	}
}

func (idx *ContainerIndex) deleteLocked(id string) {
	if old, ok := idx.byID[id]; ok {
		if old.Name != "" && idx.byName[old.Name] == id {
			delete(idx.byName, old.Name)
		}
		delete(idx.byID, id)
	}
}

// reconcileStaleLocked checks ONE single container.json on disk when an in-memory
// entry collides with a requested name. Never evicts an in-flight pending reservation.
func (idx *ContainerIndex) reconcileStaleLocked(ownerID string) {
	entry, ok := idx.byID[ownerID]
	if !ok || entry.pending {
		return
	}
	meta, err := readIndexDiskMeta(filepath.Join(idx.dir, ownerID, "container.json"))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			idx.deleteLocked(ownerID)
		}
		return
	}
	if meta.ID != ownerID || !ValidName(meta.Name) {
		idx.deleteLocked(ownerID)
		return
	}
	idx.upsertLocked(ContainerIndexEntry{
		ID:        meta.ID,
		Name:      meta.Name,
		Created:   meta.Created,
		PID:       meta.PID,
		PIDStart:  meta.PIDStart,
		Isolation: meta.Isolation,
	})
}

func (idx *ContainerIndex) isTakenLocked(candidate string) (ownerID string, taken bool) {
	if id, ok := idx.byName[candidate]; ok {
		return id, true
	}
	if _, ok := idx.byID[candidate]; ok {
		return candidate, true
	}
	return "", false
}

func (idx *ContainerIndex) pickUniqueIDLocked() string {
	for {
		id := randomHex(6)
		if _, exists := idx.byID[id]; exists {
			continue
		}
		if _, exists := idx.byName[id]; exists {
			continue
		}
		return id
	}
}

// Reserve atomically reserves a unique container ID and name in memory.
// When requestedName is empty, zero disk reads are performed (pure O(1)).
// When requestedName is non-empty, the index lazily hydrates at most once and
// lazily reconciles stale entries on collision via a single file stat/read.
func (idx *ContainerIndex) Reserve(requestedName string) (id, name string, err error) {
	idx.mu.Lock()
	defer idx.mu.Unlock()

	if requestedName != "" {
		if !idx.hydrated {
			if herr := idx.hydrateLocked(); herr != nil {
				return "", "", herr
			}
		}
		if ownerID, taken := idx.isTakenLocked(requestedName); taken {
			idx.reconcileStaleLocked(ownerID)
			if _, stillTaken := idx.isTakenLocked(requestedName); stillTaken {
				return "", "", fmt.Errorf("container name %q is already in use", requestedName)
			}
		}
		name = requestedName
	} else {
		for {
			cand := generateName()
			if _, taken := idx.isTakenLocked(cand); !taken {
				name = cand
				break
			}
		}
	}

	id = idx.pickUniqueIDLocked()
	idx.upsertLocked(ContainerIndexEntry{
		ID:      id,
		Name:    name,
		Created: time.Now().UTC(),
		pending: true,
	})
	return id, name, nil
}

// ReassignID swaps an in-flight reservation's ID after an atomic os.Mkdir
// collision while keeping its name reservation intact.
func (idx *ContainerIndex) ReassignID(oldID string) (string, error) {
	idx.mu.Lock()
	defer idx.mu.Unlock()
	entry, ok := idx.byID[oldID]
	if !ok {
		return "", fmt.Errorf("container reservation %s not found", oldID)
	}
	delete(idx.byID, oldID)
	newID := idx.pickUniqueIDLocked()
	entry.ID = newID
	idx.byID[newID] = entry
	if entry.Name != "" {
		idx.byName[entry.Name] = newID
	}
	return newID, nil
}

// Commit marks a previously reserved container as persisted and updates its metadata.
func (idx *ContainerIndex) Commit(info *Info) {
	if info == nil || info.ID == "" {
		return
	}
	idx.mu.Lock()
	idx.upsertLocked(ContainerIndexEntry{
		ID:        info.ID,
		Name:      info.Name,
		Created:   info.Created,
		PID:       info.PID,
		PIDStart:  info.PIDStart,
		Isolation: info.Isolation,
		pending:   false,
	})
	idx.mu.Unlock()
}

// Upsert updates or inserts a persisted container record into the index.
func (idx *ContainerIndex) Upsert(info *Info) {
	idx.Commit(info)
}

// Delete removes a container ID and its name mapping from the index.
func (idx *ContainerIndex) Delete(id string) {
	if id == "" {
		return
	}
	idx.mu.Lock()
	idx.deleteLocked(id)
	idx.mu.Unlock()
}

// Rename atomically updates a container's name mapping in memory.
func (idx *ContainerIndex) Rename(id, newName string) {
	idx.mu.Lock()
	defer idx.mu.Unlock()
	if cur, ok := idx.byID[id]; ok {
		if cur.Name != "" && idx.byName[cur.Name] == id {
			delete(idx.byName, cur.Name)
		}
		cur.Name = newName
		cur.pending = false
		idx.byID[id] = cur
		if newName != "" {
			idx.byName[newName] = id
		}
		return
	}
	idx.upsertLocked(ContainerIndexEntry{ID: id, Name: newName})
}

// LookupName returns the container ID currently indexed under name in O(1),
// lazily hydrating once if needed.
func (idx *ContainerIndex) LookupName(name string) (string, bool, error) {
	idx.mu.RLock()
	if idx.hydrated {
		id, ok := idx.byName[name]
		idx.mu.RUnlock()
		return id, ok, nil
	}
	idx.mu.RUnlock()

	idx.mu.Lock()
	defer idx.mu.Unlock()
	if !idx.hydrated {
		if err := idx.hydrateLocked(); err != nil {
			return "", false, err
		}
	}
	id, ok := idx.byName[name]
	return id, ok, nil
}

// CheckNameAvailable reports whether name is currently taken by another container.
// Lazily hydrates once and lazily reconciles stale entries on collision in O(1).
func (idx *ContainerIndex) CheckNameAvailable(name string) (ownerID string, taken bool, err error) {
	idx.mu.Lock()
	defer idx.mu.Unlock()
	if !idx.hydrated {
		if herr := idx.hydrateLocked(); herr != nil {
			return "", false, herr
		}
	}
	if id, ok := idx.isTakenLocked(name); ok {
		idx.reconcileStaleLocked(id)
		if id2, still := idx.isTakenLocked(name); still {
			return id2, true, nil
		}
	}
	return "", false, nil
}

// FindLiveTenantAnchorPID returns the PID of a live VM in this index running
// under IsolationTenant so sibling Mode A VMs of the same tenant can join its
// PR_SCHED_CORE cookie without scanning disk.
func (idx *ContainerIndex) FindLiveTenantAnchorPID() int {
	type cand struct {
		pid   int
		start int64
	}
	var cands []cand
	idx.mu.RLock()
	for _, e := range idx.byID {
		if e.Isolation == IsolationTenant && e.PID > 0 && !e.pending {
			cands = append(cands, cand{pid: e.PID, start: e.PIDStart})
		}
	}
	idx.mu.RUnlock()
	for _, c := range cands {
		if processAlive(c.pid, c.start) {
			return c.pid
		}
	}
	return 0
}

// Len returns the number of containers tracked in memory.
func (idx *ContainerIndex) Len() int {
	idx.mu.RLock()
	n := len(idx.byID)
	idx.mu.RUnlock()
	return n
}
