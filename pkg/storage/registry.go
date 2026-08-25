package storage

import (
	"fmt"
	"sort"
	"sync"
)

// MountTable is a thread-safe, priority-ordered collection of mounts.
// Reads take the RLock; All()/Get() return copies, so callers can never
// mutate internal state through the returned values (safety rule 7: no
// aliasing, no side-effect mutations).
type MountTable struct {
	mu      sync.RWMutex
	byID    map[string]*Mount
	ordered []*Mount          // priority ascending, then ID ascending
}

// NewMountTable creates an empty table.
func NewMountTable() *MountTable {
	return &MountTable{byID: make(map[string]*Mount)}
}

// Add validates and registers a mount. Duplicate IDs are rejected.
func (t *MountTable) Add(m *Mount) error {
	if m == nil {
		return fmt.Errorf("storage: nil mount")
	}
	if err := m.Validate(); err != nil {
		return err
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, ok := t.byID[m.ID]; ok {
		return fmt.Errorf("storage: mount %s already registered", m.ID)
	}
	cp := *m
	t.byID[cp.ID] = &cp
	t.ordered = append(t.ordered, &cp)
	sort.SliceStable(t.ordered, func(i, j int) bool {
		if t.ordered[i].Priority != t.ordered[j].Priority {
			return t.ordered[i].Priority < t.ordered[j].Priority
		}
		return t.ordered[i].ID < t.ordered[j].ID
	})
	return nil
}

// Remove unregisters a mount by ID.
func (t *MountTable) Remove(id string) error {
	if !ValidMountID(id) {
		return fmt.Errorf("storage: invalid mount id %q", id)
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, ok := t.byID[id]; !ok {
		return fmt.Errorf("storage: mount %s not registered", id)
	}
	delete(t.byID, id)
	ordered := make([]*Mount, 0, len(t.ordered))
	for _, m := range t.ordered {
		if m.ID != id {
			ordered = append(ordered, m)
		}
	}
	t.ordered = ordered
	return nil
}

// Get returns a copy of the mount, or false if it is not registered.
func (t *MountTable) Get(id string) (*Mount, bool) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	m, ok := t.byID[id]
	if !ok {
		return nil, false
	}
	cp := *m
	return &cp, true
}

// All returns copies of every mount, sorted by priority then ID.
func (t *MountTable) All() []*Mount {
	t.mu.RLock()
	defer t.mu.RUnlock()
	out := make([]*Mount, len(t.ordered))
	for i, m := range t.ordered {
		cp := *m
		out[i] = &cp
	}
	return out
}

// Len returns the number of registered mounts.
func (t *MountTable) Len() int {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return len(t.ordered)
}
