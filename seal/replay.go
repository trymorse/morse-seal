package seal

import (
	"sync"
	"time"
)

// why: Fresh compares whole seconds, so a request admitted with its ts MaxSkew ahead of the clock's second stays fresh
// to the end of the second 2*MaxSkew later, up to a second past 2*MaxSkew. The extra second leaves no moment where a
// copy is still fresh and its enc already forgotten.
const ReplayWindow = 2*MaxSkew + time.Second

const pruneReplaysEvery = 10 * time.Second

type Replays struct {
	mu     sync.Mutex
	seen   map[[encSize]byte]time.Time
	pruned time.Time
}

func (r *Replays) Admit(enc [encSize]byte, now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.seen == nil {
		r.seen = map[[encSize]byte]time.Time{}
	}
	if now.Sub(r.pruned) >= pruneReplaysEvery {
		r.pruned = now
		for e, at := range r.seen {
			if now.Sub(at) >= ReplayWindow {
				delete(r.seen, e)
			}
		}
	}
	if at, ok := r.seen[enc]; ok && now.Sub(at) < ReplayWindow {
		return false
	}
	r.seen[enc] = now
	return true
}
