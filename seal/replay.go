package seal

import (
	"errors"
	"sync"
	"time"
)

// why: Fresh compares whole seconds, so a request admitted with its ts MaxSkew ahead of the clock's second stays fresh
// to the end of the second 2*MaxSkew later, up to a second past 2*MaxSkew. The extra second leaves no moment where a
// copy is still fresh and its enc already forgotten.
const ReplayWindow = 2*MaxSkew + time.Second

const pruneReplaysEvery = 10 * time.Second

var ErrReplayed = errors.New("seal: the request was opened before")

type Replays struct {
	mu     sync.Mutex
	seen   map[[encSize]byte]time.Time
	pruned time.Time
}

// why: a request reads the clock before it waits for the lock, so a later one can get here first and forget an enc that
// this request copies. Judged no earlier than the last prune, such a copy is stale: an enc is forgotten only once no
// copy of it is fresh. judge runs under the lock, and Admit returns the moment it judged at.
func (r *Replays) Admit(enc [encSize]byte, read time.Time, judge func(at time.Time) error) (time.Time, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	at := read
	if at.Before(r.pruned) {
		at = r.pruned
	}
	if err := judge(at); err != nil {
		return at, err
	}
	if r.seen == nil {
		r.seen = map[[encSize]byte]time.Time{}
	}
	if at.Sub(r.pruned) >= pruneReplaysEvery {
		r.pruned = at
		for e, admitted := range r.seen {
			if at.Sub(admitted) >= ReplayWindow {
				delete(r.seen, e)
			}
		}
	}
	if admitted, ok := r.seen[enc]; ok && at.Sub(admitted) < ReplayWindow {
		return at, ErrReplayed
	}
	r.seen[enc] = at
	return at, nil
}
