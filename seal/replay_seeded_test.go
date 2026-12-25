package seal

import (
	"fmt"
	"math/rand/v2"
	"testing"
	"time"
)

// why: the worker answers sealed_stale for a request whose ts lies more than 120 s from its clock's second or before
// it started, then sealed_replay for an enc it admitted within ReplayWindow. It keeps one cache for every sealed
// request, so the cache must forget old encs and hold no more than a window and a prune interval.
func TestSeededSealedArrivalsAreRefusedWhenStaleOrReplayed(t *testing.T) {
	rng := rand.New(rand.NewPCG(4272, 71))
	for run := range 32 {
		if fault := seededArrivalsFault(rng); fault != "" {
			t.Fatalf("run %d: %s", run, fault)
		}
	}
}

func seededArrivalsFault(rng *rand.Rand) string {
	var replays Replays
	admitted := map[[encSize]byte]time.Time{}
	encs := seededEncs(rng)
	now := time.Unix(1_800_000_000, 0)
	for step := range 200 {
		now = now.Add(time.Duration(rng.Int64N(int64(ReplayWindow / 4))))
		started := now.Add(-time.Duration(rng.Int64N(int64(3 * MaxSkew))))
		fresh, fault := seededFreshness(rng, now, started)
		if fault != "" {
			return fmt.Sprintf("step %d: %s", step, fault)
		}
		if !fresh {
			continue
		}
		enc := encs[rng.IntN(len(encs))]
		at, seen := admitted[enc]
		want := !seen || now.Sub(at) >= ReplayWindow
		if got := admits(&replays, enc, now); got != want {
			return fmt.Sprintf("step %d: an enc seen before %t, last admitted %s ago, is admitted %t, want %t", step, seen, now.Sub(at), got, want)
		}
		if want {
			admitted[enc] = now
		}
		if oldest := oldestKept(&replays, now); oldest >= ReplayWindow+pruneReplaysEvery {
			return fmt.Sprintf("step %d: the cache keeps an enc admitted %s ago", step, oldest)
		}
	}
	return ""
}

func admits(r *Replays, enc [encSize]byte, now time.Time) bool {
	_, err := r.Admit(enc, now, func(time.Time) error { return nil })
	return err == nil
}

func seededFreshness(rng *rand.Rand, now, started time.Time) (drawnIsFresh bool, fault string) {
	window := int64(ReplayWindow / time.Second)
	aReplayWindowAway := []int64{now.Unix() - window, now.Unix() + window}
	for _, ts := range aReplayWindowAway {
		if (Request{Head: Head{TS: ts}}).Fresh(now, time.Unix(0, 0)) {
			return false, fmt.Sprintf("ts %d is fresh at %d, a replay window away", ts, now.Unix())
		}
	}
	ts := now.Unix() - window + rng.Int64N(2*window+1)
	skew := now.Unix() - ts
	want := skew >= -120 && skew <= 120 && ts >= started.Unix()
	if got := (Request{Head: Head{TS: ts}}).Fresh(now, started); got != want {
		return got, fmt.Sprintf("ts %d at %d with the proxy started at %d is fresh %t, want %t", ts, now.Unix(), started.Unix(), got, want)
	}
	return want, ""
}

func seededEncs(rng *rand.Rand) [][encSize]byte {
	encs := make([][encSize]byte, 1+rng.IntN(6))
	for i := range encs {
		for j := range encs[i] {
			encs[i][j] = byte(rng.Uint32())
		}
	}
	return encs
}

func oldestKept(r *Replays, now time.Time) time.Duration {
	var oldest time.Duration
	for _, at := range r.seen {
		oldest = max(oldest, now.Sub(at))
	}
	return oldest
}
