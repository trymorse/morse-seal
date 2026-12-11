package seal

import (
	"fmt"
	"math/rand/v2"
	"testing"
	"time"
)

// why: a sealed request's bytes carry one ts, and the worker admits it only when Fresh and then Replays.Admit pass at
// one clock reading (worker/sealed.go). Anyone holding a copy may send it again at any later moment, so each copy is
// admitted at its first fresh arrival and never again, the last second of the replay window included.
func TestSeededACopiedSealedRequestIsAdmittedOnceAndNeverAgain(t *testing.T) {
	rng := rand.New(rand.NewPCG(5282, 240))
	for run := range 16 {
		if fault := copiedRequestsFault(rng); fault != "" {
			t.Fatalf("run %d: %s", run, fault)
		}
	}
}

type copiedWorld struct {
	started  time.Time
	replays  Replays
	copies   []Request
	admitted map[[encSize]byte]time.Time
}

// why: each copy's ts lies between 120 s behind the clock's second and 180 s ahead of it, and copies stop well
// before the run ends, so every copy is fresh for at least one arrival and must be admitted once. A ts ahead by more
// than 120 s waits until it is exactly 120 s ahead, the lead that keeps a request fresh longest after its admission.
func copiedRequestsFault(rng *rand.Rand) string {
	identity, err := NewIdentity()
	if err != nil {
		return err.Error()
	}
	w := copiedWorld{started: time.Unix(1_800_000_000, rng.Int64N(int64(time.Second))), admitted: map[[encSize]byte]time.Time{}}
	now := w.started.Add(5 * time.Minute)
	for step := range 1600 {
		now = now.Add(time.Duration(rng.Int64N(int64(time.Second))))
		if step < 1200 && rng.IntN(16) == 0 {
			req, err := sealedCopy(rng, identity, now.Unix()-120+rng.Int64N(301))
			if err != nil {
				return err.Error()
			}
			w.copies = append(w.copies, req)
		}
		if fault := w.sendEveryCopy(now); fault != "" {
			return fmt.Sprintf("step %d: %s", step, fault)
		}
	}
	if len(w.admitted) != len(w.copies) {
		return fmt.Sprintf("%d of %d copies were admitted, but each was fresh for an arrival", len(w.admitted), len(w.copies))
	}
	return ""
}

func (w *copiedWorld) sendEveryCopy(now time.Time) string {
	for _, req := range w.copies {
		if !req.Fresh(now, w.started) {
			continue
		}
		at, before := w.admitted[req.Enc]
		got := w.replays.Admit(req.Enc, now)
		if got && before {
			return fmt.Sprintf("a copy with ts %d, first admitted at %s, is admitted again %s later while still fresh", req.TS, at.UTC().Format(time.RFC3339Nano), now.Sub(at))
		}
		if !got && !before {
			return fmt.Sprintf("a copy with ts %d is refused at its first fresh arrival, %s", req.TS, now.UTC().Format(time.RFC3339Nano))
		}
		if got {
			w.admitted[req.Enc] = now
		}
	}
	return ""
}

func sealedCopy(rng *rand.Rand, identity *Identity, ts int64) (Request, error) {
	key := identity.PublicKey()
	if rng.IntN(2) == 0 {
		key = identity.XWingPublicKey()
	}
	head := Head{Method: "POST", Path: "/v1/chat/completions", Headers: map[string]string{"Content-Type": "application/json"}, TS: ts}
	sealed, _, err := Seal([][]byte{key}, head, []byte(`{"model":"m","messages":[{"role":"user","content":"hi"}]}`))
	if err != nil {
		return Request{}, err
	}
	return identity.Open(sealed)
}
