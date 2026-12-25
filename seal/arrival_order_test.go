package seal

import (
	"errors"
	"fmt"
	"testing"
	"time"
)

type arrival struct {
	isCopy bool
	read   time.Duration
}

var errStaleArrival = errors.New("stale")

// why: a sealed request opens once, though each request may wait any time between reading the clock and reaching the
// guard. The moments are those where an answer can change for a request sealed 120 s ahead: its first and last fresh
// ones, the first one past them, and one either side of a prune.
func TestNoOrderOfArrivalsAdmitsACopiedRequestTwice(t *testing.T) {
	const longest = 5
	var arrivals []arrival
	for _, read := range []time.Duration{0, 10 * time.Second, 231 * time.Second, 241*time.Second - 1, 241 * time.Second, 251 * time.Second} {
		arrivals = append(arrivals, arrival{true, read}, arrival{false, read})
	}
	order := make([]arrival, 0, longest)
	tried := 0
	var extend func()
	extend = func() {
		if fault := arrivalsFault(order); fault != "" {
			t.Fatalf("%v: %s", order, fault)
		}
		tried++
		if len(order) == longest {
			return
		}
		for _, next := range arrivals {
			order = append(order, next)
			extend()
			order = order[:len(order)-1]
		}
	}
	extend()
	t.Logf("%d orders of up to %d arrivals", tried, longest)
}

func arrivalsFault(order []arrival) string {
	var replays Replays
	opened, latest := false, time.Duration(0)
	for i, a := range order {
		latest = max(latest, a.read)
		if !a.isCopy {
			if !admits(&replays, [encSize]byte{1, byte(i)}, arrivalAt(a.read)) {
				return fmt.Sprintf("arrival %d, another request, is refused at its first arrival", i)
			}
			continue
		}
		answer := copyArrives(&replays, a.read)
		if fault := copyFault(answer, opened, a.read, latest); fault != "" {
			return fmt.Sprintf("arrival %d, the copied request, %s", i, fault)
		}
		opened = opened || answer == nil
	}
	return ""
}

func copyArrives(r *Replays, read time.Duration) error {
	sealed := Request{Head: Head{TS: arrivalAt(120 * time.Second).Unix()}}
	_, err := r.Admit([encSize]byte{}, arrivalAt(read), func(at time.Time) error {
		if !sealed.Fresh(at, arrivalAt(0)) {
			return errStaleArrival
		}
		return nil
	})
	return err
}

func copyFault(answer error, opened bool, read, latest time.Duration) string {
	const freshFor = 241 * time.Second
	switch {
	case answer == nil && opened:
		return "opens again"
	case answer == nil && read >= freshFor:
		return "opens though it was stale when it read the clock"
	case errors.Is(answer, ErrReplayed) && !opened:
		return "is told it was opened before, and it never was"
	case errors.Is(answer, errStaleArrival) && latest < freshFor:
		return "is told it is stale while no reading says so"
	}
	return ""
}

func arrivalAt(offset time.Duration) time.Time { return time.Unix(1_800_000_000, 0).Add(offset) }
