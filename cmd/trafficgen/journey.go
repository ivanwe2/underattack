package main

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"math/rand/v2"
	"slices"
	"time"
)

// browse runs random journeys until ctx ends. A failed journey is logged and
// the user goes on with the next one, as a person would retry.
func (u *user) browse(ctx context.Context, tpl *templates, ticks <-chan time.Time, logger *slog.Logger) {
	u.state["email"] = fmt.Sprintf("lab-u%d-%d@juice-sh.op", u.id, time.Now().UnixNano())
	// Sorted keys: map order is random, and the seed must give the same values.
	for _, name := range slices.Sorted(maps.Keys(tpl.UserValues)) {
		u.state[name] = choose(u.rng, tpl.UserValues[name])
	}
	for ctx.Err() == nil {
		j := pick(u.rng, tpl.Journeys)
		u.journeys++
		if err := u.runJourney(ctx, tpl, j, ticks); err != nil && ctx.Err() == nil {
			u.errors++
			logger.Warn("journey failed", "user", u.id, "journey", j.Name, "error", err.Error())
		}
	}
}

// runJourney runs a journey's steps, with a think-time pause before each step
// and a turn at the rate limiter before each request.
func (u *user) runJourney(ctx context.Context, tpl *templates, j journey, ticks <-chan time.Time) error {
	for _, name := range j.Steps {
		if u.done[name] && slices.Contains(tpl.Once, name) {
			continue // e.g. register: only the first time
		}
		if err := sleep(ctx, u.pause()); err != nil {
			return err
		}
		step := map[string]any{}
		for _, v := range slices.Sorted(maps.Keys(tpl.StepValues)) {
			step[v] = choose(u.rng, tpl.StepValues[v])
		}
		for _, r := range tpl.Steps[name] {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-ticks:
			}
			vals := maps.Clone(u.state) // fresh each request: a response may have saved new values
			maps.Copy(vals, step)
			vals["rand"] = u.randString(8)
			vals["date"] = time.Now().Format("Mon Jan 02 2006") // JavaScript's toDateString
			status, err := u.send(ctx, r, vals)
			if err != nil {
				return fmt.Errorf("step %s: %s %s: %w", name, r.Method, r.Path, err)
			}
			u.requests++
			u.statuses[status]++
		}
		u.done[name] = true // only once the whole step worked
	}
	return nil
}

// pick chooses a journey at random, in proportion to the weights: with
// weights 35 and 15, the first comes 70% of the time.
func pick(rng *rand.Rand, journeys []journey) journey {
	total := 0
	for _, j := range journeys {
		total += j.Weight
	}
	n := rng.IntN(total)
	for _, j := range journeys {
		if n < j.Weight {
			return j
		}
		n -= j.Weight
	}
	panic("unreachable: n is below the total of the weights")
}

// choose returns a random element of a list, which must not be empty.
func choose[T any](rng *rand.Rand, list []T) T {
	return list[rng.IntN(len(list))]
}

// pause is a random think time between half and one and a half times -think.
func (u *user) pause() time.Duration {
	if u.think <= 0 {
		return 0
	}
	return u.think/2 + time.Duration(u.rng.Int64N(int64(u.think)))
}

// sleep waits for d, or less if ctx ends first.
func sleep(ctx context.Context, d time.Duration) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(d):
		return nil
	}
}

const randChars = "abcdefghijklmnopqrstuvwxyz0123456789"

// randString returns n random letters and digits, like socket.io's t= parameter.
func (u *user) randString(n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = randChars[u.rng.IntN(len(randChars))]
	}
	return string(b)
}
