package window

import "time"

// Event is one scored request, reduced to what a window needs to know.
type Event struct {
	Time        time.Time
	Flagged     bool // the per-request model scored it above its threshold
	FailedLogin bool // a login attempt that the app answered with 401
	Attack      bool // the label; known only when replaying a lab run
}

// Counts is what happened during a stretch of time.
type Counts struct {
	Requests     int
	Flagged      int
	FailedLogins int
	Attacks      int // from the labels, for training and testing; never a model input
}

// Add counts one event.
func (c *Counts) Add(e Event) {
	c.Requests++
	if e.Flagged {
		c.Flagged++
	}
	if e.FailedLogin {
		c.FailedLogins++
	}
	if e.Attack {
		c.Attacks++
	}
}

// Plus returns the sum of c and d. Neither of them changes.
func (c Counts) Plus(d Counts) Counts {
	return Counts{
		Requests:     c.Requests + d.Requests,
		Flagged:      c.Flagged + d.Flagged,
		FailedLogins: c.FailedLogins + d.FailedLogins,
		Attacks:      c.Attacks + d.Attacks,
	}
}
