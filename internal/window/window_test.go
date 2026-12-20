package window

import "testing"

func TestCountsAdd(t *testing.T) {
	var c Counts // the zero value is ready to use
	c.Add(Event{})
	c.Add(Event{Flagged: true, Attack: true})
	c.Add(Event{FailedLogin: true})
	want := Counts{Requests: 3, Flagged: 1, FailedLogins: 1, Attacks: 1}
	if c != want {
		t.Errorf("after three events: got %+v, want %+v", c, want)
	}
}

func TestCountsPlus(t *testing.T) {
	a := Counts{Requests: 1, Flagged: 2, FailedLogins: 3, Attacks: 4}
	b := Counts{Requests: 10, Flagged: 20, FailedLogins: 30, Attacks: 40}
	want := Counts{Requests: 11, Flagged: 22, FailedLogins: 33, Attacks: 44}
	if got := a.Plus(b); got != want {
		t.Errorf("a.Plus(b): got %+v, want %+v", got, want)
	}
	if a != (Counts{1, 2, 3, 4}) || b != (Counts{10, 20, 30, 40}) {
		t.Errorf("Plus changed its inputs: a is now %+v, b is now %+v", a, b)
	}
}
