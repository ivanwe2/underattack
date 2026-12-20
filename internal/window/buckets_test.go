package window

import (
	"testing"
	"time"
)

var noon = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

// at returns an event that many seconds after noon.
func at(seconds float64) Event {
	return Event{Time: noon.Add(time.Duration(seconds * float64(time.Second)))}
}

func TestSum(t *testing.T) {
	b := NewBuckets()
	for s := range 600 { // one request a second for ten minutes
		b.Add(at(float64(s)))
	}
	tests := []struct {
		name   string
		end    float64
		length time.Duration
		want   int
	}{
		{"last minute", 300, time.Minute, 60},
		{"last five minutes", 300, 5 * time.Minute, 300},
		{"the bucket that is still filling doesn't count", 309, time.Minute, 60},
		{"just after the start", 20, time.Minute, 20},
		{"before the start", 0, time.Minute, 0},
		{"a minute after the end", 660, time.Minute, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := b.Sum(at(tt.end).Time, tt.length).Requests; got != tt.want {
				t.Errorf("got %d requests, want %d", got, tt.want)
			}
		})
	}
}

func TestBucketEdges(t *testing.T) {
	b := NewBuckets()
	b.Add(at(9.999))
	b.Add(at(10)) // the first moment of the next bucket
	if got := b.Sum(at(10).Time, Step).Requests; got != 1 {
		t.Errorf("12:00:00 to 12:00:10: got %d requests, want 1", got)
	}
	if got := b.Sum(at(20).Time, Step).Requests; got != 1 {
		t.Errorf("12:00:10 to 12:00:20: got %d requests, want 1", got)
	}
}

func TestOutOfOrder(t *testing.T) {
	b := NewBuckets()
	for _, s := range []float64{25, 5, 15, 4} {
		b.Add(at(s))
	}
	if got := b.Sum(at(10).Time, Step).Requests; got != 2 {
		t.Errorf("the first ten seconds: got %d requests, want 2", got)
	}
}

func TestForget(t *testing.T) {
	b := NewBuckets()
	for s := range 600 {
		b.Add(at(float64(s)))
	}
	before := b.Sum(at(600).Time, 5*time.Minute)
	b.Forget(at(300).Time)
	if len(b.counts) != 30 {
		t.Errorf("%d buckets left, want 30", len(b.counts))
	}
	if after := b.Sum(at(600).Time, 5*time.Minute); after != before {
		t.Errorf("the last five minutes changed: %+v, before %+v", after, before)
	}
}
