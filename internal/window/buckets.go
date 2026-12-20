package window

import "time"

// Step is the length of one bucket, and how often the windows move.
const Step = 10 * time.Second

// Buckets holds one Counts for every Step of time. Create it with NewBuckets.
type Buckets struct {
	counts map[int64]Counts // the key is the bucket's number, see bucketOf
}

// NewBuckets returns an empty set of buckets.
func NewBuckets() *Buckets {
	return &Buckets{counts: make(map[int64]Counts)}
}

// bucketOf numbers the buckets: all times within the same Step get the same number.
func bucketOf(t time.Time) int64 {
	return t.UnixNano() / int64(Step)
}

// Add counts one event in the bucket of its own time, so events may arrive out of order.
func (b *Buckets) Add(e Event) {
	n := bucketOf(e.Time)
	c := b.counts[n] // a copy; all zeros if the bucket is new
	c.Add(e)
	b.counts[n] = c
}

// Sum adds up the full buckets of the given length that lie before end.
func (b *Buckets) Sum(end time.Time, length time.Duration) Counts {
	var total Counts
	last := bucketOf(end) // still filling, so not included
	for n := last - int64(length/Step); n < last; n++ {
		total = total.Plus(b.counts[n])
	}
	return total
}

// Forget drops the buckets that lie before t, so a long run doesn't fill the memory.
func (b *Buckets) Forget(t time.Time) {
	first := bucketOf(t)
	for n := range b.counts {
		if n < first {
			delete(b.counts, n)
		}
	}
}
