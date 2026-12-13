package schema

import "time"

// Request is one HTTP request, as every parser produces it and every consumer
// reads it. Only Method, Path and Query may become model features (D7).
type Request struct {
	Time       time.Time // when it was received; zero if the source has no timestamps
	Client     string    // client IP or source id; never a feature
	Method     string    // "GET", "POST", ... as written in the source
	Path       string    // raw, not decoded; internal/features decodes
	Query      string    // raw query string, without the '?'
	Status     int       // response status, 0 if unknown; never a feature (window layer only)
	HasBody    bool      // the request carried a body; never a feature (D7, D25)
	Label      Label     // what the source says the request is
	AttackType string    // dataset-specific attack class, "" if none or unknown
	Source     string    // dataset file or lab traffic source, e.g. "csic-test-anomalous"
}

// Label says whether a request is an attack, according to its source.
type Label int

// The zero value is LabelUnknown, so a parser that forgets to set Label
// produces an unknown request, never a benign one.
const (
	LabelUnknown Label = iota
	LabelBenign
	LabelAttack
)

// String makes labels readable in test failures and logs.
func (l Label) String() string {
	switch l {
	case LabelBenign:
		return "benign"
	case LabelAttack:
		return "attack"
	default:
		return "unknown"
	}
}

// MarshalText writes a Label as its name in JSON and other text formats, so
// golden files read "attack" instead of 2. It makes Label an encoding.TextMarshaler.
func (l Label) MarshalText() ([]byte, error) {
	return []byte(l.String()), nil
}
