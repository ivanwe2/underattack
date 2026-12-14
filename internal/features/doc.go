// Package features turns a request's method, path and query into the model's
// feature vector (D7, D8). It is the only implementation of feature extraction
// in the project (D6): cmd/featurize uses it offline and cmd/tailer online.
// Every feature is defined in docs/phases/P2-featurizer.md, section 6, and
// docs/features.md.
//
// All counting works on bytes, never on runes: decoded URLs hold arbitrary
// bytes (CSIC writes Latin-1), and ranging over them as UTF-8 would change
// the counts.
package features
