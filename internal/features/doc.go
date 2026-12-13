// Package features turns a schema.Request into the model's feature vector, using
// only the method, path and query (D7, D8). It is the only implementation of
// feature extraction in the project (D6): cmd/featurize uses it offline and
// cmd/tailer online.
//
// Ivan writes this package in P2.
package features
