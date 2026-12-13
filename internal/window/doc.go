// Package window groups per-request attack scores into sliding one-minute
// windows and evaluates the window model (a logistic regression whose
// coefficients come from a JSON file), giving P(under attack) (D2, D12).
//
// Ivan writes this package in P8.
package window
