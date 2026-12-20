// Package window adds up scored requests over the last minute and the last
// five minutes, and evaluates the window models (logistic regressions whose
// coefficients come from a JSON file), giving P(under attack) (D2, D12, D51).
//
// Ivan writes this package in P8.
package window
