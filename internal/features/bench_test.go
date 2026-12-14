package features

import "testing"

func BenchmarkExtract(b *testing.B) {
	for b.Loop() {
		for _, r := range requests {
			Extract(r.method, r.path, r.query)
		}
	}
}
