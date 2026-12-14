package features

import (
	"fmt"
	"math"
	"slices"
	"testing"
)

func TestNames(t *testing.T) {
	got := Names()
	if len(got) != 37 {
		t.Errorf("len(Names()) = %d, want 37 (section 6 of the P2 plan)", len(got))
	}
	seen := map[string]bool{}
	for _, name := range got {
		if seen[name] {
			t.Errorf("duplicate feature name %q", name)
		}
		seen[name] = true
	}
	got[0] = "changed"
	if Names()[0] == "changed" {
		t.Error("Names returned the package's own slice; callers could change it")
	}
}

// feature returns one named feature of a request's vector.
func feature(t *testing.T, name, method, path, query string) float64 {
	t.Helper()
	i := slices.Index(names, name)
	if i < 0 {
		t.Fatalf("no feature named %q", name)
	}
	return Extract(method, path, query)[i]
}

func TestFeatures(t *testing.T) {
	tests := []struct {
		feature, method, path, query string
		want                         float64
	}{
		{"path_len", "GET", "/a%20b", "", 6},
		{"query_len", "GET", "/", "id=7", 4},
		{"path_depth", "GET", "/a//b/", "", 2},
		{"path_depth", "GET", "/", "", 0},
		{"param_count", "GET", "/", "a=1&&b=2&", 2},
		{"max_value_len", "GET", "/", "a=1&b=%27or%271", 5},
		{"max_value_len", "GET", "/", "<script>", 8},
		{"pct_count", "GET", "/a%20b", "q=%27", 2},
		{"double_enc_count", "GET", "/", "q=%2527", 1},
		{"bad_escape_count", "GET", "/100%", "q=%zz", 2},
		{"non_ascii_count", "GET", "/", "B1=A%F1adir", 1},
		{"digit_ratio", "GET", "/", "id=12", 2.0 / 6},
		{"upper_ratio", "GET", "/AB", "", 2.0 / 3},
		{"special_ratio", "GET", "/a", "", 0.5},
		{"digit_ratio", "GET", "", "", 0},
		{"n_squote", "GET", "/", "q=%27or%271", 2},
		{"n_lt", "GET", "/", "q=%3Cscript%3E", 1},
		{"n_percent", "GET", "/", "q=%2527", 1},
		{"query_entropy", "GET", "/", "aaaa", 0},
		{"query_entropy", "GET", "/", "abcd", 2},
		{"path_entropy", "GET", "/ab/", "", 1.5},
	}
	for _, tt := range tests {
		t.Run(fmt.Sprintf("%s %s?%s", tt.feature, tt.path, tt.query), func(t *testing.T) {
			got := feature(t, tt.feature, tt.method, tt.path, tt.query)
			if math.IsNaN(got) || math.Abs(got-tt.want) > 1e-9 {
				t.Errorf("%s = %v, want %v", tt.feature, got, tt.want)
			}
		})
	}
}
