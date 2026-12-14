package features

import "testing"

func TestDecode(t *testing.T) {
	tests := []struct {
		name, in   string
		plus       bool
		want       string
		valid, bad int
	}{
		{"nothing to decode", "/index.jsp", false, "/index.jsp", 0, 0},
		{"one escape", "id=7%27", true, "id=7'", 1, 0},
		{"lowercase hex", "%3c%3E", true, "<>", 2, 0},
		{"plus in a query is a space", "a+b", true, "a b", 0, 0},
		{"plus in a path stays", "/a+b", false, "/a+b", 0, 0},
		{"encoded plus stays a plus", "a%2Bb", true, "a+b", 1, 0},
		{"broken: not hex", "%zz", true, "%zz", 0, 1},
		{"broken: cut off at the end", "abc%2", true, "abc%2", 0, 1},
		{"broken: lone percent", "100%", true, "100%", 0, 1},
		{"double encoding is decoded once", "%2527", true, "%27", 1, 0},
		{"non-UTF-8 byte", "A%F1adir", true, "A\xf1adir", 1, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, valid, bad := decode(tt.in, tt.plus)
			if got != tt.want || valid != tt.valid || bad != tt.bad {
				t.Errorf("decode(%q, %v) = (%q, %d, %d), want (%q, %d, %d)",
					tt.in, tt.plus, got, valid, bad, tt.want, tt.valid, tt.bad)
			}
		})
	}
}

func TestValidEscapes(t *testing.T) {
	for in, want := range map[string]int{"": 0, "%27": 1, "%27%3C": 2, "%2": 0, "%%41": 1, "100%": 0} {
		if got := validEscapes(in); got != want {
			t.Errorf("validEscapes(%q) = %d, want %d", in, got, want)
		}
	}
}
