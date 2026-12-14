package features

import "testing"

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
