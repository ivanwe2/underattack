package schema

import "testing"

func TestLabelString(t *testing.T) {
	tests := []struct {
		label Label
		want  string
	}{
		{LabelBenign, "benign"},
		{LabelAttack, "attack"},
		{LabelUnknown, "unknown"},
		{Request{}.Label, "unknown"},
	}
	for _, tt := range tests {
		if got := tt.label.String(); got != tt.want {
			t.Errorf("Label(%d).String() = %q, want %q", tt.label, got, tt.want)
		}
	}
}
