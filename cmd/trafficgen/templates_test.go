package main

import (
	"strings"
	"testing"
)

func TestLoadTemplatesEmbedded(t *testing.T) {
	tpl, err := loadTemplates(templatesJSON)
	if err != nil {
		t.Fatal(err)
	}
	if len(tpl.Journeys) == 0 || len(tpl.Steps["app_load"]) == 0 {
		t.Fatalf("embedded templates look empty: %d journeys, %d app_load requests",
			len(tpl.Journeys), len(tpl.Steps["app_load"]))
	}
}

func TestLoadTemplatesErrors(t *testing.T) {
	tests := []struct {
		name, data, want string
	}{
		{"not JSON", `{`, "unexpected end"},
		{"no journeys", `{"steps": {}}`, "no journeys"},
		{"zero weight", `{"steps": {"a": []}, "journeys": [{"name": "j", "weight": 0, "steps": ["a"]}]}`, "weight"},
		{"unknown step", `{"steps": {}, "journeys": [{"name": "j", "weight": 1, "steps": ["a"]}]}`, `unknown step "a"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := loadTemplates([]byte(tt.data))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("got error %v, want one containing %q", err, tt.want)
			}
		})
	}
}
