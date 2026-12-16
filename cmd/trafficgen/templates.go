package main

import (
	_ "embed"
	"encoding/json"
	"fmt"
)

// templatesJSON is templates.json, compiled into the binary, so the image
// needs no extra file.
//
//go:embed templates.json
var templatesJSON []byte

// request is one HTTP request of a step, as the browser sent it.
type request struct {
	Method      string            `json:"method"`
	Path        string            `json:"path"`                   // may contain {placeholders}
	Body        string            `json:"body,omitempty"`         // JSON with {placeholders}
	ContentType string            `json:"content_type,omitempty"` // set: Body is sent as it is
	Save        map[string]string `json:"save,omitempty"`         // value name -> dotted path in the response
}

// journey is a weighted sequence of step names.
type journey struct {
	Name   string   `json:"name"`
	Weight int      `json:"weight"`
	Steps  []string `json:"steps"`
}

// templates is the whole templates.json file.
type templates struct {
	App        string               `json:"app"`
	UserValues map[string][]any     `json:"user_values"` // picked once per user
	StepValues map[string][]any     `json:"step_values"` // picked again for every step
	Steps      map[string][]request `json:"steps"`
	Once       []string             `json:"once"` // steps a user runs only the first time
	Journeys   []journey            `json:"journeys"`
}

// loadTemplates decodes the templates and checks that they are usable.
func loadTemplates(data []byte) (*templates, error) {
	var t templates
	if err := json.Unmarshal(data, &t); err != nil {
		return nil, fmt.Errorf("templates: %w", err)
	}
	if len(t.Journeys) == 0 {
		return nil, fmt.Errorf("templates: no journeys")
	}
	for _, j := range t.Journeys {
		if j.Weight <= 0 {
			return nil, fmt.Errorf("templates: journey %q: weight must be above 0", j.Name)
		}
		for _, s := range j.Steps {
			if _, ok := t.Steps[s]; !ok {
				return nil, fmt.Errorf("templates: journey %q: unknown step %q", j.Name, s)
			}
		}
	}
	return &t, nil
}
