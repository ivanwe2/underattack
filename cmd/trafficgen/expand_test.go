package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestEscapeComponent(t *testing.T) {
	tests := []struct{ in, want string }{
		{"Wed Dec 16 2026", "Wed%20Dec%2016%202026"}, // as in the recording
		{"O'Neil (2)!", "O'Neil%20(2)!"},
		{"Kiwi&Lime=42", "Kiwi%26Lime%3D42"},
		{"Пароль", "%D0%9F%D0%B0%D1%80%D0%BE%D0%BB%D1%8C"}, // 2 bytes per letter
		{"100%", "100%25"},
	}
	for _, tt := range tests {
		if got := escapeComponent(tt.in); got != tt.want {
			t.Errorf("escapeComponent(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestExpand(t *testing.T) {
	var question any // decoded like a saved response value
	if err := json.Unmarshal([]byte(`{"id": 7, "question": "Your favorite book?"}`), &question); err != nil {
		t.Fatal(err)
	}
	vals := map[string]any{
		"product":           24.0,
		"date":              "Thu Dec 17 2026",
		"user_id":           29.0,
		"answer":            `O'Brien "Jr"`,
		"security_question": question,
	}
	tests := []struct {
		name, in string
		inBody   bool
		want     string
	}{
		{"path", "/api/Products/{product}?d={date}", false, "/api/Products/24?d=Thu%20Dec%2017%202026"},
		{"body", `{"UserId":{user_id},"answer":{answer},"SecurityQuestionId":{security_question.id}}`, true,
			`{"UserId":29,"answer":"O'Brien \"Jr\"","SecurityQuestionId":7}`},
		{"object in a body", `{"q":{security_question}}`, true, `{"q":{"id":7,"question":"Your favorite book?"}}`},
		{"no placeholders", "/rest/languages", false, "/rest/languages"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := expand(tt.in, vals, tt.inBody)
			if err != nil {
				t.Fatal(err)
			}
			if got != tt.want {
				t.Errorf("got  %s\nwant %s", got, tt.want)
			}
		})
	}
}

func TestExpandErrors(t *testing.T) {
	vals := map[string]any{"list": []any{1.0}, "obj": map[string]any{"a": 1.0}}
	tests := []struct{ in, want string }{
		{"/x/{missing}", `no value named "missing"`},
		{"/x/{obj}", "can't go into a path"},
		{"/x/{obj.b}", `no field "b"`},
		{"/x/{list.3}", `no element "3"`},
		{"/x/{obj.a.b}", "can't look up"},
	}
	for _, tt := range tests {
		_, err := expand(tt.in, vals, false)
		if err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("expand(%q): got error %v, want one containing %q", tt.in, err, tt.want)
		}
	}
}

// TestTemplatesExpand expands every request of the embedded templates with
// sample values, so a typo in a placeholder name fails here, not in a run.
func TestTemplatesExpand(t *testing.T) {
	tpl, err := loadTemplates(templatesJSON)
	if err != nil {
		t.Fatal(err)
	}
	vals := map[string]any{"rand": "abcd1234", "date": "Wed Dec 16 2026", "email": "a@b.c",
		"sid": "s", "token": "t", "bid": 6.0, "user_id": 29.0, "captcha_id": 1.0, "captcha_answer": "12",
		"security_question": map[string]any{"id": 1.0}}
	for name, values := range tpl.UserValues {
		vals[name] = values[0]
	}
	for name, values := range tpl.StepValues {
		vals[name] = values[0]
	}
	for step, reqs := range tpl.Steps {
		for _, r := range reqs {
			if _, err := expand(r.Path, vals, false); err != nil {
				t.Errorf("step %s, path %s: %v", step, r.Path, err)
			}
			if r.Body != "" && r.ContentType == "" {
				body, err := expand(r.Body, vals, true)
				if err != nil {
					t.Errorf("step %s, body: %v", step, err)
				} else if !json.Valid([]byte(body)) {
					t.Errorf("step %s: body is not valid JSON: %s", step, body)
				}
			}
		}
	}
}
