package main

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// placeholderRE matches {name} and {name.field.0}. The brace of a JSON object
// never matches, because a JSON key starts with a quote, not a letter.
var placeholderRE = regexp.MustCompile(`\{([a-z_]+(?:\.[a-z0-9_]+)*)\}`)

// expand replaces every placeholder in s with its value from vals: written as
// JSON in a body (inBody), percent-encoded in a path.
func expand(s string, vals map[string]any, inBody bool) (string, error) {
	var firstErr error
	out := placeholderRE.ReplaceAllStringFunc(s, func(m string) string {
		name := m[1 : len(m)-1] // drop the braces
		text, err := render(vals, name, inBody)
		if err != nil && firstErr == nil {
			firstErr = fmt.Errorf("placeholder {%s}: %w", name, err)
		}
		return text
	})
	return out, firstErr
}

// render finds one placeholder's value and writes it for a body or a path.
func render(vals map[string]any, name string, inBody bool) (string, error) {
	base, rest, _ := strings.Cut(name, ".")
	v, ok := vals[base]
	if !ok {
		return "", fmt.Errorf("no value named %q", base)
	}
	if rest != "" {
		var err error
		if v, err = lookup(v, rest); err != nil {
			return "", err
		}
	}
	if inBody {
		b, err := json.Marshal(v)
		return string(b), err
	}
	switch v := v.(type) {
	case string:
		return escapeComponent(v), nil
	case float64: // every JSON number decodes to float64
		return strconv.FormatFloat(v, 'f', -1, 64), nil
	default:
		return "", fmt.Errorf("a %T can't go into a path", v)
	}
}

// lookup walks a dotted path such as "authentication.token" or "data.0.id"
// through a decoded JSON value: a name picks an object's field, a number a
// list's element.
func lookup(v any, path string) (any, error) {
	for part := range strings.SplitSeq(path, ".") {
		switch node := v.(type) {
		case map[string]any:
			next, ok := node[part]
			if !ok {
				return nil, fmt.Errorf("%q: no field %q", path, part)
			}
			v = next
		case []any:
			i, err := strconv.Atoi(part)
			if err != nil || i < 0 || i >= len(node) {
				return nil, fmt.Errorf("%q: no element %q in a list of %d", path, part, len(node))
			}
			v = node[i]
		default:
			return nil, fmt.Errorf("%q: can't look up %q in a %T", path, part, v)
		}
	}
	return v, nil
}

// unescaped are the characters JavaScript's encodeURIComponent leaves as they are.
const unescaped = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.!~*'()"

// escapeComponent percent-encodes s byte by byte like encodeURIComponent, as
// the browser did: "Wed Dec 16 2026" becomes "Wed%20Dec%2016%202026".
// url.QueryEscape differs: it writes a space as "+" and encodes ' ( ) ! *.
func escapeComponent(s string) string {
	var b strings.Builder
	for i := range len(s) {
		c := s[i]
		if strings.IndexByte(unescaped, c) >= 0 {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}
