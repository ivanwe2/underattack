package features

import "strings"

// decode percent-decodes s once and never fails. A '%' followed by two hex
// digits becomes that byte and counts in valid; any other '%' stays as it is
// and counts in bad. With plus set, '+' becomes a space: queries use form
// encoding, paths don't.
func decode(s string, plus bool) (out string, valid, bad int) {
	// Fast path: nothing to decode, so return s itself without copying.
	if !strings.Contains(s, "%") && !(plus && strings.Contains(s, "+")) {
		return s, 0, 0
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '%' && i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]):
			b.WriteByte(unhex(s[i+1])<<4 | unhex(s[i+2]))
			valid++
			i += 2
		case c == '%':
			b.WriteByte(c)
			bad++
		case c == '+' && plus:
			b.WriteByte(' ')
		default:
			b.WriteByte(c)
		}
	}
	return b.String(), valid, bad
}

// validEscapes counts the %XX sequences in s. Run on a decoded string, it
// finds double encoding: %2527 decodes once to %27.
func validEscapes(s string) int {
	count := 0
	for i := 0; i+2 < len(s); i++ {
		if s[i] == '%' && isHex(s[i+1]) && isHex(s[i+2]) {
			count++
			i += 2
		}
	}
	return count
}

func isHex(c byte) bool {
	return '0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F'
}

// unhex returns the value of a hex digit; c must satisfy isHex.
func unhex(c byte) byte {
	switch {
	case c <= '9':
		return c - '0'
	case c >= 'a':
		return c - 'a' + 10
	default:
		return c - 'A' + 10
	}
}
