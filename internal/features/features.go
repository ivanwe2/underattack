package features

import (
	"math"
	"slices"
	"strings"
)

// SchemaVersion changes whenever a feature's name, order or definition does.
// The model stores it, and the model service refuses vectors of another version.
const SchemaVersion = "1"

// names lists the features in vector order. It stays unexported so no other
// package can change it; Names returns a copy.
var names = []string{
	// lengths and structure
	"path_len", "query_len", "path_depth", "param_count", "max_value_len",
	// encoding
	"pct_count", "double_enc_count", "bad_escape_count", "non_ascii_count",
	// character classes
	"digit_ratio", "upper_ratio", "special_ratio",
	// single characters
	"n_squote", "n_dquote", "n_lt", "n_gt", "n_semicolon", "n_lparen",
	"n_rparen", "n_percent", "n_eq", "n_amp", "n_pipe", "n_backtick",
	// entropy
	"query_entropy", "path_entropy",
	// keywords
	"kw_sql", "kw_xss", "kw_traversal", "kw_cmd",
	// method, one-hot
	"method_get", "method_post", "method_put", "method_delete", "method_other",
	// path extras
	"path_suspicious_ext", "path_dotfile",
}

// Names returns the feature names in vector order.
func Names() []string {
	return slices.Clone(names)
}

func Extract(method, path, query string) []float64 {
	p, pPct, pBad := decode(path, false)
	q, qPct, qBad := decode(query, true)
	hp, hq := histogram(p), histogram(q)
	var h [256]int // both together
	for i := range h {
		h[i] = hp[i] + hq[i]
	}
	n := len(p) + len(q)

	v := make([]float64, 0, len(names))
	v = append(v,
		// lengths and structure
		float64(len(path)),
		float64(len(query)),
		float64(pathDepth(p)),
		float64(paramCount(query)),
		float64(maxValueLen(query)),
		// encoding
		float64(pPct+qPct),
		float64(validEscapes(p)+validEscapes(q)),
		float64(pBad+qBad),
		float64(sum(h, 0x80, 0xFF)),
		// character classes
		ratio(sum(h, '0', '9'), n),
		ratio(sum(h, 'A', 'Z'), n),
		ratio(n-sum(h, '0', '9')-sum(h, 'A', 'Z')-sum(h, 'a', 'z'), n),
		// single characters
		float64(h['\'']), float64(h['"']), float64(h['<']), float64(h['>']),
		float64(h[';']), float64(h['(']), float64(h[')']), float64(h['%']),
		float64(h['=']), float64(h['&']), float64(h['|']), float64(h['`']),
		// entropy
		entropy(hq, len(q)),
		entropy(hp, len(p)),
		// batch 3: keywords, method one-hot, path extras
	)
	return v
}

// histogram counts how often each byte value occurs in s.
func histogram(s string) [256]int {
	var h [256]int
	for i := 0; i < len(s); i++ {
		h[s[i]]++
	}
	return h
}

// sum adds up the counts of the bytes from lo to hi, inclusive.
func sum(h [256]int, lo, hi byte) int {
	total := 0
	for b := int(lo); b <= int(hi); b++ {
		total += h[b]
	}
	return total
}

// ratio is part/whole, or 0 when whole is 0 (never NaN).
func ratio(part, whole int) float64 {
	if whole == 0 {
		return 0
	}
	return float64(part) / float64(whole)
}

// entropy is the Shannon entropy of the byte distribution h of a string of
// length n, in bits per byte: 0 for "aaaa", 8 for all 256 bytes equally often.
func entropy(h [256]int, n int) float64 {
	if n == 0 {
		return 0
	}
	e := 0.0
	for _, c := range h {
		if c == 0 {
			continue
		}
		p := float64(c) / float64(n)
		e -= p * math.Log2(p)
	}
	return e
}

// pathDepth counts the non-empty segments of a decoded path: "/a//b/" is 2.
func pathDepth(p string) int {
	depth := 0
	for _, seg := range strings.Split(p, "/") {
		if seg != "" {
			depth++
		}
	}
	return depth
}

// paramCount counts the non-empty '&'-separated pieces of a raw query.
func paramCount(query string) int {
	count := 0
	for _, piece := range strings.Split(query, "&") {
		if piece != "" {
			count++
		}
	}
	return count
}

// maxValueLen is the length of the longest decoded parameter value: the text
// after a piece's first '=', or the whole piece if it has none.
func maxValueLen(query string) int {
	longest := 0
	for _, piece := range strings.Split(query, "&") {
		_, value, found := strings.Cut(piece, "=")
		if !found {
			value = piece
		}
		decoded, _, _ := decode(value, true)
		longest = max(longest, len(decoded))
	}
	return longest
}
