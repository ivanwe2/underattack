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

// Extract returns the feature vector of one request, in Names order. It sees
// only the method, path and query, so no other field can leak into the
// features (D7): the compiler enforces it.
func Extract(method, path, query string) []float64 {
	p, pPct, pBad := decode(path, false)
	q, qPct, qBad := decode(query, true)
	hp, hq := histogram(p), histogram(q)
	var h [256]int // both together
	for i := range h {
		h[i] = hp[i] + hq[i]
	}
	n := len(p) + len(q)
	lp, lq := lowerASCII(p), lowerASCII(q)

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
		// keywords
		float64(keywords(lp, kwSQL)+keywords(lq, kwSQL)),
		float64(keywords(lp, kwXSS)+keywords(lq, kwXSS)),
		float64(keywords(lp, kwTraversal)+keywords(lq, kwTraversal)),
		float64(keywords(lp, kwCmd)+keywords(lq, kwCmd)),
	)
	v = append(v, methodOneHot(method)...)
	v = append(v, suspiciousExt(lp), dotfile(p))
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

// lowerASCII lowercases A-Z and leaves every other byte alone. strings.ToLower
// would turn invalid UTF-8 into U+FFFD and map some non-ASCII letters to ASCII
// (the Kelvin sign becomes 'k'), changing the bytes we count.
func lowerASCII(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

// Keyword lists, all lowercase. Matching runs on the lowercased, decoded path
// and query separately, so a match never spans the two.
var (
	kwSQL       = []string{"union", "select", "or 1=1", "sleep(", "--", "/*"}
	kwXSS       = []string{"<script", "onerror=", "javascript:", "<iframe"}
	kwTraversal = []string{"../", "/etc/passwd", "win.ini"}
	kwCmd       = []string{"$(", "/bin/", "cmd.exe", "wget", "curl"}
)

// keywords counts the occurrences of every keyword in s.
func keywords(s string, list []string) int {
	total := 0
	for _, kw := range list {
		total += strings.Count(s, kw)
	}
	return total
}

// methodOneHot returns get, post, put, delete, other: exactly one is 1.
// Matching is case-sensitive (D26): "get" is other.
func methodOneHot(method string) []float64 {
	v := []float64{0, 0, 0, 0, 0}
	switch method {
	case "GET":
		v[0] = 1
	case "POST":
		v[1] = 1
	case "PUT":
		v[2] = 1
	case "DELETE":
		v[3] = 1
	default:
		v[4] = 1
	}
	return v
}

var suspiciousExts = []string{
	".bak", ".old", ".orig", ".swp", ".inc", ".sql", ".log", ".conf",
	".cfg", ".ini", ".env", ".sh", ".tar", ".gz", ".zip",
}

// suspiciousExt is 1 if the last segment of the lowercased path ends in an
// extension scanners probe for (leftover backups, configs, archives).
func suspiciousExt(lp string) float64 {
	last := lp[strings.LastIndexByte(lp, '/')+1:]
	for _, ext := range suspiciousExts {
		if strings.HasSuffix(last, ext) {
			return 1
		}
	}
	return 0
}

// dotfile is 1 if a path segment starts with '.' but isn't "." or ".."
// (/.env, /.git/config).
func dotfile(p string) float64 {
	for _, seg := range strings.Split(p, "/") {
		if strings.HasPrefix(seg, ".") && seg != "." && seg != ".." {
			return 1
		}
	}
	return 0
}
