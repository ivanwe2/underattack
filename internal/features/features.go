package features

import "slices"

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
