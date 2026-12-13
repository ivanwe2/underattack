package parse

import (
	"io"
	"iter"

	"github.com/ivanwe2/underattack/internal/schema"
)

// Parser reads one request source and yields its requests in order.
type Parser interface {
	// Parse yields every request in r. On malformed input or a read error it
	// yields the zero Request with an error naming the line or row, then stops.
	Parse(r io.Reader) iter.Seq2[schema.Request, error]
}
