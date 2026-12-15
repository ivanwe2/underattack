// Package modsec parses ModSecurity 2.x serial audit logs, the format of the
// "Thirty-Day Dataset of Malicious HTTP Requests Blocked by OWASP ModSecurity"
// (Lucz and Forstner, 2025). A log is a sequence of transactions. Each one is a
// set of sections, and each section starts with a boundary line --<id>-<letter>--:
//
//	A  timestamp, unique id, client and server address
//	B  request line and request headers
//	C  request body (present only when ModSecurity logged it)
//	E  response body;  F  response status line and headers
//	H  audit trailer: one "Message:" line per rule that matched
//	I  multipart request body without the files;  J  uploaded file info
//	Z  end of the transaction
//
// Every request in the dataset matched at least one rule, so every request is
// labelled attack. AttackType lists each matched rule with the place it matched,
// so P3 can keep the requests whose match is visible in an access log (D7).
// Headers, cookies and bodies are not read beyond that (D7, D8).
package modsec

import (
	"bufio"
	"fmt"
	"io"
	"iter"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ivanwe2/underattack/internal/parse"
	"github.com/ivanwe2/underattack/internal/schema"
)

// timeLayout is how section A writes the time: [01/Aug/2025:00:03:24 +0200].
// The same layout as SR-BH's, without the brackets.
const timeLayout = "02/Jan/2006:15:04:05 -0700"

// maxLine is the longest line the parser accepts. The dataset's longest is
// 82,642 bytes (in a request body), over bufio.Scanner's 64 KB default. A longer
// line stops the parse with an error instead of being cut.
const maxLine = 1 << 20

// Parser parses one audit log file. Source is copied into every request.
type Parser struct {
	Source string
}

var _ parse.Parser = Parser{}

// Parse yields one request per transaction, in file order.
//
// It is a two-state machine. Outside a transaction only blank lines and an A
// boundary may come. Inside one, a boundary line with the transaction's own id
// switches the section (Z ends the transaction), and every other line belongs to
// the current section. A body line that merely looks like a boundary of another
// transaction is content, except an A boundary: that means the current
// transaction never ended, and the parse fails.
func (p Parser) Parse(r io.Reader) iter.Seq2[schema.Request, error] {
	return func(yield func(schema.Request, error) bool) {
		sc := bufio.NewScanner(r)
		sc.Buffer(make([]byte, 0, 64*1024), maxLine)
		var tx *transaction // nil outside a transaction
		line := 0
		for sc.Scan() {
			line++
			text := sc.Text()
			id, section, isBoundary := boundary(text)

			if tx == nil {
				switch {
				case isBoundary && section == 'A':
					tx = &transaction{id: id, line: line, section: 'A'}
				case text == "":
				default:
					yield(schema.Request{}, fmt.Errorf("line %d: expected a transaction start (--<id>-A--), got %q", line, cut(text)))
					return
				}
				continue
			}

			switch {
			case isBoundary && id == tx.id && section == 'Z':
				req, err := tx.request(p.Source)
				if err != nil {
					yield(schema.Request{}, fmt.Errorf("transaction %s (line %d): %w", tx.id, tx.line, err))
					return
				}
				if !yield(req, nil) {
					return
				}
				tx = nil
			case isBoundary && id == tx.id:
				tx.section = section
				if section == 'C' || section == 'I' {
					tx.hasBody = true
				}
			case isBoundary && section == 'A':
				yield(schema.Request{}, fmt.Errorf("line %d: transaction %s (line %d) has no Z section", line, tx.id, tx.line))
				return
			default:
				tx.add(text)
			}
		}
		if err := sc.Err(); err != nil { // bufio.ErrTooLong for a line over maxLine
			yield(schema.Request{}, fmt.Errorf("line %d: %w", line+1, err))
			return
		}
		if tx != nil {
			yield(schema.Request{}, fmt.Errorf("transaction %s (line %d) has no Z section: the file ends", tx.id, tx.line))
		}
	}
}

// boundary recognizes a section boundary line, --<id>-<letter>--. The id is
// usually 8 hex digits, but 834 transactions in the dataset have ids like
// G415c665b, so any letters and digits are accepted.
func boundary(line string) (id string, section byte, ok bool) {
	if len(line) < 7 || !strings.HasPrefix(line, "--") || !strings.HasSuffix(line, "--") {
		return "", 0, false
	}
	inner := line[2 : len(line)-2] // "<id>-<letter>"
	n := len(inner)
	if inner[n-2] != '-' || inner[n-1] < 'A' || inner[n-1] > 'Z' {
		return "", 0, false
	}
	id = inner[:n-2]
	for i := 0; i < len(id); i++ {
		c := id[i]
		if !('0' <= c && c <= '9' || 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z') {
			return "", 0, false
		}
	}
	return id, inner[n-1], true
}

// transaction collects the lines the parser needs while a transaction is read.
type transaction struct {
	id          string
	line        int  // line number of its A boundary, for errors
	section     byte // the section being read
	hasBody     bool
	aLine       string   // first line of A
	requestLine string   // first line of B
	statusLine  string   // first line of F
	messages    []string // the "Message:" lines of H
}

// add files one content line under the current section.
func (tx *transaction) add(text string) {
	switch tx.section {
	case 'A':
		if tx.aLine == "" {
			tx.aLine = text
		}
	case 'B':
		if tx.requestLine == "" {
			tx.requestLine = text
		}
	case 'F':
		if tx.statusLine == "" {
			tx.statusLine = text
		}
	case 'H':
		if strings.HasPrefix(text, "Message: ") {
			tx.messages = append(tx.messages, text)
		}
	}
}

// request builds the schema.Request once the Z boundary is reached.
func (tx *transaction) request(source string) (schema.Request, error) {
	t, client, err := parseA(tx.aLine)
	if err != nil {
		return schema.Request{}, err
	}
	method, target, err := parseRequestLine(tx.requestLine)
	if err != nil {
		return schema.Request{}, err
	}
	if len(tx.messages) == 0 {
		return schema.Request{}, fmt.Errorf("section H has no rule messages")
	}
	path, query, _ := strings.Cut(target, "?")
	return schema.Request{
		Time:       t,
		Client:     client,
		Method:     method,
		Path:       path,
		Query:      query,
		Status:     parseStatus(tx.statusLine),
		HasBody:    tx.hasBody,
		Label:      schema.LabelAttack,
		AttackType: matchedRules(tx.messages),
		Source:     source,
	}, nil
}

// parseA reads "[01/Aug/2025:00:03:24 +0200] <unique id> <client ip> <client
// port> <server ip> <server port>" and returns the time and the client address.
func parseA(line string) (time.Time, string, error) {
	stamp, rest, ok := strings.Cut(strings.TrimPrefix(line, "["), "] ")
	if !ok || !strings.HasPrefix(line, "[") {
		return time.Time{}, "", fmt.Errorf("section A: unexpected line %q", cut(line))
	}
	t, err := time.Parse(timeLayout, stamp)
	if err != nil {
		return time.Time{}, "", fmt.Errorf("section A: %w", err)
	}
	fields := strings.Fields(rest)
	if len(fields) < 2 {
		return time.Time{}, "", fmt.Errorf("section A: no client address in %q", cut(line))
	}
	return t, fields[1], nil
}

// parseRequestLine splits "GET /path?query HTTP/1.1". The method ends at the
// first space and the protocol starts after the last one, so a target with a
// space in it stays whole.
func parseRequestLine(line string) (method, target string, err error) {
	first := strings.IndexByte(line, ' ')
	last := strings.LastIndexByte(line, ' ')
	if first <= 0 || last <= first+1 || !strings.HasPrefix(line[last+1:], "HTTP/") {
		return "", "", fmt.Errorf("section B: not a request line: %q", cut(line))
	}
	return line[:first], line[first+1 : last], nil
}

// parseStatus reads the code from "HTTP/1.1 404 Not Found"; 0 if missing.
func parseStatus(line string) int {
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return 0
	}
	code, err := strconv.Atoi(fields[1])
	if err != nil {
		return 0
	}
	return code
}

var (
	ruleID = regexp.MustCompile(`\[id "(\d+)"\]`)
	// ModSecurity 2.9 names the variable a rule matched in three ways:
	//   Matched phrase "gzdecode" at REQUEST_FILENAME. [file ...
	//   Match of "rx ..." against "REQUEST_HEADERS:Content-Type" required. [file ...
	//   detected SQLi using libinjection ... [data "Matched Data: novc found within ARGS:pwd: ..."]
	// Only the collection name (before any ':key') is kept.
	atVariable      = regexp.MustCompile(` at ([A-Z][A-Z_]*[A-Z])\b`)
	againstVariable = regexp.MustCompile(` against "([A-Z][A-Z_]*[A-Z])\b`)
	withinVariable  = regexp.MustCompile(`found within ([A-Z][A-Z_]*[A-Z])\b`)
)

// matchedRules turns the H messages into "<rule id>@<variable>" tokens, sorted
// and without repeats, separated by spaces: "930130@REQUEST_FILENAME
// 942100@ARGS". The variable is "-" when the message doesn't say.
func matchedRules(messages []string) string {
	tokens := make([]string, 0, len(messages))
	for _, m := range messages {
		id := ruleID.FindStringSubmatch(m)
		if id == nil {
			continue // e.g. a message without a rule id; none in the dataset
		}
		head, _, _ := strings.Cut(m, ` [file "`) // the part before the rule's metadata
		variable := "-"
		for _, re := range []*regexp.Regexp{atVariable, againstVariable} {
			if v := re.FindStringSubmatch(head); v != nil {
				variable = v[1]
				break
			}
		}
		if variable == "-" {
			if v := withinVariable.FindStringSubmatch(m); v != nil {
				variable = v[1]
			}
		}
		tokens = append(tokens, id[1]+"@"+variable)
	}
	slices.Sort(tokens)
	return strings.Join(slices.Compact(tokens), " ")
}

// cut shortens a line for an error message.
func cut(s string) string {
	if len(s) > 80 {
		return s[:80] + "..."
	}
	return s
}
