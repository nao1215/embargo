package detect

import (
	"strings"

	"github.com/nao1215/embargo/internal/ascii"
)

// maxMaskedDepth bounds the containers a masked value may nest. Deeper values
// are reported as credentials rather than tracked further.
const maxMaskedDepth = 16

// mapCloser stands for the ] that closes a Go map[ on the container stack.
const mapCloser = 'm'

// maskedContainers tracks the open containers of a masked value. Field labels
// that end in a colon are names only inside a Go struct, Go map or JSON object.
type maskedContainers struct {
	closers [maxMaskedDepth]byte
	depth   int
}

// object reports whether the innermost open container holds named fields.
func (c *maskedContainers) object() bool {
	return c.depth > 0 && (c.closers[c.depth-1] == '}' || c.closers[c.depth-1] == mapCloser)
}

// push opens a container; it fails past maxMaskedDepth.
func (c *maskedContainers) push(closer byte) bool {
	if c.depth == len(c.closers) {
		return false
	}
	c.closers[c.depth] = closer
	c.depth++
	return true
}

// pop closes the innermost container when b closes it. An unmatched closing
// byte holds no secret, so it is skipped like other punctuation.
func (c *maskedContainers) pop(b byte) {
	if c.depth == 0 {
		return
	}
	top := c.closers[c.depth-1]
	if top == b || top == mapCloser && b == ']' {
		c.depth--
	}
}

// redactedCredentialValue reports whether a credential value holds only
// placeholders that a masker wrote in place of a secret, so the value is
// already safe. A placeholder is REDACTED, FILTERED (Rails filter_parameters),
// MASKED or HIDDEN in any ASCII case, a run of three or more asterisks or of
// one letter x (net/url.URL.Redacted writes xxxxx), or the percent-encoded
// [REDACTED]. Placeholders may sit inside quotes, commas and brackets, and
// inside Go structs, Go maps and JSON objects whose field names are
// identifiers; name=value pairs, as in a cookie, are accepted anywhere. Every
// other byte, including a placeholder with an attached letter or digit, a
// field value that is not a placeholder, or a name: label outside an object,
// still requires masking.
func redactedCredentialValue(data []byte) bool {
	var open maskedContainers
	marker := false
	for at := 0; at < len(data); {
		if n := maskedPlaceholderLen(data, at); n > 0 {
			marker = true
			at += n
			continue
		}
		if n := maskedFieldLabelLen(data, at, open.object()); n > 0 {
			at += n
			continue
		}
		n, ok := maskedPunctuationLen(data, at, &open)
		if !ok {
			return false
		}
		at += n
	}
	return marker
}

// maskedPunctuationLen consumes a container delimiter or a separator at
// data[at]; any other byte is not part of a masked value.
func maskedPunctuationLen(data []byte, at int, open *maskedContainers) (int, bool) {
	switch c := data[at]; {
	case hasASCIIPrefix(data, at, "map["):
		return len("map["), open.push(mapCloser)
	case c == '{':
		return 1, open.push('}')
	case c == '[':
		return 1, open.push(']')
	case c == '(':
		return 1, open.push(')')
	case c == '}' || c == ']' || c == ')':
		open.pop(c)
		return 1, true
	default:
		return 1, strings.IndexByte(" \t\r\n\"'`,<>", c) >= 0
	}
}

// maskedPlaceholderLen returns the length of a placeholder at data[at], or 0.
// A placeholder ends at the input end or before a byte that cannot continue
// an identifier, so REDACTEDsecret and ***secret stay credentials.
func maskedPlaceholderLen(data []byte, at int) int {
	n := maskedRunLen(data, at)
	if n == 0 {
		n = maskedWordLen(data, at)
	}
	if n == 0 || at+n < len(data) && isIdentifierByte(data[at+n]) {
		return 0
	}
	return n
}

// maskedRunLen returns the length of a run of at least three asterisks, or of
// at least three of one letter x or X, at data[at].
func maskedRunLen(data []byte, at int) int {
	const minRun = 3
	c := data[at]
	if c != '*' && c != 'x' && c != 'X' {
		return 0
	}
	end := at
	for end < len(data) && data[end] == c {
		end++
	}
	if end-at < minRun {
		return 0
	}
	return end - at
}

// maskedWordLen returns the length of a placeholder word or of the
// percent-encoded [REDACTED] at data[at], comparing ASCII case-insensitively.
func maskedWordLen(data []byte, at int) int {
	for _, word := range [...]string{"redacted", "filtered", "masked", "hidden", "%5bredacted%5d"} {
		if at+len(word) <= len(data) && strings.EqualFold(string(data[at:at+len(word)]), word) {
			return len(word)
		}
	}
	return 0
}

// maskedFieldLabelLen returns the length of a field name and its separator at
// data[at], or 0. The name is an ASCII identifier, optionally quoted. A name
// ending in = is a pair anywhere; one ending in : is a field only inside an
// object, so a value such as user:[REDACTED] keeps its visible user part.
func maskedFieldLabelLen(data []byte, at int, object bool) int {
	quote := data[at]
	if quote != '"' && quote != '\'' {
		quote = 0
	}
	end, ok := maskedFieldNameEnd(data, at+min(int(quote), 1))
	if !ok {
		return 0
	}
	if quote != 0 {
		if end == len(data) || data[end] != quote {
			return 0
		}
		end++
	}
	if end == len(data) || data[end] != '=' && (data[end] != ':' || !object) {
		return 0
	}
	return end + 1 - at
}

// maskedFieldNameEnd returns the end of an identifier that starts with a
// letter or underscore at data[start] and continues with identifier bytes,
// hyphens or dots, and false when no name starts there.
func maskedFieldNameEnd(data []byte, start int) (int, bool) {
	if start >= len(data) || !ascii.IsAlpha(data[start]) && data[start] != '_' {
		return start, false
	}
	end := start + 1
	for end < len(data) && (isIdentifierByte(data[end]) || data[end] == '-' || data[end] == '.') {
		end++
	}
	return end, true
}

// redactedCredentialSpan applies redactedCredentialValue to data[start:end].
// Recognizers report the interior of a Go struct, Go map or JSON object, so
// enclosing braces or map[ and ] are included to restore the object context
// that field labels need.
func redactedCredentialSpan(data []byte, start, end int) bool {
	switch {
	case start > 0 && end < len(data) && data[start-1] == '{' && data[end] == '}':
		start, end = start-1, end+1
	case start >= len("map[") && end < len(data) && hasASCIIPrefix(data, start-len("map["), "map[") && data[end] == ']':
		start, end = start-len("map["), end+1
	}
	return redactedCredentialValue(data[start:end])
}
