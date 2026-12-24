package embargotest

import (
	"bytes"
	"slices"
	"strings"
)

// guardLogs follows the t.Log output of each running test in forced -test.v
// output, so that a replay without -test.v drops it for tests that passed or
// were skipped, as go test does. Lines of failed tests stay.
type guardLogs struct {
	// pending holds the stdout ranges of log lines per running test.
	pending map[string][]guardRange
	// interrupted names the tests whose last line was a log line when a frame
	// moved the output to another test.
	interrupted map[string]bool
	// current is the test whose output follows, from the last frame naming one.
	current string
	// hidden holds the ranges of tests that passed or were skipped.
	hidden []guardRange
	// continued reports that the previous stdout line was a log line of current.
	continued bool
}

// guardRange is the stdout byte range [start, end) of one line.
type guardRange struct{ start, end int }

// line records the stdout line at [start, end) when it is a log line of the
// current test: four spaces and file.go:N: as testing writes it, or a further
// line of the same message, which testing indents by eight spaces.
func (l *guardLogs) line(line []byte, start, end int) {
	logged := l.current != "" && (guardLogHeader(line) || (l.continued && bytes.HasPrefix(line, []byte("        "))))
	l.continued = logged
	if logged {
		if l.pending == nil {
			l.pending = map[string][]guardRange{}
		}
		l.pending[l.current] = append(l.pending[l.current], guardRange{start, end})
	}
}

// guardLogHeader reports whether line begins a t.Log message in -test.v
// output: four spaces, a file name ending in .go, a line number and ": ". The
// file name has no spaces unless it is an absolute path, which -test.fullpath
// prints and which may sit in a directory with spaces.
func guardLogHeader(line []byte) bool {
	rest, indented := bytes.CutPrefix(line, []byte("    "))
	file, after, found := bytes.Cut(rest, []byte(".go:"))
	absolute := bytes.HasPrefix(file, []byte("/")) || (len(file) > 2 && file[1] == ':' && (file[2] == '\\' || file[2] == '/'))
	if !indented || !found || len(file) == 0 || file[0] == ' ' || file[0] == '\t' || (!absolute && bytes.ContainsAny(file, " \t")) {
		return false
	}
	digits := len(after) - len(bytes.TrimLeft(after, "0123456789"))
	return digits > 0 && bytes.HasPrefix(after[digits:], []byte(": "))
}

// frame updates the current test and settles the log lines of a test that
// ended: hidden when it passed or was skipped, kept when it failed. testing
// writes a message line by line, so a parallel test can print between two
// lines of it; === NAME then resumes the interrupted message.
func (l *guardLogs) frame(op guardFrameOp, name string) {
	if l.continued {
		if l.interrupted == nil {
			l.interrupted = map[string]bool{}
		}
		l.interrupted[l.current] = true
	}
	l.continued = false
	switch op {
	case guardFrameStart, guardFrameName:
		l.current = strings.TrimSpace(name)
		l.continued = op == guardFrameName && l.interrupted[l.current]
		delete(l.interrupted, l.current)
	case guardFrameDone:
		l.hidden = append(l.hidden, l.pending[name]...)
		delete(l.pending, name)
		delete(l.interrupted, name)
	case guardFrameFail:
		delete(l.pending, name)
		delete(l.interrupted, name)
	case guardNoFrame, guardFrameStop:
	}
}

// guardHide drops from rendered, the replay of data, each line that starts a
// hidden range and was not replaced by a marker. A withheld line stays, so a
// leak in a passing test still shows where it was.
func guardHide(data, rendered []byte, hidden []guardRange) []byte {
	if len(hidden) == 0 {
		return rendered
	}
	starts := make(map[int]bool, len(hidden))
	for _, r := range hidden {
		starts[r.start] = true
	}
	original := slices.Collect(bytes.Lines(data))
	replayed := slices.Collect(bytes.Lines(rendered))
	if len(original) != len(replayed) {
		return rendered
	}
	out := make([]byte, 0, len(rendered))
	offset := 0
	for i, line := range original {
		if !starts[offset] || !bytes.Equal(line, replayed[i]) {
			out = append(out, replayed[i]...)
		}
		offset += len(line)
	}
	return out
}
