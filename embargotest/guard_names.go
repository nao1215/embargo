package embargotest

import (
	"bytes"
	"maps"
	"math"
	"slices"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/nao1215/embargo"
)

// guardWrite is one retained stderr write and its place in the sequence of
// test frames.
type guardWrite struct{ start, end, seq int }

// guardMark is a point of the capture: the retained stdout length and the
// number of test frames and stderr writes seen before it.
type guardMark struct{ offset, seq int }

// guardSpan is the part of the capture during which a test ran: stdout bytes
// in [start.offset, end.offset) and stderr writes numbered between start.seq
// and end.seq.
type guardSpan struct {
	name       string
	start, end guardMark
}

// guardLeaks returns detector findings and canary ranges in data. Raw
// representations keep their exact spans, and canary ranges have no kind. A
// canary found only after the decoding the Recorder applies, such as percent
// escapes, JSON backslash-u escapes or HTML character references, is reported
// on its line, or, when it spans lines, from the last start that still holds
// it to the byte that completes it.
func guardLeaks(data []byte, policy *policy) ([]embargo.Finding, bool) {
	findings, failed := policy.scanFindings(data)
	raw := guardRawCanaryRanges(data, policy.needles)
	findings = append(findings, raw...)
	if !containsCanary(data, policy.needles) {
		return findings, failed
	}
	decoded := guardDecodedCanaryLines(data, policy.needles, raw)
	findings = append(findings, decoded...)
	if len(raw) == 0 && len(decoded) == 0 {
		end := guardCanaryEnd(data, policy.needles)
		findings = append(findings, embargo.Finding{Start: guardCanaryStart(data[:end], policy.needles), End: end})
	}
	return findings, failed
}

// guardRawCanaryRanges returns every non-overlapping span of a raw needle.
func guardRawCanaryRanges(data []byte, needles [][]byte) []embargo.Finding {
	var ranges []embargo.Finding
	for _, needle := range needles {
		for offset := 0; len(needle) > 0 && offset < len(data); {
			index := bytes.Index(data[offset:], needle)
			if index < 0 {
				break
			}
			start := offset + index
			ranges = append(ranges, embargo.Finding{Start: start, End: start + len(needle)})
			offset = start + len(needle)
		}
	}
	return ranges
}

// guardDecodedCanaryLines returns each line, without its newline, holding a
// canary that no raw span already covers. Raw spans are merged and sorted once
// and a cursor follows the increasing line starts, so a line costs amortized
// constant overlap checks however many raw spans the output has.
func guardDecodedCanaryLines(data []byte, needles [][]byte, raw []embargo.Finding) []embargo.Finding {
	covered := guardMergedRanges(raw)
	var lines []embargo.Finding
	next := 0
	for start := 0; start < len(data); {
		end := len(data)
		if index := bytes.IndexByte(data[start:], '\n'); index >= 0 {
			end = start + index
		}
		for next < len(covered) && covered[next].End <= start {
			next++
		}
		overlaps := next < len(covered) && covered[next].Start < end
		if !overlaps && containsCanary(data[start:end], needles) {
			lines = append(lines, embargo.Finding{Start: start, End: end})
		}
		start = end + 1
	}
	return lines
}

// guardMergedRanges returns the union of ranges as disjoint spans sorted by
// start, so their ends increase too.
func guardMergedRanges(ranges []embargo.Finding) []embargo.Finding {
	sorted := slices.Clone(ranges)
	slices.SortFunc(sorted, func(a, b embargo.Finding) int { return a.Start - b.Start })
	var merged []embargo.Finding
	for _, r := range sorted {
		if last := len(merged) - 1; last >= 0 && r.Start <= merged[last].End {
			merged[last].End = max(merged[last].End, r.End)
			continue
		}
		merged = append(merged, embargo.Finding{Start: r.Start, End: r.End})
	}
	return merged
}

// guardCanaryEnd returns the shortest prefix length of data that contains the
// canary. data must contain it. The position only attributes the leak to
// tests, so an escape that a later byte completes may shift it slightly.
func guardCanaryEnd(data []byte, needles [][]byte) int {
	return sort.Search(len(data), func(n int) bool { return containsCanary(data[:n+1], needles) }) + 1
}

// guardCanaryStart returns the largest offset from which data still contains
// the canary. data must contain it.
func guardCanaryStart(data []byte, needles [][]byte) int {
	return sort.Search(len(data), func(start int) bool { return !containsCanary(data[start:], needles) }) - 1
}

// Attribution uses observed pipe order; it cannot establish which parallel test wrote a byte.
func guardTests(capture *guardCapture, stream int, leaks []embargo.Finding, policy *policy) string {
	offsets, seqs := guardLeakPoints(capture, stream, leaks)
	names := map[string]guardMark{}
	spans := capture.spans
	for name, start := range capture.open {
		spans = append(spans, guardSpan{name: name, start: start, end: guardMark{offset: math.MaxInt, seq: math.MaxInt}})
	}
	for _, span := range spans {
		at := sort.SearchInts(offsets, span.start.offset)
		after := sort.SearchInts(seqs, span.start.seq+1)
		if (at < len(offsets) && offsets[at] < span.end.offset) || (after < len(seqs) && seqs[after] < span.end.seq) {
			names[span.name] = span.start
		}
	}
	return guardNames(names, policy)
}

// guardLeakPoints returns the sorted stdout offsets of stdout leaks, or the
// sequence numbers of the stderr writes that overlap stderr leaks.
func guardLeakPoints(capture *guardCapture, stream int, leaks []embargo.Finding) (offsets, seqs []int) {
	if stream == 0 {
		for _, f := range leaks {
			offsets = append(offsets, f.Start)
		}
		slices.Sort(offsets)
		return offsets, nil
	}
	for _, write := range capture.stderrWrites {
		if guardWriteLeaks(write, leaks) {
			seqs = append(seqs, write.seq)
		}
	}
	return nil, seqs
}

// guardNames validates and joins the names of a set of tests.
func guardNames(tests map[string]guardMark, policy *policy) string {
	// Each distinct name is validated once, however often it was attributed.
	selected := make(map[string]bool, len(tests))
	for name := range tests {
		selected[guardSafeName(name, policy)] = true
	}
	names := slices.Sorted(maps.Keys(selected))
	if len(names) == 0 {
		return "[unavailable]"
	}
	joined := strings.Join(names, ", ")
	if containsCanary([]byte(joined), policy.needles) {
		return "[redacted test name]"
	}
	if found, failed := policy.scan([]byte(joined)); found || failed {
		return "[redacted test name]"
	}
	return joined
}

// guardWriteLeaks reports whether a stderr write overlaps any leak span.
func guardWriteLeaks(write guardWrite, leaks []embargo.Finding) bool {
	for _, f := range leaks {
		if write.start < f.End && f.Start < write.end {
			return true
		}
	}
	return false
}

// guardFrameOp is what a line of go test framing does to the test it names.
type guardFrameOp int

const (
	// guardNoFrame is any other line.
	guardNoFrame guardFrameOp = iota
	// guardFrameStart is === RUN or === CONT.
	guardFrameStart
	// guardFrameStop is === PAUSE.
	guardFrameStop
	// guardFrameDone is --- PASS or --- SKIP, which end a test like
	// guardFrameStop and drop its t.Log output without -test.v.
	guardFrameDone
	// guardFrameFail is --- FAIL, which ends a test like guardFrameStop but
	// is printed without -v too.
	guardFrameFail
	// guardFrameName is === NAME, which only says whose output follows.
	guardFrameName
)

// guardFrame recognizes a line of go test framing, with or without the
// test2json marker byte, and returns the name it carries. Results are also
// recognized when indented, as subtest results are.
func guardFrame(line []byte) (op guardFrameOp, name string) {
	text := bytes.TrimSuffix(bytes.TrimPrefix(line, []byte{0x16}), []byte{'\n'})
	for _, frame := range []guardFramePrefix{{"=== RUN   ", guardFrameStart}, {"=== CONT  ", guardFrameStart}, {"=== PAUSE ", guardFrameStop}, {"=== NAME", guardFrameName}} {
		if rest, ok := bytes.CutPrefix(text, []byte(frame.prefix)); ok {
			return frame.op, string(rest)
		}
	}
	indent := len(text)
	text = bytes.TrimLeft(text, " \t")
	indent -= len(text)
	for _, frame := range []guardFramePrefix{{"--- PASS: ", guardFrameDone}, {"--- SKIP: ", guardFrameDone}, {"--- FAIL: ", guardFrameFail}} {
		rest, ok := bytes.CutPrefix(text, []byte(frame.prefix))
		test, _, _ := bytes.Cut(rest, []byte(" ("))
		// A result is indented four spaces per subtest level, so a deeper line,
		// such as a t.Log continuation of the same test, is output.
		if ok && indent <= 4*bytes.Count(test, []byte("/")) {
			return frame.op, string(test)
		}
	}
	return guardNoFrame, ""
}

// guardFramePrefix is the start of a framing line and what it does.
type guardFramePrefix struct {
	prefix string
	op     guardFrameOp
}

// endLine completes the stdout line whose last bytes, through the newline, are
// tail; earlier bytes of the line are already captured. A start frame opens a span
// for its test and a stop or failure closes it; a span that saw no output is
// dropped, so its state stays bounded by the output. Under strip, a frame that
// only the forced -test.v=true produced is removed from the capture, and from
// the limit, unless the line holds the canary or a finding, which keeps it
// scanned and withheld like any output.
func (c *guardCapture) endLine(tail []byte) {
	line := append(slices.Clone(c.data[0][c.lineStart:]), tail...)
	op, name := guardFrame(line)
	if c.strip && !c.overflow && op != guardNoFrame && op != guardFrameFail && !c.holdsLeak(line) {
		// The frame is classified before its bytes count, so a stripped
		// frame cannot overflow the limit; its earlier part is refunded.
		c.retained -= int64(len(c.data[0]) - c.lineStart)
		c.data[0] = c.data[0][:c.lineStart]
		c.frame(op, name)
		return
	}
	c.keep(0, tail)
	if op != guardNoFrame && !c.overflow {
		c.frame(op, name)
	}
	if c.strip && op == guardNoFrame && !c.overflow {
		c.logs.line(line, c.lineStart, len(c.data[0]))
	}
	c.lineStart = len(c.data[0])
}

// holdsLeak reports whether a frame line holds the canary or a finding, or
// could not be scanned.
func (c *guardCapture) holdsLeak(line []byte) bool {
	found, failed := c.policy.scan(line)
	return found || failed || containsCanary(line, c.policy.needles)
}

// frame opens or closes the span of the test a frame line names; the line
// itself, if kept, ends at the current stdout length.
func (c *guardCapture) frame(op guardFrameOp, name string) {
	c.seq++
	c.logs.frame(op, name)
	switch op {
	case guardFrameStart:
		if _, running := c.open[name]; !running {
			if c.open == nil {
				c.open = map[string]guardMark{}
			}
			c.open[name] = guardMark{offset: len(c.data[0]), seq: c.seq}
		}
	case guardFrameStop, guardFrameDone, guardFrameFail:
		if start, running := c.open[name]; running {
			delete(c.open, name)
			if start.offset < c.lineStart || c.lastStderr > start.seq {
				c.spans = append(c.spans, guardSpan{name: name, start: start, end: guardMark{offset: c.lineStart, seq: c.seq}})
			}
		}
	case guardNoFrame, guardFrameName:
	}
}

func guardSafeName(name string, policy *policy) string {
	const placeholder = "[redacted test name]"
	data := []byte(name)
	if containsCanary(data, policy.needles) {
		return placeholder
	}
	found, failed := policy.scan(data)
	if found || failed {
		return placeholder
	}
	if name == "" || len(name) > 120 || !utf8.ValidString(name) {
		return placeholder
	}
	for _, r := range name {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) && !strings.ContainsRune("_/-.=, ", r) {
			return placeholder
		}
	}
	return name
}
