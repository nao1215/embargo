package embargotest

import (
	"bytes"
	"slices"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/nao1215/embargo"
)

type guardWrite struct{ start, end, stdout int }

// guardLeaks returns detector findings and canary ranges in data. Raw
// representations keep their exact spans. A canary found only after the
// decoding the Recorder applies, such as percent escapes, JSON backslash-u
// escapes or HTML character references, is reported on its line, or at the
// byte that completes it when it spans lines.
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
		findings = append(findings, embargo.Finding{Start: end - 1, End: end})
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

// Attribution uses observed pipe order; it cannot establish which parallel test wrote a byte.
func guardTests(capture *guardCapture, stream int, leaks []embargo.Finding, policy *policy) string {
	observed := guardObservedNames(capture.data[0], guardLeakPositions(capture, stream, leaks))
	// Names already observed at a leak need no further attribution or validation.
	selected := make(map[string]bool, len(observed))
	for name := range observed {
		selected[guardSafeName(name, policy)] = true
	}
	names := make([]string, 0, len(selected))
	for name := range selected {
		names = append(names, name)
	}
	slices.Sort(names)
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

// guardLeakPositions maps leaks to sorted stdout offsets. Stdout leaks keep
// their start; a stderr leak uses the stdout offset observed at its write.
func guardLeakPositions(capture *guardCapture, stream int, leaks []embargo.Finding) []int {
	positions := make([]int, 0, len(leaks))
	if stream == 0 {
		for _, f := range leaks {
			positions = append(positions, f.Start)
		}
	} else {
		for _, write := range capture.stderrWrites {
			if guardWriteLeaks(write, leaks) {
				positions = append(positions, write.stdout)
			}
		}
	}
	slices.Sort(positions)
	return positions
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

// guardObservedNames replays complete test frames before each position and
// collects the tests running there; a name is attributed once per position.
func guardObservedNames(data []byte, positions []int) map[string]bool {
	active := map[string]bool{}
	observed := map[string]bool{}
	offset := 0
	for _, position := range positions {
		for offset < len(data) {
			end := bytes.IndexByte(data[offset:], '\n')
			if end < 0 || offset+end >= position {
				break
			}
			guardFrame(string(bytes.TrimPrefix(data[offset:offset+end], []byte{0x16})), active)
			offset += end + 1
		}
		for name := range active {
			observed[name] = true
			delete(active, name)
		}
	}
	return observed
}

func guardFrame(line string, active map[string]bool) {
	for _, prefix := range []string{"=== RUN   ", "=== CONT  "} {
		if name, ok := strings.CutPrefix(line, prefix); ok {
			active[name] = true
			return
		}
	}
	if name, ok := strings.CutPrefix(line, "=== PAUSE "); ok {
		delete(active, name)
		return
	}
	line = strings.TrimLeft(line, " \t")
	for _, prefix := range []string{"--- PASS: ", "--- FAIL: ", "--- SKIP: "} {
		if rest, ok := strings.CutPrefix(line, prefix); ok {
			name, _, _ := strings.Cut(rest, " (")
			delete(active, name)
			return
		}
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
