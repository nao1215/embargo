package embargotest

import (
	"bytes"
	"io"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/nao1215/embargo"
)

// guardMaxPasses bounds how often a replay is checked again after withholding.
// Removing lines can join context a detector reads across them, and a canary
// whose encoding spans lines is found one at a time, so a replay that still
// leaks after these passes is withheld whole.
const guardMaxPasses = 4

// guardWithheld is the checked replay of one captured stream.
type guardWithheld struct {
	// data is the replay; nil when the whole stream is withheld.
	data []byte
	// leaks are the first findings, in captured offsets, for attribution.
	leaks []embargo.Finding
	// kinds are the sorted printable kinds of the withheld lines.
	kinds []string
	// lines counts the withheld lines.
	lines int
	// failed reports a scanner failure; whole reports a leak that withholding
	// lines did not remove.
	failed, whole bool
}

// guardReplay writes each checked stream to its writer and reports every
// withheld line, leak and scanner failure. It returns 1 on any of them or a
// failed write.
func guardReplay(capture *guardCapture, policy *policy, writers [2]io.Writer) int {
	code := 0
	for i, stream := range []string{"stdout", "stderr"} {
		result := guardWithhold(capture.data[i], policy)
		if result.failed {
			guardMessage("embargotest: scanner failed on " + stream + "; stream withheld")
			code = 1
			continue
		}
		if _, err := writers[i].Write(result.data); err != nil {
			code = 1
		}
		if len(result.kinds) == 0 {
			continue
		}
		withheld := "withheld " + strconv.Itoa(result.lines) + " lines"
		switch {
		case result.whole:
			withheld = "stream withheld"
		case result.lines == 1:
			withheld = "withheld 1 line"
		}
		guardMessage("embargotest: leak on " + stream + " (" + strings.Join(result.kinds, ", ") + "); " + withheld + "; active tests: " + guardTests(capture, i, result.leaks, policy))
		code = 1
	}
	return code
}

// guardWithhold replaces every line that holds the canary or a finding, and
// every line a multi-line finding covers, with a fixed marker naming the
// kinds. Each pass checks the replay of the previous one.
func guardWithhold(data []byte, policy *policy) guardWithheld {
	var result guardWithheld
	var lines [][]byte
	var marks [][]string
	replay := data
	for range guardMaxPasses {
		leaks, failed := guardLeaks(replay, policy)
		if failed {
			return guardWithheld{failed: true}
		}
		if len(leaks) == 0 {
			result.data = replay
			return result
		}
		if result.leaks == nil {
			result.leaks = leaks
			lines = slices.Collect(bytes.Lines(data))
			marks = make([][]string, len(lines))
		}
		added := guardMarkLines(guardRender(lines, marks), marks, leaks, policy)
		result.kinds, result.lines = guardMarkedKinds(marks)
		if !added {
			break
		}
		replay = bytes.Join(guardRender(lines, marks), nil)
	}
	result.whole = true
	return result
}

// guardMarkLines adds the kind of each leak to every line of rendered it
// covers and reports whether a line that was still replayed got marked.
func guardMarkLines(rendered [][]byte, marks [][]string, leaks []embargo.Finding, policy *policy) bool {
	ends := make([]int, len(rendered))
	end := 0
	for i, line := range rendered {
		end += len(line)
		ends[i] = end
	}
	added := false
	for _, f := range leaks {
		kind := "fake secret"
		if f.Kind != "" {
			kind = policy.printableKind(f.Kind)
		}
		last := sort.SearchInts(ends, f.End)
		for i := sort.SearchInts(ends, f.Start+1); i <= last; i++ {
			added = added || marks[i] == nil
			marks[i] = append(marks[i], kind)
		}
	}
	return added
}

// guardRender returns lines with each marked line replaced by its marker. The
// marker keeps the line's leading spaces and tabs and its line ending, so go
// test and test2json framing around it stays intact; it never holds captured
// bytes.
func guardRender(lines [][]byte, marks [][]string) [][]byte {
	rendered := make([][]byte, len(lines))
	for i, line := range lines {
		if marks[i] == nil {
			rendered[i] = line
			continue
		}
		indent := line[:len(line)-len(bytes.TrimLeft(line, " \t"))]
		ending := line[len(bytes.TrimRight(line, "\r\n")):]
		kinds := slices.Compact(slices.Sorted(slices.Values(marks[i])))
		rendered[i] = slices.Concat(indent, []byte("[embargotest: withheld line: "+strings.Join(kinds, ", ")+"]"), ending)
	}
	return rendered
}

// guardMarkedKinds returns the sorted kinds of all marked lines and their count.
func guardMarkedKinds(marks [][]string) (kinds []string, count int) {
	for _, mark := range marks {
		if mark != nil {
			kinds = append(kinds, mark...)
			count++
		}
	}
	slices.Sort(kinds)
	return slices.Compact(kinds), count
}
