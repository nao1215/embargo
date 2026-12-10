package embargotest

import (
	"fmt"
	"html"
	"slices"
	"strings"
	"testing"

	"github.com/nao1215/embargo"
)

func TestGuardNamesAtLeak(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, frames, want string }{
		{"completed peer", "=== RUN   TestDone\n--- PASS: TestDone (0.00s)\n=== RUN   TestParent\n=== RUN   TestParent/child\n", "TestParent, TestParent/child"},
		{"paused peer", "=== RUN   TestPaused\n=== PAUSE TestPaused\n=== RUN   TestLive\n", "TestLive"},
		{"resumed peer", "=== RUN   TestLive\n=== PAUSE TestLive\n=== CONT  TestLive\n", "TestLive"},
		{"no frames", "", "[unavailable]"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			data := []byte(tc.frames + defaultCanary + "\n--- PASS: TestLive (0.00s)\n=== RUN   TestLater\n")
			capture := guardCaptured(t, data)
			got := guardTests(capture, 0, []embargo.Finding{{Start: len(tc.frames), End: len(tc.frames) + len(defaultCanary)}}, guardPolicy(nil))
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestGuardNameValidation(t *testing.T) {
	t.Parallel()
	policy := guardPolicy(nil)
	const redacted = "[redacted test name]"
	for _, tc := range []struct{ name, want string }{
		{"Test名前/size=3,ok -._", "Test名前/size=3,ok -._"},
		{strings.Repeat("x", 120), strings.Repeat("x", 120)},
		{strings.Repeat("x", 121), redacted},
		{"bad\x1b[31m", redacted},
		{"bad@name", redacted},
		{"", redacted},
		{defaultCanary, redacted},
		{"guard@example.com", redacted},
		{"password=opaque", redacted},
		{"opaque-private-value-not-known-to-detectors", "opaque-private-value-not-known-to-detectors"},
	} {
		if got := guardSafeName(tc.name, policy); got != tc.want {
			t.Fatalf("name validation: got %q, want %q", got, tc.want)
		}
	}
	policy.scanner = embargo.NewScanner(embargo.WithKinds(), embargo.WithDetector(&panickingGuardDetector{}))
	if got := guardSafeName("TestSafe", policy); got != redacted {
		t.Fatal("scanner failure exposed a name")
	}
}

func TestGuardStderrUsesObservedActiveNames(t *testing.T) {
	t.Parallel()
	capture := &guardCapture{maxBytes: 4096}
	stdout := &guardStream{capture: capture, index: 0}
	stderr := &guardStream{capture: capture, index: 1}
	for _, entry := range []struct {
		stream *guardStream
		data   string
	}{
		{stdout, "=== RUN   TestDuring\n"},
		{stderr, defaultCanary},
		{stdout, "--- PASS: TestDuring (0.00s)\n=== RUN   TestLater\n"},
	} {
		if _, err := entry.stream.Write([]byte(entry.data)); err != nil {
			t.Fatal(err)
		}
	}
	got := guardTests(capture, 1, []embargo.Finding{{Start: 0, End: len(defaultCanary)}}, guardPolicy(nil))
	if got != "TestDuring" {
		t.Fatal(got)
	}
}

func TestGuardCanaryRangesCoverRepeatedAndFinalBytes(t *testing.T) {
	t.Parallel()
	policy := guardPolicy([]Option{WithScanner(embargo.NewScanner(embargo.WithKinds()))})
	policy.needles = [][]byte{[]byte("canary")}
	findings, failed := guardLeaks([]byte("_canarycanary"), policy)
	want := []embargo.Finding{{Start: 1, End: 7}, {Start: 7, End: 13}}
	if failed || !slices.Equal(findings, want) {
		t.Fatalf("got %v, failed %v", findings, failed)
	}
}

func TestGuardBlankLinesDoNotHideLaterFrames(t *testing.T) {
	t.Parallel()
	data := []byte("\n=== RUN   TestAfterBlank\nleak")
	capture := guardCaptured(t, data)
	got := guardTests(capture, 0, []embargo.Finding{{Start: len(data) - 4, End: len(data)}}, guardPolicy(nil))
	if got != "TestAfterBlank" {
		t.Fatal(got)
	}
}

func TestGuardFrameEndingAtLeakIsNotYetComplete(t *testing.T) {
	t.Parallel()
	data := []byte("=== RUN   TestBeforeNewline\n")
	capture := guardCaptured(t, data)
	got := guardTests(capture, 0, []embargo.Finding{{Start: len(data) - 1, End: len(data)}}, guardPolicy(nil))
	if got != "[unavailable]" {
		t.Fatal(got)
	}
}

func TestGuardStderrExcludesAdjacentCleanWrites(t *testing.T) {
	t.Parallel()
	capture := &guardCapture{maxBytes: 4096}
	stdout := &guardStream{capture: capture, index: 0}
	stderr := &guardStream{capture: capture, index: 1}
	for _, entry := range []struct {
		stream *guardStream
		data   string
	}{
		{stdout, "=== RUN   TestBefore\n"},
		{stderr, "ping"},
		{stdout, "--- PASS: TestBefore (0.00s)\n=== RUN   TestDuring\n"},
		{stderr, "oops"},
		{stdout, "--- PASS: TestDuring (0.00s)\n=== RUN   TestAfter\n"},
		{stderr, "ping"},
	} {
		if _, err := entry.stream.Write([]byte(entry.data)); err != nil {
			t.Fatal(err)
		}
	}
	got := guardTests(capture, 1, []embargo.Finding{{Start: 4, End: 8}}, guardPolicy(nil))
	if got != "TestDuring" {
		t.Fatal(got)
	}
}

func TestGuardJoinedNamesCannotRecreateCanary(t *testing.T) {
	t.Parallel()
	const canary = "TestAlpha, TestBeta"
	data := []byte("=== RUN   TestAlpha\n=== RUN   TestBeta\n" + canary)
	capture := guardCaptured(t, data)
	policy := guardPolicy([]Option{WithCanary([]byte(canary))})
	got := guardTests(capture, 0, []embargo.Finding{{Start: len(data) - len(canary), End: len(data)}}, policy)
	if got != "[redacted test name]" {
		t.Fatalf("joined diagnostic exposed canary: %q", got)
	}
}

type countingNameDetector struct{ calls int }

func (d *countingNameDetector) Kind() embargo.Kind { return "name_counter" }
func (d *countingNameDetector) Hints() []string    { return nil }
func (d *countingNameDetector) Scan(_ []byte) []embargo.Finding {
	d.calls++
	return nil
}

func TestGuardValidatesEachDistinctNameOnce(t *testing.T) {
	t.Parallel()
	detector := &countingNameDetector{}
	policy := guardPolicy([]Option{WithScanner(embargo.NewScanner(embargo.WithKinds(), embargo.WithDetector(detector)))})
	data := []byte("=== RUN   TestOnce\n" + strings.Repeat("x", 100))
	capture := guardCaptured(t, data)
	findings := make([]embargo.Finding, 100)
	for i := range findings {
		findings[i] = embargo.Finding{Start: len(data) - 100 + i, End: len(data) - 99 + i}
	}
	got := guardTests(capture, 0, findings, policy)
	if got != "TestOnce" || detector.calls > 2 {
		t.Fatalf("got %q with %d detector calls; want one name check and one joined check", got, detector.calls)
	}
}

type joinedNameDetector struct{}

func (joinedNameDetector) Scan(data []byte) []embargo.Finding {
	if string(data) == "TestA, TestB" {
		return []embargo.Finding{{Kind: embargo.KindCredential, Start: 0, End: len(data), Confidence: 1}}
	}
	return nil
}

func TestGuardJoinedNamesAreScanned(t *testing.T) {
	t.Parallel()
	frames := "=== RUN   TestA\n=== RUN   TestB\n"
	policy := guardPolicy([]Option{WithScanner(embargo.NewScanner(embargo.WithKinds(), embargo.WithDetector(joinedNameDetector{})))})
	capture := guardCaptured(t, []byte(frames+"leak"))
	if guardTests(capture, 0, []embargo.Finding{{Start: len(frames), End: len(frames) + 4}}, policy) != "[redacted test name]" {
		t.Fatal("joined-name detector bypassed")
	}
}

func TestGuardFindsEscapedCanary(t *testing.T) {
	t.Parallel()
	canary := "fake+'\"-secret-0123456789"
	var percent, unicodeEscaped []byte
	for _, b := range []byte(canary) {
		percent = fmt.Appendf(percent, "%%%02X", b)
		unicodeEscaped = fmt.Appendf(unicodeEscaped, "%cu%04x", '\\', b)
	}
	for _, tc := range []struct{ name, output string }{
		{"every byte percent-encoded", "=== RUN   TestLeak\nstate=" + string(percent) + "\n"},
		{"JSON escape of every byte", "=== RUN   TestLeak\n{\"state\":\"" + string(unicodeEscaped) + "\"}\n"},
		{"html.EscapeString", "=== RUN   TestLeak\n<p>" + html.EscapeString(canary) + "</p>\n"},
		{"HTML escaping across lines", "=== RUN   TestLeak\n" + html.EscapeString("fake+'\"-secret\n-0123456789") + "\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			planted := canary
			if strings.Contains(tc.name, "across lines") {
				planted = "fake+'\"-secret\n-0123456789"
			}
			policy := guardPolicy([]Option{WithCanary([]byte(planted)), WithScanner(embargo.NewScanner(embargo.WithKinds()))})
			capture := guardCaptured(t, []byte(tc.output))
			leaks, failed := guardLeaks(capture.data[0], policy)
			if failed || len(leaks) == 0 {
				t.Fatalf("escaped canary missed in %q", tc.output)
			}
			if got := guardTests(capture, 0, leaks, policy); got != "TestLeak" {
				t.Fatalf("attributed to %q", got)
			}
		})
	}
	policy := guardPolicy([]Option{WithCanary([]byte(canary)), WithScanner(embargo.NewScanner(embargo.WithKinds()))})
	if leaks, failed := guardLeaks([]byte("=== RUN   TestClean\nfake&#43;public%2D0123456789\n"), policy); failed || len(leaks) != 0 {
		t.Fatalf("clean output reported: %v", leaks)
	}
}

func TestGuardMergedRanges(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name         string
		ranges, want []embargo.Finding
	}{
		{"empty", nil, nil},
		{"unsorted and disjoint", []embargo.Finding{{Start: 8, End: 10}, {Start: 1, End: 3}}, []embargo.Finding{{Start: 1, End: 3}, {Start: 8, End: 10}}},
		{"overlapping and touching", []embargo.Finding{{Start: 4, End: 9}, {Start: 1, End: 5}, {Start: 9, End: 12}, {Start: 2, End: 3}}, []embargo.Finding{{Start: 1, End: 12}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := guardMergedRanges(tc.ranges); !slices.Equal(got, tc.want) {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestGuardDecodedLinesSkipOnlyLinesWithRawSpans(t *testing.T) {
	t.Parallel()
	canary := "fake+'\"-secret-0123456789"
	raw := "=== RUN   TestRaw\n" + canary + "\n"
	escaped := "=== RUN   TestEscaped\n" + html.EscapeString(canary) + "\n"
	filler := "a\nb\n"
	data := []byte(raw + filler + escaped + raw)
	policy := guardPolicy([]Option{WithCanary([]byte(canary)), WithScanner(embargo.NewScanner(embargo.WithKinds()))})
	rawSpans := guardRawCanaryRanges(data, policy.needles)
	got := guardDecodedCanaryLines(data, policy.needles, rawSpans)
	start := len(raw) + len(filler) + len("=== RUN   TestEscaped\n")
	want := []embargo.Finding{{Start: start, End: start + len(html.EscapeString(canary))}}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

// guardCaptured returns a capture that received stdout through its writer,
// as the child's pipe delivers it.
func guardCaptured(t *testing.T, stdout []byte) *guardCapture {
	t.Helper()
	capture := &guardCapture{maxBytes: defaultMaxBytes}
	if _, err := (&guardStream{capture: capture, index: 0}).Write(stdout); err != nil {
		t.Fatal(err)
	}
	return capture
}

func TestGuardCanaryStartIsTheLastStartHoldingIt(t *testing.T) {
	t.Parallel()
	needles := guardPolicy(nil).needles
	data := []byte("ab" + defaultCanary)
	if got := guardCanaryStart(data, needles); got != 2 {
		t.Fatalf("got %d, want 2", got)
	}
}

func TestGuardStderrLeakBeforeAStartIsNotThatTest(t *testing.T) {
	t.Parallel()
	capture := &guardCapture{maxBytes: 4096}
	stdout := &guardStream{capture: capture, index: 0}
	stderr := &guardStream{capture: capture, index: 1}
	for _, step := range []struct {
		stream *guardStream
		data   string
	}{{stdout, "=== RUN   TestFirst\n"}, {stderr, "oops"}, {stdout, "=== RUN   TestNext\n"}} {
		if _, err := step.stream.Write([]byte(step.data)); err != nil {
			t.Fatal(err)
		}
	}
	if got := guardTests(capture, 1, []embargo.Finding{{Start: 0, End: 4}}, guardPolicy(nil)); got != "TestFirst" {
		t.Fatalf("got %q, want TestFirst", got)
	}
}

// unavailableNames is the diagnostic when no test was active at a leak.
const unavailableNames = "[unavailable]"

func TestGuardStrippedEndFrameDoesNotOwnTheNextLine(t *testing.T) {
	t.Parallel()
	capture := &guardCapture{policy: guardPolicy(nil), maxBytes: 4096, strip: true}
	if _, err := (&guardStream{capture: capture, index: 0}).Write([]byte("=== RUN   TestDone\nx\n--- PASS: TestDone (0.00s)\noops\n")); err != nil {
		t.Fatal(err)
	}
	if got := guardTests(capture, 0, []embargo.Finding{{Start: 2, End: 6}}, guardPolicy(nil)); got != unavailableNames {
		t.Fatalf("a leak after the stripped end frame was attributed to %q", got)
	}
}

func TestGuardStrippedFrameDoesNotReachTheLimit(t *testing.T) {
	t.Parallel()
	line := strings.Repeat("o", 109) + "\n"
	capture := &guardCapture{policy: guardPolicy(nil), maxBytes: 128, strip: true}
	stream := &guardStream{capture: capture, index: 0}
	for _, write := range []string{line, "--- PASS: ", "TestX (0.00s)\n"} {
		if _, err := stream.Write([]byte(write)); err != nil {
			t.Fatal(err)
		}
	}
	if capture.overflow || string(capture.data[0]) != line || capture.retained != int64(len(line)) {
		t.Errorf("overflow %v, retained %d, data %q; want the 110 ordinary bytes only", capture.overflow, capture.retained, capture.data[0])
	}
}

func TestGuardFrameIndentFollowsNesting(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		line string
		op   guardFrameOp
	}{
		{"--- PASS: TestF (0.00s)\n", guardFrameDone},
		{"    --- PASS: TestF/sub (0.00s)\n", guardFrameDone},
		{"        --- FAIL: TestF/sub/leaf (0.00s)\n", guardFrameFail},
		{"    --- SKIP: TestF/a/b (0.00s)\n", guardFrameDone},
		// A t.Log continuation of a top-level test is indented by eight spaces.
		{"        --- PASS: TestF (0.00s)\n", guardNoFrame},
		{"        --- PASS: TestF/sub (0.00s)\n", guardNoFrame},
	} {
		if op, _ := guardFrame([]byte(tc.line)); op != tc.op {
			t.Errorf("guardFrame(%q) = %v, want %v", tc.line, op, tc.op)
		}
	}
}
